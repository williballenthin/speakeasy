"""
Select a small set of scenarios from larger sets.

An outcome of a call is its class of return value, its last error, or its exception, for one function, architecture and
mode. The selection takes for each outcome the call with the shortest slice: the call and the steps that it needs.
Slices from sets with the same sample and configuration become one scenario. The selection runs the result, and takes
longer slices for the outcomes that the short slices did not reach. It leaves out an outcome that no slice reaches.
"""

import concurrent.futures
import ipaddress
import json
import multiprocessing
import re
import resource
import sys
import tempfile
from collections import defaultdict
from pathlib import Path

import pefile
from generate import ROOT, extract_sample
from handler_diff import Session, drop_none

BINS = ROOT / "tests" / "bins"
MAX_OUTCOMES = 6
MAX_STEPS = 250
CANDIDATES = 3
BATCH = 400
MAX_MEMORY = 2 << 30
FOLLOWING = {"guest_call", "resume", "abandon", "read", "read_regs", "maps"}
MAC = re.compile(r"([0-9A-Fa-f]{2}-?){5}[0-9A-Fa-f]{2}")
NAME = re.compile(r"\*?([A-Za-z_]\w*)")


def map_sample(path: str) -> str:
    """Get the test program with the architecture and the kind of a sample, or the sample itself if it is one."""
    if (BINS / f"{Path(path).name}.xz").exists():
        return Path(path).name
    pe = pefile.PE(path, fast_load=True)
    arch = "x64" if pe.FILE_HEADER.Machine == 0x8664 else "x86"
    if pe.OPTIONAL_HEADER.Subsystem == pefile.SUBSYSTEM_TYPE["IMAGE_SUBSYSTEM_NATIVE"]:
        return f"wdm_test_{arch}.sys"
    is_window_program = pe.OPTIONAL_HEADER.Subsystem == pefile.SUBSYSTEM_TYPE["IMAGE_SUBSYSTEM_WINDOWS_GUI"]
    return "window_cases_x86.exe" if is_window_program and arch == "x86" else f"argv_test_{arch}.exe"


def map_host_paths(value):
    """Replace the host files of a configuration with files of the package."""
    if isinstance(value, dict):
        return {key: map_host_paths(item) for key, item in value.items()}
    if isinstance(value, list):
        return [map_host_paths(item) for item in value]
    if isinstance(value, str) and value.startswith("/"):
        is_empty = Path(value).stat().st_size == 0
        return f"$ROOT$/resources/web/{'stager' if is_empty else 'default'}.bin"
    return value


def is_accepted(config: dict) -> bool:
    """Tell if the Rust version accepts the network addresses and the SID of a configuration."""
    if (config.get("user") or {}).get("sid") == "":
        return False
    network = config.get("network") or {}
    macs = [adapter.get("mac_address") for adapter in network.get("adapters") or []]
    addresses = ((network.get("dns") or {}).get("names") or {}).values()
    try:
        for address in filter(None, addresses):
            ipaddress.IPv4Address(address)
    except ValueError:
        return False
    return all(mac is None or MAC.fullmatch(mac) for mac in macs)


def read_scenarios(paths: list[Path]) -> list[dict]:
    samples: dict[str, str] = {}
    scenarios: dict[str, dict] = {}
    for path in paths:
        for scenario in json.loads(path.read_text()):
            sample = scenario["sample"]
            if sample not in samples:
                samples[sample] = map_sample(sample)
            config = map_host_paths(scenario.get("config") or {})
            if not is_accepted(config):
                continue
            item = {"sample": samples[sample], "config": config, "steps": scenario["steps"]}
            scenarios.setdefault(json.dumps(item), item)
    return list(scenarios.values())


def classify(value: int | None, bits: int) -> str:
    if value is None:
        return "none"
    if value <= 1:
        return str(value)
    if value >= (1 << bits) - 16:
        return str(value - (1 << bits))
    if 0x80000000 <= value <= 0xFFFFFFFF and (value >> 16) & 0xFFF < 0x20 or value >> 16 == 0xC000:
        return hex(value)
    return "small" if value < 0x10000 else "large"


def get_outcomes(scenario: dict, results: list) -> dict[int, tuple]:
    """Get the outcome of each call, by the index of its step."""
    bits = 64 if "x64" in scenario["sample"] else 32
    is_kernel = scenario["sample"].endswith(".sys")
    outcomes = {}
    last_error = 0
    for index, (step, result) in enumerate(zip(scenario["steps"], results, strict=True)):
        if step[0] == "resume" and isinstance(result, dict):
            call = next(i for i in range(index, -1, -1) if scenario["steps"][i][0] == "call")
            kind = "fault" if "fault" in result else "resumed " + classify(result.get("return"), bits)
            outcomes[index] = (scenario["steps"][call][2], bits, is_kernel, kind, 0)
        if step[0] != "call":
            continue
        if "MemoryError" in result.get("exception", ""):
            continue
        if "error" in result:
            outcomes[index] = (step[2], bits, is_kernel, "exception " + result["exception"].partition("(")[0], 0)
            continue
        error = result["last_error"]
        kind = classify(result.get("return"), bits)
        outcomes[index] = (step[2], bits, is_kernel, kind, error if error != last_error else 0)
        last_error = error
    return outcomes


def get_names(values) -> set[str]:
    return {match[1] for value in values if isinstance(value, str) and (match := NAME.match(value))}


def get_slice(steps: list, target: int, level: int) -> set[int]:
    """
    Get the steps that the call at `target` needs.

    Level 0 follows the names of the arguments. Level 1 adds the last calls that take one of these names. Level 2 adds
    the calls directly before the target.
    """
    while steps[target][0] != "call":
        target -= 1
    selected = {target}
    needed = get_names(steps[target][3])
    history = target - 60 if level == 2 else target
    users = 0
    for index in range(target - 1, -1, -1):
        step = steps[index]
        kind = step[0]
        if kind == "alloc":
            if step[1] in needed:
                selected.add(index)
        elif kind == "write_ptr":
            if get_names([step[1]]) & needed:
                selected.add(index)
                needed |= get_names([step[1], step[2]])
        elif kind == "write_reg":
            if all(steps[i][0] == "write_reg" for i in range(index, target)):
                selected.add(index)
                needed |= get_names([step[2]])
        elif kind == "call":
            uses = level > 0 and users < 12 and bool(get_names(step[3]) & needed)
            if step[1] in needed or uses or index >= history:
                users += uses
                selected.add(index)
                needed |= get_names(step[3])
    for index in sorted(selected):
        if steps[index][0] != "call":
            continue
        for following in range(index + 1, len(steps)):
            step = steps[following]
            if step[0] not in FOLLOWING:
                break
            if step[0] in ("read", "resume") and not get_names([step[1]]) <= needed:
                break
            if step[0] != "maps" and (step[0] != "read" or step[2] <= 0x1000):
                selected.add(following)
    return selected


def get_cost(steps: list, selected: set[int]) -> int:
    return sum(100 + len(steps[index][2]) if steps[index][0] == "alloc" else 100 for index in selected)


def limit_memory() -> None:
    """Make a call that uses much memory fail with a MemoryError."""
    pages = int(Path("/proc/self/statm").read_text().split()[0])
    limit = pages * resource.getpagesize() + MAX_MEMORY
    resource.setrlimit(resource.RLIMIT_AS, (limit, resource.RLIM_INFINITY))


def run_steps(scenario: dict) -> list:
    """Get the result of each step. A step that cannot run ends the scenario."""
    resource.setrlimit(resource.RLIMIT_AS, (resource.RLIM_INFINITY, resource.RLIM_INFINITY))
    with tempfile.TemporaryDirectory() as directory:
        session = Session({**scenario, "sample": str(extract_sample(scenario["sample"], Path(directory)))})
        limit_memory()
        results = []
        try:
            for step in scenario["steps"]:
                results.append(drop_none(session.run_step(step)))
        except Exception as error:
            print(f"{scenario['sample']} step {len(results)} {json.dumps(step)[:200]}: {error!r}", file=sys.stderr)
        finally:
            session.se.shutdown()
        return results


def find_candidates(scenario: dict) -> list[tuple[tuple, int, int]]:
    """Get outcome, cost and step for the cheapest calls of each outcome."""
    results = run_steps(scenario)
    steps = scenario["steps"][: len(results)]
    calls = defaultdict(list)
    for index, outcome in get_outcomes({**scenario, "steps": steps}, results).items():
        calls[outcome].append(index)
    candidates = []
    for outcome, indexes in calls.items():
        costs = [(get_cost(steps, get_slice(steps, index, 0)), index) for index in indexes[:40]]
        candidates += [(outcome, cost, index) for cost, index in sorted(costs)[:CANDIDATES]]
    return candidates


def find_reached(scenario: dict) -> set[tuple]:
    results = run_steps(scenario)
    steps = scenario["steps"][: len(results)]
    return set(get_outcomes({**scenario, "steps": steps}, results).values())


def rename(value, prefix: str):
    if not isinstance(value, str) or value in ("driver",):
        return value
    stars = len(value) - len(value.lstrip("*"))
    return value if value[stars:].startswith("driver+") else f"{value[:stars]}{prefix}{value[stars:]}"


def rename_step(step: list, prefix: str) -> list:
    if step[0] == "alloc":
        return [step[0], prefix + step[1], step[2]]
    if step[0] == "call":
        return [step[0], prefix + step[1], step[2], [rename(value, prefix) for value in step[3]]]
    if step[0] == "write_reg":
        return [step[0], step[1], rename(step[2], prefix)]
    return [step[0], *(rename(value, prefix) for value in step[1:])]


def merge(sources: list[dict], slices: dict[tuple, tuple[int, set[int]]]) -> list[dict]:
    """Make scenarios from the selected steps of the sources."""
    by_source: dict[int, set[int]] = defaultdict(set)
    for source, selected in slices.values():
        by_source[source] |= selected
    merged: dict[str, list[dict]] = defaultdict(list)
    for source, selected in sorted(by_source.items()):
        scenario = sources[source]
        group = merged[json.dumps([scenario["sample"], scenario["config"]])]
        if not group or len(group[-1]["steps"]) + len(selected) > MAX_STEPS:
            group.append({"sample": scenario["sample"], "config": scenario["config"], "steps": [], "count": 0})
        prefix = f"s{group[-1]['count']}_"
        group[-1]["count"] += 1
        group[-1]["steps"] += [rename_step(scenario["steps"][index], prefix) for index in sorted(selected)]
    return [
        {key: value for key, value in scenario.items() if key != "count"}
        for group in merged.values()
        for scenario in group
    ]


def run_parallel(function, items: list, jobs: int) -> list:
    """Call the function on each item in new processes. The processes end after each batch, because they leak memory."""
    results = []
    context = multiprocessing.get_context("spawn")
    for start in range(0, len(items), BATCH):
        with concurrent.futures.ProcessPoolExecutor(jobs, context) as pool:
            results += pool.map(function, items[start : start + BATCH])
        print(f"{len(results)} of {len(items)}", file=sys.stderr)
    return results


def select_scenarios(paths: list[Path], jobs: int) -> list[dict]:
    sources = read_scenarios(paths)
    print(f"{len(sources)} scenarios with {sum(len(s['steps']) for s in sources)} steps", file=sys.stderr)
    by_outcome = defaultdict(list)
    for source, candidates in enumerate(run_parallel(find_candidates, sources, jobs)):
        for outcome, cost, index in candidates:
            by_outcome[outcome].append((cost, source, index))
    by_function = defaultdict(list)
    for outcome, candidates in by_outcome.items():
        candidates.sort()
        by_function[outcome[:3]].append(outcome)
    wanted = []
    for outcomes in by_function.values():
        outcomes.sort(key=lambda outcome: (by_outcome[outcome][0], outcome))
        wanted += outcomes[:MAX_OUTCOMES]
    print(f"{len(by_function)} functions by mode, {len(by_outcome)} outcomes, {len(wanted)} wanted", file=sys.stderr)
    slices: dict[tuple, tuple[int, set[int]]] = {}
    reached: set[tuple] = set()
    for level, choice in [(0, 0), (1, 0), (1, 1), (2, 0), (2, 1), (2, 2)]:
        for outcome in wanted:
            candidates = by_outcome[outcome]
            if outcome not in reached and choice < len(candidates):
                _, source, index = candidates[choice]
                slices[outcome] = source, get_slice(sources[source]["steps"], index, level)
        merged = merge(sources, slices)
        reached = set().union(*run_parallel(find_reached, merged, jobs))
        count = sum(len(scenario["steps"]) for scenario in merged)
        missing = sum(outcome not in reached for outcome in wanted)
        print(f"{len(merged)} scenarios, {count} steps, {missing} outcomes missing", file=sys.stderr)
    functions = {outcome[:3] for outcome in reached}
    for outcome in wanted:
        if outcome not in reached and outcome[:3] in functions:
            del slices[outcome]
        elif outcome not in reached:
            print(f"no call of {outcome}", file=sys.stderr)
    return merge(sources, slices)
