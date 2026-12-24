"""
Run the Rust version of Speakeasy on a corpus, and compare its reports with the reports of baseline.py.

For each sample, print the first difference of each run and of the other parts of the report. The summary counts the
samples that are equal and groups the first differences.

The text of a traceback describes the source code of one version, and the two versions have different disassemblers. So
the content of these fields is not compared. The numbers of instructions and memory accesses can differ, so these numbers
and the ticks that come from them are not compared either. The order of the events must be the same.

With --second-baseline, a value that is different in the two runs of the Python version is not compared, for example
data that depends on the time stamp counter.
"""

import argparse
import collections
import concurrent.futures
import gzip
import json
import subprocess
import sys
import tempfile
from pathlib import Path

from baseline import LIMITS

IGNORED = {"timestamp", "emulation_total_runtime", "path"}
COUNTS = {"instruction_count", "tick", "execs", "reads", "writes"}
TEXTS = {"traceback", "instruction"}


def find_difference(expected, actual, path=""):
    """Get the path and the two values of the first difference, or None."""
    if isinstance(expected, dict) and isinstance(actual, dict):
        for key in [*expected, *(key for key in actual if key not in expected)]:
            if key in COUNTS or not path and key in IGNORED:
                continue
            if key == "data" and path.startswith("data."):
                # The key of a payload is the hash of its content. The compressed bytes depend on the library.
                continue
            if key not in expected or key not in actual:
                return f"{path}.{key}", expected.get(key, "<absent>"), actual.get(key, "<absent>")
            if key in TEXTS and expected[key] and actual[key]:
                continue
            found = find_difference(expected[key], actual[key], f"{path}.{key}")
            if found:
                return found
        return None
    if isinstance(expected, list) and isinstance(actual, list):
        for index, (left, right) in enumerate(zip(expected, actual)):
            found = find_difference(left, right, f"{path}[{index}]")
            if found:
                return found
        if len(expected) != len(actual):
            index = min(len(expected), len(actual))
            rest = (expected + ["<end>"])[index] if index < len(expected) else "<end>"
            other = actual[index] if index < len(actual) else "<end>"
            return f"{path}[{index}]", rest, other
        return None
    return None if expected == actual else (path, expected, actual)


def hide_varying(first, second, actual):
    """Get `first` and `actual`, with the values that are different in `first` and `second` replaced."""
    if first == second:
        return first, actual
    if isinstance(first, dict) and isinstance(second, dict) and isinstance(actual, dict) and set(first) == set(second):
        first, actual = dict(first), dict(actual)
        for key in first:
            if key in actual:
                first[key], actual[key] = hide_varying(first[key], second[key], actual[key])
        return first, actual
    if isinstance(first, list) and isinstance(second, list) and isinstance(actual, list) and len(first) == len(second):
        pairs = [hide_varying(*values) for values in zip(first, second, actual)]
        size = len(pairs)
        return [a for a, _ in pairs] + first[size:], [b for _, b in pairs] + actual[size:]
    return "<varies>", "<varies>"


def shorten(value) -> str:
    text = json.dumps(value)
    return text if len(text) < 700 else text[:700] + "..."


def compare_events(expected: dict, actual: dict):
    left, right = expected.get("events") or [], actual.get("events") or []
    for index in range(max(len(left), len(right))):
        a = left[index] if index < len(left) else None
        b = right[index] if index < len(right) else None
        found = find_difference(a, b) if a and b else ("", a, b)
        if found:
            name = next((e.get("api_name") or e.get("event") for e in (a, b) if e), "?")
            return f"events: {name} {found[0].partition('[')[0]}", index, a, b
    return None


def compare_reports(expected: dict, actual: dict) -> list[tuple[str, str]]:
    """Get the group and the text of the first difference of each part of the reports."""
    differences = []
    left, right = expected.get("runs") or [], actual.get("runs") or []
    for index, (a, b) in enumerate(zip(left, right)):
        found = compare_events(a, b)
        if found:
            group, at, x, y = found
            text = f"run {index} event {at}\n    python: {shorten(x)}\n    rust:   {shorten(y)}"
            differences.append((group, text))
            continue
        for key in [*a, *(key for key in b if key not in a)]:
            found = key not in {"events", *COUNTS} and find_difference(a.get(key), b.get(key), key)
            if found:
                text = f"run {index} {found[0]}\n    python: {shorten(found[1])}\n    rust:   {shorten(found[2])}"
                differences.append((f"run.{key}", text))
    if len(left) != len(right):
        differences.append(("run count", f"run count: python {len(left)}, rust {len(right)}"))
    if not differences:
        for key in [*expected, *(key for key in actual if key not in expected)]:
            if key in IGNORED or key == "runs":
                continue
            found = find_difference(expected.get(key), actual.get(key), key)
            if found:
                text = f"{found[0]}\n    python: {shorten(found[1])}\n    rust:   {shorten(found[2])}"
                differences.append((key, text))
    return differences


def run_sample(command: list[str], sample: Path, timeout: float) -> tuple[dict | None, str]:
    with tempfile.TemporaryDirectory() as directory:
        report = Path(directory) / "report.json"
        try:
            done = subprocess.run(
                [*command, "-t", str(sample), "-o", str(report), "--no-mp", *LIMITS],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return None, "timeout"
        if not report.exists():
            return None, f"exit {done.returncode}: {done.stderr.decode('utf-8', 'replace')[-600:]}"
        return json.loads(report.read_bytes()), ""


def read_baseline(baseline: Path, name: str) -> dict:
    meta = json.loads((baseline / f"{name}.meta").read_text())
    with gzip.open(baseline / meta["report"]) as f:
        return json.load(f)


def compare_sample(args: argparse.Namespace, sample: Path) -> tuple[Path, list[tuple[str, str]]]:
    baseline, second = args.baseline, args.second_baseline
    meta = json.loads((baseline / f"{sample.name}.meta").read_text())
    actual, error = run_sample(args.command.split(), sample, args.timeout)
    if args.out and actual is not None:
        args.out.mkdir(parents=True, exist_ok=True)
        (args.out / f"{sample.name}.json").write_text(json.dumps(actual))
    if "report" not in meta:
        return sample, [] if actual is None else [("baseline has no report", f"baseline exit {meta['exit']}")]
    if actual is None:
        return sample, [("no report", error)]
    expected = read_baseline(baseline, sample.name)
    differences = compare_reports(expected, actual)
    if differences and second and (second / f"{sample.name}.meta").exists():
        differences = compare_reports(*hide_varying(expected, read_baseline(second, sample.name), actual))
    return sample, differences


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--corpus", type=Path, required=True)
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--second-baseline", type=Path, help="Reports of a second run of baseline.py")
    parser.add_argument("--command", required=True, help="Speakeasy command to run")
    parser.add_argument("--jobs", type=int, default=2)
    parser.add_argument("--timeout", type=float, default=120)
    parser.add_argument("--only", nargs="*", help="Prefixes of the SHA-256 of the samples to run")
    parser.add_argument("--out", type=Path, help="Directory for the reports of the Rust version")
    args = parser.parse_args()
    samples = sorted(args.corpus.iterdir(), key=lambda p: p.stat().st_size)
    if args.only:
        samples = [s for s in samples if any(s.name.startswith(p) for p in args.only)]
    groups = collections.defaultdict(list)
    equal = 0
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        jobs = [pool.submit(compare_sample, args, sample) for sample in samples]
        for job in concurrent.futures.as_completed(jobs):
            sample, differences = job.result()
            equal += not differences
            for group, text in differences:
                print(f"{sample.name[:16]} {text}")
            for group in {group for group, _ in differences}:
                groups[group].append(sample.name[:12])
    print(f"\n{equal} of {len(samples)} samples have equal reports")
    for group, names in sorted(groups.items(), key=lambda item: -len(item[1])):
        print(f"{len(names):5} {group}  {' '.join(names[:4])}")
    return int(equal != len(samples))


if __name__ == "__main__":
    sys.exit(main())
