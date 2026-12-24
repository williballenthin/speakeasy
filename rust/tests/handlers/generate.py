"""
Write the fixtures of the handler tests, from the Python version of Speakeasy.

python generate.py                          run scenarios.json.gz and write results.json.gz
python generate.py --select FILE [FILE ...]  first select the scenarios from larger sets (see select.py)

The format of the scenarios is that of tests/compare/handler_diff.py. ``sample`` is the name of a test program in
tests/bins without the suffix ``.xz``.

The scenarios run two times, in processes with a different time zone, hash seed and temporary directory. A difference
between the two is an error: remove the call from the scenarios.
"""

import argparse
import gzip
import json
import logging
import lzma
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

logging.disable(logging.CRITICAL)

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path[:0] = [str(ROOT), str(HERE.parent / "compare")]

from handler_diff import Session  # noqa: E402

SCENARIOS = HERE / "scenarios.json.gz"
RESULTS = HERE / "results.json.gz"
ENVIRONMENTS = [{"TZ": "UTC", "PYTHONHASHSEED": "1"}, {"TZ": "Asia/Kolkata", "PYTHONHASHSEED": "2"}]


def read_json(path: Path):
    return json.loads(gzip.decompress(path.read_bytes()))


def write_json(path: Path, value) -> None:
    """Write one item of a list on each line."""
    lines = ",\n".join(json.dumps(item, separators=(",", ":")) for item in value)
    path.write_bytes(gzip.compress(f"[\n{lines}\n]\n".encode(), 9, mtime=0))


def extract_sample(name: str, directory: Path) -> Path:
    path = directory / name / name
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(lzma.decompress((ROOT / "tests" / "bins" / f"{name}.xz").read_bytes()))
    return path


def normalize(value):
    """Remove the empty values and the texts of exceptions, and hide the text of the disassembler."""
    if isinstance(value, dict):
        return {
            key: "present" if key == "instruction" else normalize(item)
            for key, item in value.items()
            if item is not None and key != "exception"
        }
    return [normalize(item) for item in value] if isinstance(value, list) else value


def run_scenario(scenario: dict, directory: Path) -> dict:
    """Get the results of the steps, one for each step, and the events of the run."""
    session = Session({**scenario, "sample": str(extract_sample(scenario["sample"], directory))})
    try:
        results = [normalize(session.run_step(step)) for step in scenario["steps"]]
        events = [normalize(json.loads(event.model_dump_json())) for event in session.emu.curr_run.events]
        return {"results": results, "events": events}
    finally:
        session.se.shutdown()


def run_in_process(scenarios: Path, environment: dict[str, str]) -> list[dict]:
    with tempfile.TemporaryDirectory() as directory:
        output = Path(directory) / "results.json.gz"
        command = [sys.executable, "-B", __file__, "--input", str(scenarios), "--output", str(output)]
        subprocess.run(command, env={**os.environ, **environment, "TMPDIR": directory}, check=True)
        return read_json(output)


def write_results(scenarios: list[dict], output: Path) -> None:
    results = []
    with tempfile.TemporaryDirectory() as directory:
        for scenario in scenarios:
            result = run_scenario(scenario, Path(directory))
            result["results"] = [item for item in result["results"] if item is not None]
            results.append(result)
    write_json(output, results)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--select", nargs="+", type=Path, metavar="FILE", help="JSON files with lists of scenarios")
    parser.add_argument("--jobs", type=int, default=2, help="the number of processes of the selection")
    parser.add_argument("--input", type=Path, default=SCENARIOS, help=argparse.SUPPRESS)
    parser.add_argument("--output", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.output:
        write_results(read_json(args.input), args.output)
        return 0
    if args.select:
        from select_scenarios import select_scenarios

        write_json(SCENARIOS, select_scenarios(args.select, args.jobs))
    first, second = (run_in_process(SCENARIOS, environment) for environment in ENVIRONMENTS)
    if first != second:
        for index, (left, right) in enumerate(zip(first, second, strict=True)):
            for a, b in zip(left["results"] + left["events"], right["results"] + right["events"]):
                if a != b:
                    print(f"scenario {index}: the runs differ\n  {json.dumps(a)[:500]}\n  {json.dumps(b)[:500]}")
        return 1
    write_json(RESULTS, first)
    calls = Counter(step[2] for scenario in read_json(SCENARIOS) for step in scenario["steps"] if step[0] == "call")
    print(f"{len(first)} scenarios, {calls.total()} calls of {len(calls)} functions")
    print(f"{SCENARIOS.stat().st_size} + {RESULTS.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
