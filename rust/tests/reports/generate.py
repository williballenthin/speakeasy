"""
Write reports.json.gz: the reports of the Python version of Speakeasy for the programs in tests/bins.

Each case has its program, its configuration and its report. The report has these changes:

- `timestamp` and `emulation_total_runtime` are removed.
- The text of each `traceback` and `instruction` is replaced by "present": it comes from the source code of the emulator
  and from the disassembler.
- The instruction counts are removed (`instruction_count`, `tick` and `execs`), because the versions can count
  differently. The order of the events stays.
- Each payload in `data` is replaced by its size. Its key is the SHA-256 of its content, so the content is compared too.

The Python version takes the whole path of a driver as its name in `\\Driver`, because it splits a Windows path as a
path of the host. The generator corrects this, because the Rust version uses the name of the file, as Windows does.

Each case runs two times, in processes with a different time zone and hash seed. A value that differs between the two is
an error.
"""

import argparse
import base64
import gzip
import hashlib
import json
import logging
import lzma
import ntpath
import os
import subprocess
import sys
import zlib
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(ROOT))

from speakeasy import Speakeasy  # noqa: E402
from speakeasy.windows import objman  # noqa: E402

objman.os = SimpleNamespace(path=ntpath)

# No program reaches this limit.
INSTRUCTIONS = 20_000_000
ENVIRONMENTS = [{"TZ": "UTC", "PYTHONHASHSEED": "1"}, {"TZ": "Asia/Kolkata", "PYTHONHASHSEED": "2"}]
SMALL_REPORT = {
    "memory": {
        "accesses": False,
        "strings": False,
        "final_contents": False,
        "dynamic_code_contents": {"enabled": False},
        "freed_regions": False,
    },
    "code": {"coverage": False},
}
COUNTS = {"instruction_count", "tick", "execs"}
TEXTS = {"traceback", "instruction"}
VARIANTS = {
    "small": SMALL_REPORT,
    "no dispatch": {**SMALL_REPORT, "exceptions": {"dispatch": False}},
    "no stubs": {**SMALL_REPORT, "apis": {"stubs": False}},
    "no exports": {**SMALL_REPORT, "runs": {"exports": False, "children": False}},
}
PROGRAM_CONFIGS = {
    # The program starts itself again without end, and measures time with rdtsc after 49 API calls.
    "antidbg.exe": {
        "limits": {"instructions": INSTRUCTIONS, "api_calls": 49, "per_run_time": 0, "total_time": 0},
        "runs": {"children": False},
    },
}
# The Python version does not give the results of Windows for these programs. `tests/facade.rs` runs them.
FACADE_PROGRAMS = {"collided_unwind_x64.exe", "section_cases_x86.exe", "system_thread_x86.sys"}
CASES = [
    ("small", "al-khaser_x86.exe"),
    ("small", "window_cases_x86.exe"),
    ("no dispatch", "seh_cases_x64.exe"),
    ("no dispatch", "seh_cases_x86.exe"),
    ("no stubs", "unknown_import_x86.exe"),
    ("no exports", "parent_x86.exe"),
    ("no exports", "dll_test_x64.dll"),
    ("no exports", "wdm_test_x64.sys"),
]


def get_cases() -> list[dict]:
    names = sorted(path.name for path in (ROOT / "tests" / "bins").iterdir())
    programs = [name.removesuffix(".xz") for name in names if name.endswith(".xz") and len(name.split(".")[0]) != 64]
    programs = [name for name in programs if name not in FACADE_PROGRAMS]
    cases = [("default", program) for program in [*programs, "sc2.bin"]] + CASES
    return [
        {
            "variant": variant,
            "program": program,
            "config": {
                "limits": {"instructions": INSTRUCTIONS, "per_run_time": 0, "total_time": 0},
                **PROGRAM_CONFIGS.get(program, {}),
                **VARIANTS.get(variant, {}),
            },
        }
        for variant, program in cases
    ]


def read_program(name: str) -> bytes:
    path = ROOT / "tests" / "bins" / name
    return path.read_bytes() if path.exists() else lzma.decompress(path.with_name(f"{name}.xz").read_bytes())


def get_payload_size(key: str, payload: dict) -> int:
    content = zlib.decompress(base64.b64decode(payload["data"]))
    assert (payload["compression"], payload["encoding"]) == ("zlib", "base64")
    assert payload["size"] == len(content) and key == hashlib.sha256(content).hexdigest()
    return len(content)


def normalize(value):
    if isinstance(value, dict):
        return {
            key: "present" if key in TEXTS and item else normalize(item)
            for key, item in value.items()
            if key not in COUNTS
        }
    return [normalize(item) for item in value] if isinstance(value, list) else value


def run_case(case: dict) -> dict:
    se = Speakeasy(config=case["config"])
    try:
        data = read_program(case["program"])
        if case["program"].endswith(".bin"):
            se.run_shellcode(se.load_shellcode(arch="x64", data=data, filename=case["program"]))
        else:
            se.run_module(se.load_module(data=data, filename=case["program"]))
        report = json.loads(se.get_json_report())
    finally:
        se.shutdown()
    del report["timestamp"], report["emulation_total_runtime"]
    report["data"] = {key: get_payload_size(key, payload) for key, payload in (report.get("data") or {}).items()}
    return normalize(report)


def run_in_process(environment: dict[str, str], only: str) -> list[str]:
    """Get a line for each case, with the case and its report."""
    command = [sys.executable, "-B", __file__, "--print", "--only", only]
    done = subprocess.run(command, env={**os.environ, **environment}, stdout=subprocess.PIPE, text=True, check=True)
    return done.stdout.splitlines()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "--only", default="", help="run only the programs with this text in the name, and write no file"
    )
    parser.add_argument("--print", action="store_true", help="print the reports")
    args = parser.parse_args()
    if args.print:
        logging.disable(logging.CRITICAL)
        for case in get_cases():
            if args.only in case["program"]:
                print(json.dumps({**case, "report": run_case(case)}, separators=(",", ":")))
        return 0
    first, second = (run_in_process(environment, args.only) for environment in ENVIRONMENTS)
    failures = 0
    for line, other in zip(first, second, strict=True):
        case = json.loads(line)
        print(f"{case['variant']} {case['program']}: {len(line)} bytes, {len(gzip.compress(line.encode()))} compressed")
        if line != other:
            failures += 1
            at = next(i for i, (a, b) in enumerate(zip(line, other)) if a != b)
            print(f"the runs differ\n  {line[at - 200 : at + 100]}\n  {other[at - 200 : at + 100]}")
    if args.only or failures:
        return int(failures > 0)
    path = HERE / "reports.json.gz"
    path.write_bytes(gzip.compress(("[\n" + ",\n".join(first) + "\n]\n").encode(), 9, mtime=0))
    print(f"{len(first)} reports, {path.stat().st_size} bytes")
    return 0


if __name__ == "__main__":
    sys.exit(main())
