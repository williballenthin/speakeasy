"""
Run the command line of the Python version and of the Rust version, and print each difference.

Each case runs in a new directory with the same input files. The script compares the exit code, the standard output, the
standard error and the files that the program writes. It removes only the times, the paths of the signature files, the
source line of a Python warning, and the Python tracebacks that ``--verbose`` adds. If the time ends the emulation, it
also removes the instruction counts. In a terminal, it compares the characters and the styles of the screen.
"""

import argparse
import concurrent.futures
import contextlib
import difflib
import fcntl
import io
import json
import lzma
import os
import pty
import re
import shutil
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests"))

from pe_builder import build_pe  # noqa: E402

LONG_NAME = "x" * 300
TIMEOUT = 120


def make_calls(*functions):
    """Get code that calls imports without arguments, then returns."""

    def make(base, iat):
        calls = (b"\xff\x15" + struct.pack("<I", base + iat[function]) for function in functions)
        return b"".join(calls) + b"\xc3"

    return make


def make_dropper(base, iat):
    r"""Get code that creates C:\out.txt and C:\sub\out.txt, and writes 4 bytes to each file."""
    data = base + 0x2000
    code = b""
    for name in (0, 0x40):
        code += b"\x6a\x00" * 2 + b"\x6a\x02" + b"\x6a\x00" * 2 + b"\x68" + struct.pack("<I", 0x40000000)
        code += b"\x68" + struct.pack("<I", data + name)
        code += b"\xff\x15" + struct.pack("<I", base + iat["kernel32.dll", "CreateFileA"])
        code += b"\x6a\x00\x68" + struct.pack("<I", data + 0x30) + b"\x6a\x04\x68" + struct.pack("<I", data + 0x20)
        code += b"\x50\xff\x15" + struct.pack("<I", base + iat["kernel32.dll", "WriteFile"])
    return code + b"\xc3"


def make_files():
    """Get the input files by name."""
    names = b"C:\\out.txt".ljust(0x20, b"\0") + b"data".ljust(0x20, b"\0") + b"C:\\sub\\out.txt".ljust(0x20, b"\0")
    files = {
        "ret.exe": build_pe(text=b"\xc3")[0],
        "ret64.exe": build_pe(64, text=b"\xc3")[0],
        "spin.exe": build_pe(text=b"\xeb\xfe")[0],
        "fault.exe": build_pe(text=b"\xa1\x00\x00\x00\x00\xc3")[0],
        "dotnet.exe": build_pe(data=b"\0" * 0x48, extra_dirs={14: (0x2000, 0x48)})[0],
        "version.exe": build_pe(
            text=make_calls(("kernel32.dll", "GetVersion")), imports={"kernel32.dll": ["GetVersion"]}
        )[0],
        "dropper.exe": build_pe(text=make_dropper, data=names, imports={"kernel32.dll": ["CreateFileA", "WriteFile"]})[
            0
        ],
        "text.txt": b"not a PE",
        "empty.bin": b"",
        "mz.exe": b"MZ",
        "arm.exe": bytearray(build_pe(text=b"\xc3")[0]),
        "loop.bin": b"\xeb\xfe",
        "ret.bin": b"\x31\xc0\x40\xc3",
        "invalid.bin": b"\x0f\x0b",
        "bad.json": b'{"a": 1,\n  bad}',
        "crlf.json": b'{"a": 1,\r\n\r\n  bad}',
        "bom.json": b"\xef\xbb\xbf{}",
        "empty.json": b"",
        "utf8.json": b'{"a": "\xff"}',
        "utf8_2.json": b'{"a": "\xe2\x82"}',
        "utf8_3.json": b'{"a": "\xe2\x82',
        "list.json": b"[]",
        "type.json": b'{"limits": {"per_run_time": "x"}, "unknown": 1}',
        "limits.json": b'{"limits": {"instructions": 100}}',
        "myfile.txt": b"next to the input",
        "groups.json": b'{"runs": {"exports": false}, "memory": {"accesses": false}, "system": {"hostname": "file"}}',
        "command.json": b'{"process": {"command_line": "a.exe b"}}',
    }
    offset = struct.unpack_from("<I", files["arm.exe"], 0x3C)[0]
    struct.pack_into("<H", files["arm.exe"], offset + 4, 0x1C0)
    for path in (
        "dll_test_x86.dll",
        "dll_test_x64.dll",
        "wdm_test_x86.sys",
        "wdm_test_x64.sys",
        "argv_test_x86.exe",
        "file_access_test_x86.exe",
        "parent_x86.exe",
        "seh_test_x86.exe",
    ):
        files[path] = lzma.decompress((ROOT / "tests/bins" / f"{path}.xz").read_bytes())
    return files


FILES = make_files()

ARGUMENT_CASES = [
    [],
    ["-h"],
    ["--help"],
    ["--version"],
    ["--dump-default-config"],
    ["--dump-default-config", "-t", "missing"],
    ["-hv"],
    ["-vh"],
    ["-vkh"],
    ["-v"],
    ["-vx"],
    ["-vx", "-t", "ret.exe"],
    ["-t"],
    ["-t", "-v"],
    ["-t", "--", "ret.exe"],
    ["--", "-t", "ret.exe"],
    ["ret.exe"],
    ["a", "b c", "-t", "x", "d"],
    ["-t", "missing.exe"],
    ["-tmissing.exe"],
    ["-t=missing.exe"],
    ["-t="],
    ["--target=missing.exe"],
    ["--target="],
    ["--target", ""],
    ["--targ", "x"],
    ["--unknown"],
    ["--unknown=3", "--unknown2", "3"],
    ["-x"],
    ["-"],
    ["-1"],
    ["-t", "-1"],
    ["-t", "-1.5"],
    ["-t", "-a b"],
    ["-t", "-1a"],
    ["-v="],
    ["-v=1"],
    ["-v-"],
    ["-v-k"],
    ["-k=1"],
    ["-kk"],
    ["--verbose=1"],
    ["--verbose="],
    ["--no-mp=1"],
    ["--runs-exports=1"],
    ["--runs-exports", "--no-runs-exports"],
    ["--arch", "arm"],
    ["--arch", "ARM"],
    ["--arch", ""],
    ["--arch", "X86"],
    ["--arch=x64", "--raw"],
    ["--raw"],
    ["--raw", "--version"],
    ["--arch", "bad", "--version"],
    ["--version", "--arch", "bad"],
    ["--raw-offset", "zz"],
    ["--raw-offset", "010"],
    ["--raw-offset", "0x10"],
    ["--raw-offset", "-5"],
    ["--raw-offset", "1.5"],
    ["--entry-point", ""],
    ["--entry-point", "it's"],
    ["--entry-point", "0b11"],
    ["--gdb-port", "x"],
    ["--gdb-port", "0x10"],
    ["--gdb-port", "1_0"],
    ["--gdb-port", " 7 "],
    ["--limits-per-run-time", "x"],
    ["--limits-per-run-time", "nan", "-t", "x"],
    ["--limits-per-run-time", "inf", "-t", "x"],
    ["--limits-per-run-time", "-1"],
    ["--limits-per-run-time=-1"],
    ["--limits-instructions", "0x"],
    ["--limits-instructions", "0x10"],
    ["--limits-instructions", "-0x10"],
    ["--limits-instructions", "1.0"],
    ["--process-env", "x"],
    ["--process-env", "=x"],
    ["--process-env", "x="],
    ["--process-env"],
    ["--network-dns-names", "a=1", "--network-dns-names", "b"],
    ["--system-start-time", "yesterday", "-t", "x"],
    ["--argv", "a 'b", "-t", "x"],
    ["--argv", "a \\", "-t", "x"],
    ["--argv", "a 'b c'", "--process-command-line", "x", "-t", "x"],
    ["-c", "missing.json"],
    ["-c", "."],
    ["-c", ""],
    ["-c", "bad.json"],
    ["-c", "crlf.json"],
    ["-c", "bom.json"],
    ["-c", "empty.json"],
    ["-c", "utf8.json"],
    ["-c", "utf8_2.json"],
    ["-c", "utf8_3.json"],
    ["-c", "list.json"],
    ["-c", "type.json"],
    ["-c", "command.json", "--argv", "x"],
    ["-V", "missing:c:\\x"],
    ["-V", "x"],
    ["-V", ""],
    ["-V", ".:c:\\x", "-V", "bad"],
    ["-t", ".", "-o", "x"],
    ["-t", "ret.exe", "-o", "."],
    ["-t", "ret.exe", "-o", "missing/x"],
    ["-t", "ret.exe", "-o", "missing/../x/y"],
    ["-t", "ret.exe", "-o", "/nonexistent/r.json"],
    ["-t", "ret.exe", "--dropped-files-path", "/nonexistent/d.zip"],
    ["-t", "ret.exe", "--dropped-files-path", "."],
]

RUN_CASES = [
    ["-t", "ret.exe"],
    ["-t", "ret64.exe"],
    ["-t", "ret.exe", "-o", "report.json"],
    ["-t", "ret.exe", "-v"],
    ["-t", "ret.exe", "--no-auto-mount"],
    ["-t", "ret.exe", "--argv", "a 'b c'"],
    ["-t", "ret.exe", "--entry-point", "0x1000"],
    ["-t", "ret.exe", "--entry-point", "0"],
    ["-t", "ret.exe", "--entry-point", "-1"],
    ["-t", "ret.exe", "-V", ".:c:\\guest", "-v"],
    ["-t", "ret.exe", "-o", LONG_NAME],
    ["-t", "ret.exe", "--dropped-files-path", "d.zip"],
    ["-t", "ret.exe", "--limits-total-time", "0", "--limits-per-run-time", "0"],
    ["-t", "fault.exe"],
    ["-t", "spin.exe", "--limits-instructions", "100"],
    ["-t", "spin.exe", "-c", "limits.json"],
    ["-t", "spin.exe", "--limits-per-run-time", "0.5"],
    ["-t", "version.exe"],
    ["-t", "dropper.exe", "--dropped-files-path", "d.zip"],
    ["-t", "dropper.exe", "--dropped-files-path", LONG_NAME, "-o", "report.json"],
    ["-t", "dotnet.exe", "-o", "report.json"],
    ["-t", "dotnet.exe", "-v"],
    ["-t", "text.txt"],
    ["-t", "empty.bin"],
    ["-t", "mz.exe"],
    ["-t", "arm.exe"],
    ["-t", "dll_test_x86.dll"],
    ["-t", "dll_test_x86.dll", "--no-runs-exports"],
    ["-t", "wdm_test_x86.sys", "--no-runs-exports"],
    ["-t", "wdm_test_x64.sys", "--no-runs-exports"],
    ["-t", "dll_test_x86.dll", "-c", "groups.json"],
    ["-t", "dll_test_x86.dll", "-c", "groups.json", "--runs-exports", "--memory-accesses", "--system-hostname", "flag"],
    ["-t", "dll_test_x64.dll", "-v"],
    ["-t", "seh_test_x86.exe", "-v"],
    ["-t", "parent_x86.exe"],
    ["-t", "parent_x86.exe", "--no-runs-children"],
    ["-t", "argv_test_x86.exe", "--argv", "a 'b c' \"d\\\\e\" ''"],
    ["-t", "file_access_test_x86.exe", "--process-current-dir", "c:\\"],
    ["-t", "file_access_test_x86.exe", "--process-current-dir", "c:\\", "--no-auto-mount"],
    ["-t", "file_access_test_x86.exe", "--no-auto-mount", "-V", "text.txt:c:\\myfile.txt"],
    ["-t", "ret.exe", "-o", "/dev/full"],
    ["-t", "ret.bin", "--raw", "--arch", "x86"],
    ["-t", "ret.bin", "--raw", "--arch", "AMD64", "--raw-offset", "2"],
    ["-t", "ret.bin", "--raw", "--arch", "x86", "--raw-offset", "-1"],
    ["-t", "ret.bin", "--raw", "--arch", "x86", "--raw-offset", "0x1000000"],
    ["-t", "invalid.bin", "--raw", "--arch", "x86"],
    ["-t", "empty.bin", "--raw", "--arch", "x86"],
    ["-t", "loop.bin", "--raw", "--arch", "x64", "--limits-instructions", "10"],
    ["-t", "ret.exe", "--gdb", "--gdb-host", "256.1.1.1"],
    ["-t", "ret.exe", "--gdb", "--gdb-host", "192.0.2.1"],
]


def normalize_report(report):
    report = dict(report)
    report["emulation_total_runtime"] = report["timestamp"] = 0
    return report


def normalize_error(text):
    """Remove the times and the tracebacks from the log."""
    lines = []
    is_traceback = False
    text = re.sub(r"^/\S+:\d+: UserWarning: (.*)\n  .*", r"\1", text, flags=re.MULTILINE)
    for line in text.splitlines():
        # The chain of a traceback has empty lines, and other text at the start of a line.
        if line in (
            "emulation failed",
            "report generation failed",
            "dropped files archive failed",
            "report write failed",
        ):
            is_traceback = True
            lines.append(line)
            continue
        is_traceback = is_traceback and not line.startswith(("*", "error: "))
        if not is_traceback:
            lines.append(re.sub(r"^(Loaded \d+ API signatures .*) from .*", r"\1", line))
    return "\n".join(lines)


def describe_archive(data):
    """Get the members of an archive, without their times."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        fields = "filename flag_bits compress_type create_system create_version extract_version external_attr".split()
        return [
            {**{name: getattr(info, name) for name in fields}, "data": archive.open(info).read().decode("latin-1")}
            for info in archive.infolist()
        ]


def remove_counts(report):
    """Remove the instruction counts, which depend on the speed of the processor when the time ends the emulation."""
    return re.sub(r'("(?:instruction_count|execs)": )\d+', r"\g<1>0", report)


def get_output(data):
    text = data.decode()
    try:
        value = json.loads(text)
    except ValueError:
        return text
    if isinstance(value, dict) and "emulation_total_runtime" in value:
        value = normalize_report(value)
        # An event has a time.
        text = json.dumps(value, indent=1)
        return re.sub(r'("(?:tick|execution_elapsed|instr_count)": )[\d.]+', r"\g<1>0", text)
    return text


def run_timed_case(program, args, action=None):
    return {name: remove_counts(value) for name, value in run_case(program, args, None, action).items()}


def run_case(program, args, columns=None, action=None):
    with tempfile.TemporaryDirectory(prefix="cli_diff_") as directory:
        # The paths in the output must have the same length in both versions.
        work = Path(directory) / "work"
        work.mkdir()
        for name, data in FILES.items():
            (work / name).write_bytes(data)
        environment = {name: value for name, value in os.environ.items() if name != "COLUMNS"}
        if columns is not None:
            environment["COLUMNS"] = str(columns)
        process = subprocess.Popen(
            [program, *args],
            cwd=work,
            env=environment,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if action is not None:
            action(process)
        try:
            output, error = process.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            process.kill()
            output, error = process.communicate()
            error += b"\ncli_diff: killed after a timeout"
        result = {
            "exit code": process.returncode,
            "stdout": get_output(output),
            "stderr": normalize_error(error.decode()),
        }
        for path in sorted(work.iterdir()):
            if path.name not in FILES:
                data = path.read_bytes()
                is_archive = data.startswith(b"PK")
                result[path.name] = json.dumps(describe_archive(data), indent=1) if is_archive else get_output(data)
        return {name: str(value).replace(directory, "<directory>") for name, value in result.items()}


STYLE = re.compile(r"\x1b\[([\d;]*)m")


def parse_screen(text):
    """Get the characters of a terminal with their styles."""
    lines = []
    styles = frozenset()
    for line in text.replace("\r\n", "\n").split("\n"):
        cells = []
        position = 0
        while position < len(line):
            if match := STYLE.match(line, position):
                codes = [code for code in match[1].split(";") if code]
                styles = frozenset() if codes in ([], ["0"]) else styles | set(codes)
                position = match.end()
                continue
            cells.append(line[position] + ("" if not styles else f"<{','.join(sorted(styles))}>"))
            position += 1
        lines.append("".join(cells))
    return "\n".join(lines)


@contextlib.contextmanager
def make_directory(key):
    """Make a temporary directory that has the same path in both programs, because a path wraps at the same columns."""
    directory = Path(tempfile.gettempdir()) / f"cli_diff_{zlib.crc32(repr(key).encode()):08x}"
    directory.mkdir()
    try:
        yield str(directory)
    finally:
        shutil.rmtree(directory)


def remove_resource_paths(screen):
    """Remove the messages about the signature files, because only Python has these files."""
    lines = []
    is_removed = False
    for line in screen.splitlines():
        is_removed = line.startswith("Loaded ") or (is_removed and not line.startswith("* "))
        if not is_removed:
            lines.append(line)
    return "\n".join(lines)


def run_in_terminal(program, args, width, variables):
    """Run a program with a terminal as its standard error, and get the screen."""
    with make_directory((args, width, variables)) as directory:
        for name, data in FILES.items():
            (Path(directory) / name).write_bytes(data)
        master, slave = pty.openpty()
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("4H", 40, width, 0, 0))
        environment = {**os.environ, "TERM": "xterm-256color", **variables}
        process = subprocess.Popen(
            [program, *args], cwd=directory, env=environment, stdin=slave, stdout=subprocess.PIPE, stderr=slave
        )
        os.close(slave)
        with concurrent.futures.ThreadPoolExecutor() as executor:
            output = executor.submit(process.stdout.read)
            data = b""
            while True:
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    break
                if not chunk:
                    break
                data += chunk
            output.result()
        os.close(master)
        code = process.wait()
        return {"exit code": str(code), "screen": remove_resource_paths(parse_screen(data.decode()))}


def interrupt(process):
    time.sleep(6)
    process.send_signal(signal.SIGINT)


def kill_child(process):
    time.sleep(6)
    children = Path(f"/proc/{process.pid}/task/{process.pid}/children").read_text().split()
    # The child process of the emulation starts last.
    os.kill(int(children[-1]), signal.SIGKILL)


def compare(name, run, programs, show_equal):
    """Print the differences of one case. Return whether both programs gave the same result."""
    try:
        results = [run(program) for program in programs]
    except Exception as error:
        raise RuntimeError(f"case failed: {name}") from error
    lines = []
    for key in sorted(results[0].keys() | results[1].keys()):
        expected, actual = (result.get(key, "<missing>").splitlines() for result in results)
        lines += difflib.unified_diff(expected, actual, f"python {key}", f"rust {key}", lineterm="", n=1)
    if lines or show_equal:
        sys.stdout.write("\n".join([f"{'DIFFERENT' if lines else 'equal'}: {name}", *lines[:60], ""]))
        sys.stdout.flush()
    return not lines


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path, help="Path of the Rust program. Its name must be speakeasy.")
    parser.add_argument("--python", type=Path, default=Path(sys.executable).with_name("speakeasy"))
    parser.add_argument("--groups", default="arguments,help,runs,terminal,signals")
    parser.add_argument("--filter", default="", help="Run only the cases that have this text.")
    parser.add_argument("-j", "--jobs", type=int, default=2)
    parser.add_argument("-v", "--verbose", action="store_true", help="Print also the cases without a difference.")
    args = parser.parse_args()

    cases = []

    def add(group, name, run):
        name = f"{group}: {name}"
        if group in args.groups.split(",") and args.filter in name:
            cases.append((name, run))

    for case in ARGUMENT_CASES:
        add("arguments", case, lambda program, case=case: run_case(program, case))
    for columns in ("", "0", "x", *map(str, (1, 13, 20, 24, 30, 41, 57, 64, 79, 81, 100, 133, 200, 1000, 100000))):
        add("help", columns, lambda program, columns=columns: run_case(program, ["--help"], columns))
        add("help", f"{columns} error", lambda program, columns=columns: run_case(program, ["-x"], columns))
    for case in RUN_CASES:
        run = run_timed_case if "0.5" in case else run_case
        add("runs", case, lambda program, case=case, run=run: run(program, case))
        if "-o" not in case and "--gdb" not in case:
            add("runs", [*case, "--no-mp"], lambda program, case=case, run=run: run(program, [*case, "--no-mp"]))
    for width in (0, 20, 45, 80, 200):
        for variables in ({}, {"NO_COLOR": "1"}, {"TERM": "dumb"}, {"FORCE_COLOR": ""}, {"COLUMNS": "50"}):
            for case in (["-t", "ret.exe", "-v"], ["-t", "text.txt"], ["-t", "fault.exe", "--process-env", "a=b\tc"]):
                add(
                    "terminal",
                    (width, variables, case),
                    lambda program, case=case, width=width, variables=variables: run_in_terminal(
                        program, case, width, variables
                    ),
                )
    loop = ["-t", "loop.bin", "--raw", "--arch", "x86", "--limits-per-run-time", "0"]
    limit = ["--limits-total-time", "4"]
    endless = [*loop, "--limits-total-time", "0"]
    for name, command, action in (
        ("timeout", [*loop, *limit], None),
        ("timeout, no child", [*loop, *limit, "--no-mp"], None),
        ("interrupt", endless, interrupt),
        ("killed child", endless, kill_child),
    ):
        add("signals", name, lambda program, command=command, action=action: run_timed_case(program, command, action))

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as executor:
        programs = (args.python, args.rust)
        results = list(executor.map(lambda case: compare(*case, programs, args.verbose), cases))
    sys.stdout.write(f"{sum(results)} of {len(results)} cases are equal\n")
    return 0 if all(results) else 1


if __name__ == "__main__":
    sys.exit(main())
