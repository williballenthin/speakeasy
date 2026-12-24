"""
Write the expected values of the report tests, from the Python version of Speakeasy.

python generate.py                          write models.json, profiler.json and rng.json
python generate.py --report NAME FILE...    also add an emulation report, a JSON file or a .json.gz file
"""

import argparse
import gzip
import hashlib
import json
import random
import typing
import uuid
import zlib
from pathlib import Path
from types import SimpleNamespace

from pydantic import BaseModel
from speakeasy.config import CodeConfig, MemoryConfig
from speakeasy.profiler import MemAccess, Profiler, Run
from speakeasy.profiler_events import (
    ApiArg,
    ApiArgType,
    EventType,
    KnownEvent,
    NetTrafficProtocol,
    NetTrafficType,
    StackEntry,
    TracePosition,
)
from speakeasy.report import (
    AccessType,
    ApiLoop,
    ErrorInfo,
    ErrorType,
    FileManifestEntry,
    FileType,
    LoadedModule,
    MemoryRegion,
    Report,
    RunReport,
    RunType,
)

HERE = Path(__file__).resolve().parent
TEXT = 'C:\\dir\\"é☃😀" \x00\x01\x08\x09\x0a\x0c\x0d\x1f\x7f\u2028</script>'


def fill(schema: dict, defs: dict, full: bool) -> typing.Any:
    """Make a value for a schema: with all the properties, or with only the required ones."""
    if "$ref" in schema:
        return fill(defs[schema["$ref"].split("/")[-1]], defs, full)
    if "const" in schema:
        return schema["const"]
    if "enum" in schema:
        return schema["enum"][-1 if full else 0]
    if "anyOf" in schema:
        return fill(schema["anyOf"][0], defs, full)
    if schema["type"] == "object" and "properties" in schema:
        required = schema.get("required", [])
        properties = schema["properties"].items()
        return {n: fill(p, defs, full) for n, p in properties if full or n in required or "const" in p}
    if schema["type"] == "object":
        value = fill(schema["additionalProperties"], defs, full)
        return {"b": value, "a": value} if full else {}
    if schema["type"] == "array":
        return [fill(schema["items"], defs, full)] * 2 if full else []
    if schema["type"] == "string":
        if "pattern" in schema:
            return "0xffffffffffffffff" if full else "0x0"
        return TEXT if full else ""
    return {"integer": 2**32 - 1 if full else 0, "number": 12.034, "boolean": full}[schema["type"]]


def get_models() -> dict[str, str]:
    schema = Report.model_json_schema(mode="serialization")
    defs = schema["$defs"]
    event_schemas = {name: value for name, value in defs.items() if name.endswith("Event")}
    unknown = {
        "pos": {"tid": 1, "pid": 2},
        "event": "new_event",
        "z": None,
        "a": {"b": None, "c": 1.5, "d": [None, 2**64 - 1, -1, True]},
        "size": 3,
    }
    models = {}
    for full in (False, True):
        properties = {
            name: value for name, value in schema["properties"].items() if name not in ("runs", "report_version")
        }
        report = fill({**schema, "properties": properties, "required": list(properties)}, defs, full)
        run_schema = defs["RunReport"]
        run_properties = {name: value for name, value in run_schema["properties"].items() if name != "events"}
        run = fill({**run_schema, "properties": run_properties}, defs, full)
        run["events"] = [fill(value, defs, full) for name, value in event_schemas.items() if name != "UnknownEvent"]
        run["events"].append(unknown)
        report["runs"] = [run]
        models["full" if full else "minimal"] = Report.model_validate(report).model_dump_json(exclude_none=True)
    assert len(event_schemas) == len(typing.get_args(typing.get_args(KnownEvent)[0])) + 1

    pos = TracePosition(tid=0, pid=0)
    args = [ApiArg(type=value, value=1 << (31 * i), display="") for i, value in enumerate(ApiArgType)]
    traffic = {"event": "net_traffic", "pos": pos, "server": "", "port": 0, "proto": "tcp"}
    events: list[typing.Any] = [{"event": "api", "pos": pos, "api_name": "a.b", "args": args}]
    events += [{**traffic, "proto": value} for value in NetTrafficProtocol]
    events += [{**traffic, "type": value} for value in NetTrafficType]
    enums = Report(
        emulation_total_runtime=0,
        timestamp=0,
        errors=[ErrorInfo(type=value) for value in [*ErrorType, "new_error"]]
        + [ErrorInfo(type=ErrorType.INVALID_READ, access_type=value) for value in AccessType],
        runs=[
            RunReport(type=value, start_address=0, events=events if value == RunType.CALL else []) for value in RunType
        ],
    )
    models["enums"] = enums.model_dump_json(exclude_none=True)
    for value in FileType:
        report = Report(emulation_total_runtime=0, timestamp=0, file_type=value)
        models[f"file_type_{value.value}"] = report.model_dump_json(exclude_none=True)
    models["full_indent"] = Report.model_validate_json(models["full"]).model_dump_json(exclude_none=True, indent=4)

    entry = FileManifestEntry(path=TEXT, file_name="a.bin", size=3, sha256="00")
    models["manifest_entry"] = entry.model_dump_json(indent=4, exclude_none=True)
    return models


def record_all(memory: MemoryConfig | None = None, code: CodeConfig | None = None) -> Profiler:
    """Record each kind of event, the repeats that the profiler merges, and two runs. The Rust test does the same."""
    profiler = Profiler(memory, code)
    profiler.start_time = 1700000000.75
    profiler.runtime = 1.0625
    explorer = SimpleNamespace(id=2, path="C:\\Windows\\explorer.exe", cmdline="")
    sample = SimpleNamespace(id=3, path="C:\\sample.exe", cmdline="sample.exe -x")
    child = SimpleNamespace(id=9, path="C:\\child.exe", cmdline="child.exe")
    meta = {"path": "sample.exe", "sha256": "00", "size": 5, "arch": "x86", "file_type": "exe"}
    profiler.add_input_metadata(meta)
    meta["image_base"] = 0x400000
    meta["pid"] = 3
    profiler.record_error_event(ErrorInfo(type=ErrorType.INVALID_IMAGE, context_summary="bad section"))
    profiler.strings["ansi"] = ["one", "é"]
    profiler.decoded_strings["unicode"] = ["two"]

    run = Run()
    run.type = RunType.MODULE_ENTRY
    run.name = ""
    run.start_addr = 0x401000
    run.args = [0x10000, 0]
    run.process_context = sample
    run.thread = SimpleNamespace(tid=4, process=sample)
    run.instr_cnt = 77
    run.return_value = 0
    profiler.add_run(run)

    def pos(tick: int) -> TracePosition:
        return TracePosition(tick=tick, tid=4, pid=3, pc=0x401000 + tick)

    def string_arg(value: int, display: str) -> list[ApiArg]:
        return [ApiArg(name="lpString", type="str", value=value, display=display)]

    def api(tick: int, name: str, ret: int | None, args: list[ApiArg], return_address: int | None, dedupe: bool = True):
        profiler.record_api_event(run, pos(tick), name, ret, args, deduplicate=dedupe, return_address=return_address)

    api(1, "kernel32.lstrlenA", 3, string_arg(0x2000, "abc"), 0x401010)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abc"), 0x401010)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abd"), 0x401010)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abc"), 0x401020)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abc"), 0x401010)
    api(1, "kernel32.lstrlenA", 4, string_arg(0x3000, "abc"), 0x401010)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abc"), 0x401010)
    api(1, "kernel32.lstrlenA", 3, string_arg(0x3000, "abc"), 0x401010, False)
    api(2, "kernel32.Sleep", None, [], None)
    profiler.record_dynamic_code(run, pos(3), "api.VirtualAlloc", 0x500000, 0x1000, b"\x90" * 64)
    profiler.record_dynamic_code(run, pos(4), "api.VirtualAlloc", 0x500000, 0x1000, b"\x91" * 64)
    api(2, "kernel32.Sleep", None, [], None)
    api(2, "kernel32.Sleep", None, [], None)
    snapshots = [
        profiler.record_dynamic_code_snapshot(run, pos(5), 0x500000, b"\x90" * 64),
        profiler.record_dynamic_code_snapshot(run, pos(6), 0x500000, b"\x92" * 64),
        profiler.record_dynamic_code_snapshot(run, pos(7), 0x500000, b"\x90" * 64),
    ]
    assert snapshots == [False, True, True]
    profiler.record_dynamic_code_limit(run, 0x500000)
    profiler.record_dynamic_code(run, pos(8), None, 0x4F0000, 0x10, None)
    api(2, "kernel32.Sleep", None, [], None)

    for i, event_type in enumerate(EventType):
        name = event_type.value
        if name.startswith(("file_", "directory_")):
            profiler.record_file_access_event(run, pos(10 + i), "C:\\a", event_type)
            profiler.record_file_access_event(
                run, pos(10 + i), "C:\\a", event_type, b"12", 0x80, "CREATE_ALWAYS", ["R", "W"], 0x7000, 2
            )
            profiler.record_file_access_event(run, pos(10 + i), "C:\\a", event_type, b"3" * 2000, 0x84, [], [], 0, 2000)
            profiler.record_file_access_event(run, pos(10 + i), "C:\\b", event_type, data=b"", size=0)
        elif name.startswith("reg_"):
            profiler.record_registry_access_event(run, pos(10 + i), "HKLM\\a", event_type)
            profiler.record_registry_access_event(
                run, pos(10 + i), "HKLM\\a", event_type, "v", b"4" * 2000, 0x90, ["O"], "KEY_READ", 0x7100, 2000
            )
        elif name.startswith(("process_", "mem_", "thread_")):
            for target in (sample, explorer, child):
                details = {"base": 0x600000, "size": 6, "permissions": "rw-", "data": b"567890"}
                details |= {"start_address": 0x601000, "param": 1, "tid": 12 if target is child else None}
                profiler.record_process_event(run, pos(10 + i), target, event_type, details)
    profiler.record_process_event(run, pos(40), sample, EventType.MEM_READ, {"base": 1, "size": 0, "data": b""})

    for ip in ("", "", "10.0.0.1", "10.0.0.1"):
        profiler.record_dns_event(run, pos(41), "example.com", ip)
    for port, headers, secure in ((80, "GET /", False), (80, "GET /", False), (443, "GET /", True), (80, "", False)):
        profiler.record_http_event(run, pos(42), "example.com", port, headers, b"body" * 5000, secure)
    profiler.record_network_event(run, pos(43), "10.0.0.1", 53)
    profiler.record_network_event(
        run, pos(44), "10.0.0.1", 53, NetTrafficType.DATA_OUT, NetTrafficProtocol.UDP, b"dns", "winsock.send"
    )
    profiler.record_module_load_event(run, pos(45), "urlmon.dll", "C:\\urlmon.dll", 0x70000000, 0x1000)
    stack = [StackEntry(offset=0, value=1), StackEntry(offset=4)]
    profiler.record_exception_event(run, pos(46), None, 0xC0000005, 0x401500, {"eip": 1, "eax": 2})
    profiler.record_exception_event(
        run, pos(47), "int3", 0x80000003, 0x401500, {"eip": 1}, 0x10, "sample.exe", 0x2F, stack
    )

    run.region_access = {0x402000: MemAccess(0x402000, None, 16), 0x401000: MemAccess(0x401000, None, 16)}
    run.region_access[0x402000].reads = 3
    run.region_access[0x401000].execs = 77
    run.sym_access = {0x77002000: MemAccess(sym="kernel32.b"), 0x77001000: MemAccess(sym="kernel32.a")}
    run.sym_access[0x77001000].writes = 1
    run.coverage = {0x401010, 0x401000, 0x77001000}
    files = [("C:\\d.bin", b"payload"), ("C:\\empty.bin", b""), ("C:\\large.bin", b"A" * (10 * 1024 * 1024 + 1))]
    dropped = [
        SimpleNamespace(
            path=path, get_contents=lambda data=data: data, get_hash=lambda data=data: hashlib.sha256(data).hexdigest()
        )
        for path, data in files
    ]
    profiler.record_dropped_files_event(run, dropped)
    data_ref = profiler.artifact_store.put_bytes(b"image")
    profiler.artifact_store.put_bytes(b"not in the report")
    region = MemoryRegion(base=0x400000, size=5, permissions="r--", tag="emu.module", module="sample.exe")
    run.memory_regions = [{**region.model_dump(), "section": "headers", "freed": False, "data_ref": data_ref}]
    run.loaded_modules = [LoadedModule(name="sample.exe", path="C:\\sample.exe", base=0x400000, size=5).model_dump()]

    injected = Run()
    injected.type = RunType.THREAD
    injected.name = "remote"
    injected.start_addr = 0x601000
    injected.process_context = explorer
    injected.error = ErrorInfo(type=ErrorType.INVALID_READ, pc=0x601000)
    profiler.add_run(injected)
    return profiler


def get_api_loop() -> ApiLoop | None:
    run = Run()
    for i in range(3):
        for site in range(20):
            for _ in range(site % 3 if i == 2 else 1):
                run.api_loop.record((f"a.f{site}", site or None), TracePosition(seq=i * 100 + site, tid=1, pid=2))
    return run.api_loop.get_loop()


def get_profiler() -> dict[str, typing.Any]:
    nothing = MemoryConfig(accesses=False, strings=False, dynamic_code_contents={"enabled": False})
    return {
        "all": record_all().get_json_report(),
        "nothing": record_all(nothing, CodeConfig(coverage=False)).get_json_report(instructions_counted=False),
        "api_loop": get_api_loop().model_dump_json(exclude_none=True),
        "compressed": {
            name: hashlib.sha256(zlib.compress(data)).hexdigest() for name, data in get_compression_inputs().items()
        },
        "rounded": {repr(x): round(x, 3) for x in (0.0625, 0.0005, 0.0015, 2.6755, 1.0005, 1e-9, 86400.12345)},
    }


def get_compression_inputs() -> dict[str, bytes]:
    noise = random.Random(1).randbytes(300_000)
    return {
        "empty": b"",
        "zeros": bytes(1 << 20),
        "noise": noise,
        "text": b"".join(b"%d, " % (i * i % 7919) for i in range(200_000)),
        "mixed": b"".join(noise[i : i + 700] + bytes(300) + noise[i : i + 200] for i in range(0, 300_000, 700)),
    }


def get_rng() -> list[dict]:
    cases = []
    for seed in (0, 1, -1, 1337, 2**31, 2**32 - 1, 2**32, 2**63, -(2**63), 0x123456789ABCDEF0123456789ABC):
        rng = random.Random(seed)
        case = {"seed": str(seed), "randbytes": [[n, rng.randbytes(n).hex()] for n in (1, 0, 2, 3, 4, 5, 16, 63, 3000)]}
        guid = uuid.UUID(bytes=rng.randbytes(16), version=4)
        cases.append({**case, "uuid4": guid.bytes.hex(), "uuid4_le": guid.bytes_le.hex()})
    return cases


def add_report(name: str, path: Path) -> None:
    """Store a report without the path of the sample on the host."""
    data = path.read_bytes()
    report = Report.model_validate_json(gzip.decompress(data) if path.suffix == ".gz" else data)
    report.path = "sample.bin"
    text = report.model_dump_json(exclude_none=True)
    (HERE / "reports" / f"{name}.json.gz").write_bytes(gzip.compress(text.encode(), mtime=0))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--report", nargs=2, action="append", default=[], metavar=("NAME", "FILE"))
    args = parser.parse_args()
    values: dict[str, BaseModel | typing.Any] = {
        "models": get_models(),
        "profiler": get_profiler(),
        "rng": get_rng(),
    }
    for name, value in values.items():
        (HERE / f"{name}.json").write_text(json.dumps(value, indent=1) + "\n")
    for name, path in args.report:
        add_report(name, Path(path))


if __name__ == "__main__":
    main()
