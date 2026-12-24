"""Write fixtures.json: the results of the Python version for the config, the config flags and the volumes."""

import argparse
import json
import logging
import tempfile
from pathlib import Path

from speakeasy import cli_config, volumes
from speakeasy.config import SpeakeasyConfig

FILL = {"byte": "0x41", "size": 1}
ENTRY = {"mode": "full_path", "emu_path": "a", "path": "b"}
EXT = {"mode": "by_ext", "ext": "exe", "path": "b"}
PROCESS = {"name": "b", "base_addr": 1, "path": "x"}
VALUE = {"name": "n", "type": "REG_DWORD", "data": "3"}
ADAPTER = {"name": "a", "ip_address": "10.0.0.1", "dhcp_enabled": False}


def make_registry(*values):
    return {"registry": {"keys": [{"path": "HKEY_CURRENT_USER\\a", "values": list(values)}]}}


VALID = [
    {},
    {"config_version": "2.0", "emu_engine": "unicorn"},
    {"limits": {"per_run_time": 5, "total_time": 0.5, "api_calls": 0, "api_loop_calls": 1e6, "instructions": 100.0}},
    {"limits": {"instructions": (1 << 63) - 1}},
    {"runs": {"exports": False, "children": False, "stack_size": 4096}},
    {"runs": {"stack_size": "0x12000"}},
    {"memory": {"accesses": False, "dynamic_code_contents": {"limit": 1}}, "code": {"coverage": False}},
    {"apis": {"stubs": False}, "exceptions": {"dispatch": False}},
    {"system": {"os_ver": {"name": "windows", "major": 10, "minor": None}, "hostname": "h", "domain": None}},
    {"system": {"start_time": "2026-10-31T15:15:00+02:00", "random_seed": -5}},
    {"system": {"drives": [{"root_path": "C:\\", "drive_type": "DRIVE_FIXED"}, {}], "symlinks": []}},
    {"user": {"name": "\u00e9", "admin": False, "sid": "S-1-5-21-1-2-3-1001"}},
    {"process": {"command_line": "a.exe b", "current_dir": "c:\\"}},
    {"process": {"env": {"A": "1", "b": "2", "a": "3"}}},
    {"processes": [PROCESS, PROCESS | {"base_addr": "0x7C000000", "pid": 3, "is_main_exe": True, "session": 1}]},
    {"processes": [PROCESS | {"base_addr": "0XFFFFF80000000000", "command_line": "x"}]},
    {"modules": {"stubs": False, "directory_x86": "/dlls", "user": [PROCESS]}},
    {"modules": {"system": [PROCESS, PROCESS | {"driver": {"name": "d", "devices": [{"name": "e"}]}}]}},
    {"modules": {"system": [PROCESS | {"driver": {"name": "d"}}]}},
    {"filesystem": {"files": [ENTRY, EXT | {"ext": ".EXE"}, {"mode": "default", "byte_fill": FILL}]}},
    {"filesystem": {"files": [{"mode": "default", "path": None, "byte_fill": {"byte": "fF", "size": "0x10"}}]}},
    make_registry(VALUE, VALUE | {"type": "REG_QWORD", "data": "0x10"}, VALUE | {"type": "REG_SZ", "data": "z"}),
    {"registry": {"keys": [{"path": "a"}]}},
    {"network": {"dns": {"names": {"a.example": "10.0.0.1"}, "txt": [{"path": "a"}]}, "adapters": [ADAPTER]}},
    {"network": {"http": {"responses": [{"verb": "POST", "files": [EXT]}, {}]}, "winsock": {"responses": []}}},
]

# Configs that are not valid, with the path of the wrong field.
INVALID = [
    ([], ""),
    ({"unknown": 1}, "unknown"),
    ({"user": {"unknown": 1}}, "user.unknown"),
    ({"config_version": "3.0"}, "config_version"),
    ({"emu_engine": "x"}, "emu_engine"),
    ({"limits": 5}, "limits"),
    ({"limits": {"api_calls": "x"}}, "limits.api_calls"),
    ({"limits": {"api_calls": 1.5}}, "limits.api_calls"),
    ({"limits": {"api_calls": -1}}, "limits.api_calls"),
    ({"limits": {"api_calls": None}}, "limits.api_calls"),
    ({"limits": {"per_run_time": -0.5}}, "limits.per_run_time"),
    ({"memory": {"dynamic_code_contents": {"limit": 0}}}, "memory.dynamic_code_contents.limit"),
    ({"runs": {"exports": "maybe"}}, "runs.exports"),
    ({"runs": {"stack_size": "0xzz"}}, "runs.stack_size"),
    ({"system": {"start_time": "2026-10-31T15:15:00"}}, "system.start_time"),
    ({"system": {"start_time": "yesterday"}}, "system.start_time"),
    ({"system": {"drives": [{}, {"drive_type": "FOO"}]}}, "system.drives[1].drive_type"),
    ({"process": {"env": {"a": 1}}}, "process.env.a"),
    ({"processes": [{"name": "b", "path": "x"}]}, "processes[0]"),
    ({"processes": [PROCESS | {"base_addr": -1}]}, "processes[0].base_addr"),
    ({"filesystem": {"files": [ENTRY, {"mode": "x"}]}}, "filesystem.files[1]"),
    ({"filesystem": {"files": [ENTRY, {"path": "x"}]}}, "filesystem.files[1]"),
    ({"filesystem": {"files": [ENTRY | {"ext": "x"}]}}, "filesystem.files[0]"),
    ({"filesystem": {"files": [{"mode": "default"}]}}, "filesystem.files"),
    ({"filesystem": {"files": [ENTRY | {"byte_fill": FILL}]}}, "filesystem.files"),
    ({"filesystem": {"files": [{"mode": "default", "byte_fill": FILL | {"byte": "0x412"}}]}}, "filesystem.files[0]"),
    ({"network": {"http": {"responses": [{"verb": "PUT"}]}}}, "network.http.responses[0].verb"),
    (make_registry(VALUE | {"type": "REG_NONE"}), "registry.keys[0].values[0].type"),
    (make_registry(VALUE | {"data": "zz"}), "registry.keys[0].values"),
]

# The data of a config file and the config flags.
VALID_FLAGS = [
    ({}, []),
    ({}, ["--limits-per-run-time", "0.5", "--limits-total-time=1e2", "--limits-api-calls", "0x10"]),
    ({}, ["--limits-instructions", "1", "--limits-instructions", "2"]),
    ({"limits": {"api_calls": 5, "instructions": 7}}, ["--limits-api-calls", "6"]),
    ({}, ["--no-runs-exports", "--no-memory-dynamic-code-contents", "--memory-dynamic-code-contents-limit", "3"]),
    ({"runs": {"exports": False, "children": False}}, ["--runs-exports", "-k"]),
    ({}, ["--runs-exports", "--no-runs-exports", "--no-code-coverage", "--code-coverage"]),
    ({}, ["--runs-stack-size", "0x20000", "--system-random-seed", "-5", "--system-os-ver-major", "10"]),
    ({}, ["--system-start-time", "2026-01-01T00:00:00Z", "--system-hostname", "h", "--user-name="]),
    ({}, ["--process-env", "a=b", "--process-env", "PATH=x=y", "--process-env", "c="]),
    ({"process": {"env": {"Path": "a", "b": "c"}}}, ["--process-env", "PATH=x"]),
    ({}, ["--network-dns-names", "a.example=1.2.3.4", "--network-dns-names", "default=10.0.0.1"]),
    ({}, ["--modules-directory-x86", "/dlls", "--process-command-line", "a.exe -b"]),
]
INVALID_FLAGS = [
    ["--limits-per-run-time", "x"],
    ["--limits-per-run-time", "nan"],
    ["--limits-per-run-time", "-1"],
    ["--limits-api-calls", "1.5"],
    ["--limits-api-calls", "-1"],
    ["--memory-dynamic-code-contents-limit", "0"],
    ["--runs-exports=1"],
    ["--process-env", "x"],
    ["--process-env", "=x"],
    ["--system-start-time", "yesterday"],
    ["--limits-instr", "1"],
]


class Parser(argparse.ArgumentParser):
    def error(self, message):
        raise ValueError(message)


def make_parser():
    parser = Parser(allow_abbrev=False, add_help=False)
    cli_config.add_config_cli_arguments(parser, SPECS)
    return parser


SPECS = cli_config.get_config_cli_field_specs()


def get_config(data, argv=()):
    args = make_parser().parse_args(argv)
    return cli_config.get_active_config(data, [], args, SPECS)


def get_changes(config):
    """Get the groups of a config that are not the default."""
    defaults = SpeakeasyConfig().model_dump(mode="json")
    return {key: value for key, value in config.model_dump(mode="json").items() if value != defaults[key]}


def validate_error(data, argv=()):
    try:
        get_config(data, argv)
    except ValueError:
        return
    raise AssertionError(f"valid: {data} {argv}")


def get_volume_result(files, volume):
    with tempfile.TemporaryDirectory() as directory:
        for name in files:
            path = Path(directory, name)
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(b"")
        config = {"filesystem": {"files": ["last"]}}
        root = str(Path(directory).resolve())
        try:
            volumes.apply_volumes(config, [spec.replace("$DIR", directory) for spec in volume])
        except (ValueError, FileNotFoundError):
            return None
        entries = config["filesystem"]["files"][:-1]
        return [[entry["emu_path"], entry["path"].replace(root, "$DIR")] for entry in entries]


def main():
    argparse.ArgumentParser(description=__doc__).parse_args()
    logging.disable()
    for data, _ in INVALID:
        validate_error(data)
    for argv in INVALID_FLAGS:
        validate_error({}, argv)
    files = ["d/b.txt", "d/a/x.bin", "d/a-b/y", "d/B.txt", "d/a.txt", "d/a/sub/z", "f"]
    volume_specs = [
        [r"$DIR/f:C:\f.bin"],
        [r"$DIR/d:C:\x"],
        ["$DIR/d/:x/y"],
        [r"$DIR/d/a:C:\x\\", "$DIR/f:y"],
        [r"$DIR/none/../q:C:\x"],
        [""],
        ["abc"],
        ["C:"],
        ["C:a"],
        [":x"],
        ["$DIR/f:"],
        ["::"],
        ["\u00e9:"],
        ["a:b:c"],
        [],
    ]
    fixtures = {
        "default": SpeakeasyConfig().model_dump(mode="json"),
        "valid": [[data, get_changes(get_config(data))] for data in VALID],
        "invalid": INVALID,
        "flags": sorted(option for action in make_parser()._actions for option in action.option_strings),
        "valid_flags": [[data, argv, get_changes(get_config(data, argv))] for data, argv in VALID_FLAGS],
        "invalid_flags": INVALID_FLAGS,
        "files": files,
        "volumes": [[spec, get_volume_result(files, spec)] for spec in volume_specs],
    }
    Path(__file__).with_name("fixtures.json").write_text(json.dumps(fixtures, indent=1) + "\n")


if __name__ == "__main__":
    main()
