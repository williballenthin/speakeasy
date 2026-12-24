"""Write fixtures.json: the results of the Python version for the config, the config flags and the volumes."""

import argparse
import copy
import json
import logging
import random
import re
import tempfile
from pathlib import Path

from speakeasy import cli_config, volumes
from speakeasy.config import SpeakeasyConfig, get_default_config_dict

FILL = {"byte": "0x41", "size": 1}
ENTRY = {"mode": "full_path", "emu_path": "a", "path": "b"}
PROCESS = {"name": "b", "base_addr": 1, "path": "x"}
VALUE = {"name": "n", "type": "REG_DWORD", "data": "3"}

CASES = [
    {},
    {"b": 1, "a": 2, "user": {"zz": 1, "name": 3, "admin": [1]}},
    {"a.b": 1, "user": {"c d": "\u00e9\n'\"\u200b\U0001f600" * 6}},
    {"": 1, "user": {"": 1, "sid": "\u20ac" * 40}},
    {"system": {"drives": [{"drive_type": "FOO"}, {"drive_type": None}, {"extra": 1}], "random_seed": -5}},
    {
        "filesystem": {
            "files": [ENTRY | {"path": None}, ENTRY | {"byte_fill": FILL}, {"mode": "default", "byte_fill": FILL}]
        }
    },
    {"filesystem": {"files": [{"mode": "by_ext", "ext": "..EXE", "path": "x"}, {"mode": "by_ext", "path": 1, "q": 1}]}},
    {"process": {"env": {"A": "1", "b": "2", "a": "3"}}},
    {"process": {"env": {"A": 1, "a.b": None, "A B": "x"}}},
    {
        "registry": {
            "keys": [{"path": "a", "values": [VALUE, VALUE | {"data": "zz"}, VALUE | {"type": "REG_SZ", "data": "z"}]}]
        }
    },
]

# Values for each type of field: the path to the field and the values to try.
SCALARS = [
    None,
    True,
    False,
    0,
    1,
    2,
    -1,
    1.0,
    0.0,
    1.5,
    2.0,
    1e30,
    1e18,
    float("nan"),
    float("inf"),
    "",
    "x",
    [],
    [1],
    {},
    {"a": 1},
]
NUMBERS = [
    "1",
    " 1_0 ",
    "+5",
    "-3",
    "+-3",
    "007",
    "1__0",
    "_1",
    "1_",
    "1.0",
    "1.",
    "1.0_0",
    "1.5",
    ".0",
    "-0",
    "1e3",
    " 1_0.5 ",
    "0x10",
    "\u0663",
    "1 0",
    "nan",
    "inf",
    "-inf",
    "infinity",
    ".5",
    "5.",
    "1e999",
    "9" * 30,
    "9" * 4300,
    "9" * 4301,
    "0" * 4305,
    "\t7\n",
    "\x1c7",
    "--1",
    "0.0",
    "00_1",
    "0_1",
    "-0.0",
    "+.5",
    "1E5",
    "1e+5",
    "0b1",
    "1_0.5",
    "1_0 ",
    "1_.0",
    "1e1_0",
    "n_an",
    "+1_0",
    "\x0b5",
    "\u20035",
    "1.0_",
    "0__1",
    "0__0",
    "0_0",
    "0_",
    "+0_1",
    "0_.0",
    "x" * 4400,
    "0" * 4300 + "1",
    "1_" * 2200 + "1",
    "1_" * 4300 + "1",
    "-" + "1" * 4301,
    "+" + "0" * 4400,
    "1" * 4301 + ".0",
    "1." + "0" * 4400,
    "1 _0",
]
HEX = [
    "0x10",
    "0X1_0",
    "10",
    "0x",
    "0xzz",
    " 0x10",
    "0x10 ",
    "0xffffffffffffffff",
    "0x_1",
    "-0x1",
    "0x-1",
    "'",
    "0x1\n",
]
FIELDS = {
    "limits.api_calls": NUMBERS,
    "limits.per_run_time": NUMBERS,
    "memory.dynamic_code_contents.limit": ["0", "1"],
    "runs.stack_size": HEX,
    "runs.exports": ["yes", "YES", " yes", "maybe", "On", "oFf", "t", "N", "2", "0"],
    "system.random_seed": NUMBERS,
    "system.os_ver.major": NUMBERS[:6],
    "system.os_ver.name": ["windows", "linux"],
    "system.domain": ["a"],
    "system.start_time": [
        "2026-10-31",
        "abc",
        "abcZ",
        "2026-13-31T00:00:00Z",
        "2026-02-30T00:00:00Z",
        "2026-02-28T25:00:00+01:00",
        "2026-02-28T05:00:00",
        "2026-02-28T05:00:00z",
        "2026-02-28T05:00:00+00:00Z",
        "Z",
        "20260228T05Z",
        "2026-W09-6T05:00:00Z",
    ],
    "user.name": ["a"],
    "user.admin": [],
    "config_version": ["2.0", "3.0"],
    "emu_engine": ["unicorn", "x"],
    "process.env": [{"a": "b"}, {"a": [1]}],
    "process.command_line": ["x"],
    "network.dns.names": [{"A": "b"}],
    "filesystem.files": [
        "abc",
        [5, None, {}, {"mod": 1}, {"mode": 1}, {"mode": None}, {"mode": "x" * 80}, {"mode": "full_path"}],
    ],
    "filesystem.files.0": [{"mode": ["a"]}],
    "filesystem.files.0.path": [],
    "filesystem.files.0.byte_fill": [
        FILL,
        FILL | {"byte": "4"},
        FILL | {"byte": "0X4g"},
        FILL | {"byte": "0x412"},
        FILL | {"byte": "41\n"},
        FILL | {"size": -1},
    ],
    "network.http.responses.0.verb": ["GET", "PUT"],
    "network.adapters.0.dhcp_enabled": ["no"],
    "network.dns.txt.0": [],
    "processes.0.base_addr": HEX,
    "processes.0.pid": ["7", "q"],
    "modules.system.4.driver": [{"name": "d", "devices": [{"name": "q"}, {}]}, {"name": "d"}],
    "registry.keys.0.values.1.data": ["010", "0x1_0", "zz", "-1", " 7 ", "0o17", "0b2", ""],
    "limits": [],
    "system": [],
}


DEFAULT_ITEMS = [
    [path, cli_config.render_config_value(value)]
    for path, value in cli_config.get_config_value_items(SpeakeasyConfig.model_validate(get_default_config_dict()))
]


def has_big_int(result):
    """Check if a valid config has an integer that the port does not accept."""
    numbers = re.findall(r"\d{19,}", result.get("ok", ""))
    return any(int(number) >= 1 << 63 for number in numbers if len(number) < 4300) or any(
        len(n) >= 4300 for n in numbers
    )


def get_validation_result(function, *args):
    try:
        config = function(*args)
    except Exception as err:
        return {"error": str(err)}
    config = SpeakeasyConfig.model_validate(config.model_dump())
    items = [[path, cli_config.render_config_value(value)] for path, value in cli_config.get_config_value_items(config)]
    defaults = SpeakeasyConfig().model_dump(mode="json")
    changed = {key: value for key, value in config.model_dump(mode="json").items() if value != defaults[key]}
    return {"ok": json.dumps(changed), "items": [item for item in items if item not in DEFAULT_ITEMS]}


def drop_big_ints(values):
    return [value for value in values if value not in ("9" * 30, "9" * 4300, "0x" + "f" * 16, "1_" * 2200 + "1", 1e18)]


def set_path(data, path, value):
    *parents, name = (int(part) if part.isdigit() else part for part in path.split("."))
    for part in parents:
        data = data[part]
    if isinstance(name, int) and not isinstance(data, list):
        raise TypeError("the parent is not a list")
    data[name] = value


def make_config(rng):
    """Change some fields of the default config."""
    data = SpeakeasyConfig().model_dump(mode="json")
    for path, values in rng.sample(sorted(FIELDS.items(), key=lambda item: item[0]), rng.randrange(1, 6)):
        try:
            set_path(data, path, copy.deepcopy(rng.choice(drop_big_ints(SCALARS + values * 3))))
        except (TypeError, KeyError, IndexError, ValueError, AttributeError):
            continue
    keys = [key for key in data if rng.random() < 0.6]
    return {key: data[key] for key in keys}


def shorten(value):
    """Keep only the items of the default lists that FIELDS changes."""
    if isinstance(value, dict):
        return {key: shorten(item) for key, item in value.items()}
    return [shorten(item) for item in value[:5]] if isinstance(value, list) else value


def get_single_configs():
    for path, values in FIELDS.items():
        if path.startswith(("filesystem.files.", "network.", "processes.", "modules.", "registry.")):
            data = SpeakeasyConfig().model_dump(mode="json")
            top = path.split(".")[0]
            data = {top: shorten(data[top])}
            for value in SCALARS + values:
                item = copy.deepcopy(data)
                set_path(item, path, value)
                yield item
            continue
        for value in SCALARS + values:
            for part in reversed(path.split(".")):
                value = {part: value}
            yield value


def make_arguments(rng, specs):
    """Make values for some flags: the destination name and the text, or a boolean."""
    texts = {
        "int": drop_big_ints(NUMBERS + HEX),
        "float": NUMBERS,
        "str": ["x", "", "2026-10-31T15:15:00+02:00"],
        "dict_str_str": ["a=b", "PATH=x", "path=y=z", "=x", "'x", "windir=1", "default=1.2.3.4"],
    }
    chosen = rng.choices(specs, k=rng.randrange(1, 5))
    return [[spec.dest, rng.choice(texts.get(spec.kind, [True, False]))] for spec in chosen]


def run_cli(data, arguments, specs):
    parser = argparse.ArgumentParser(prog="p", exit_on_error=False)
    cli_config.add_config_cli_arguments(parser, specs)
    options = {spec.dest: spec.option for spec in specs}
    argv = []
    for dest, value in arguments:
        if isinstance(value, bool):
            argv.append(options[dest] if value else "--no-" + options[dest][2:])
        else:
            argv.append(f"{options[dest]}={value}")
    return cli_config.get_active_config(data, [], parser.parse_args(argv), specs)


def describe_arguments(specs):
    parser = argparse.ArgumentParser(add_help=False)
    cli_config.add_config_cli_arguments(parser, specs)
    return [[action.option_strings, action.dest, action.metavar, action.help] for action in parser._actions]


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
        except (ValueError, FileNotFoundError) as err:
            return {"error": str(err).replace(directory, "$DIR").replace(root, "$DIR").replace(str(Path.cwd()), "$CWD")}
        return {"ok": json.loads(json.dumps(config["filesystem"]["files"]).replace(root, "$DIR"))}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=20, help="number of random configs")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    logging.disable()
    rng = random.Random(args.seed)
    specs = cli_config.get_config_cli_field_specs()

    configs = [[], 5, None, "x" * 60, *CASES, *get_single_configs(), *(make_config(rng) for _ in range(args.count))]
    results = [[json.dumps(data), get_validation_result(SpeakeasyConfig.model_validate, data)] for data in configs]
    results = [item for item in results if not has_big_int(item[1])]

    cli = []
    for _ in range(args.count * 5):
        data = rng.choice([{}, {}, {"process": {"env": {"Path": "a", "b": "c"}}}, {"limits": {"api_calls": 5}}])
        arguments = make_arguments(rng, specs)
        result = get_validation_result(run_cli, data, arguments, specs)
        if not has_big_int(result):
            cli.append([json.dumps(data), arguments, result])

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
        "default_dump": json.dumps(SpeakeasyConfig().model_dump(mode="json"), indent=4),
        "default_dict": repr(get_default_config_dict()),
        "arguments": describe_arguments(specs),
        "configs": results,
        "cli": cli,
        "files": files,
        "volumes": [[spec, get_volume_result(files, spec)] for spec in volume_specs],
    }
    Path(__file__).with_name("fixtures.json").write_text(json.dumps(fixtures, indent=0) + "\n")


if __name__ == "__main__":
    main()
