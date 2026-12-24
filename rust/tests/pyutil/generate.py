"""Write fixtures.json: the results of the Python standard library for the functions of src/pyutil."""

import argparse
import datetime
import fnmatch
import json
import ntpath
import posixpath
import random
import shlex
import urllib.parse
from pathlib import Path, PureWindowsPath


def get_result(function, args):
    try:
        return {"ok": function(*args)}
    except Exception as err:
        return {"error": str(err) or type(err).__name__}


def get_url(function, *args):
    url = function(*args)
    result = [url.scheme, url.netloc, url.path, getattr(url, "params", ""), url.query, url.fragment]
    try:
        port = url.port
    except ValueError as err:
        port = str(err)
    return result + [url.username, url.password, url.hostname, port, url.geturl()]


def parse_time(text):
    when = datetime.datetime.fromisoformat(text)
    offset = when.utcoffset()
    utc = when.replace(tzinfo=None) - (offset or datetime.timedelta())
    micro = datetime.timedelta(microseconds=1)
    return [(utc - datetime.datetime(1970, 1, 1)) // micro, None if offset is None else offset // micro]


def get_fields(micros):
    when = datetime.datetime(1970, 1, 1) + datetime.timedelta(microseconds=micros)
    return [when.year, when.month, when.day, when.weekday(), when.hour, when.minute, when.second, when.microsecond]


def format_time(fields, text):
    return datetime.datetime(*fields).strftime(text)


def dump(value):
    return [json.dumps(value), json.dumps(value, indent=4, sort_keys=True), repr(value)]


FUNCTIONS = {
    "isabs": ntpath.isabs,
    "join": ntpath.join,
    "splitdrive": ntpath.splitdrive,
    "splitroot": ntpath.splitroot,
    "split": ntpath.split,
    "splitext": ntpath.splitext,
    "normpath": ntpath.normpath,
    "posix_splitext": posixpath.splitext,
    "windows_path": lambda path, child: [str(PureWindowsPath(path)), str(PureWindowsPath(path) / child)],
    "fnmatch": fnmatch.fnmatch,
    "shlex": shlex.split,
    "urlparse": lambda url: get_url(urllib.parse.urlparse, url),
    "urlsplit": lambda url: get_url(urllib.parse.urlsplit, url),
    "urljoin": urllib.parse.urljoin,
    "int": lambda text, base: str(int(text, base)),
    "float": lambda text: repr(float(text)),
    "repr_str": repr,
    "fromisoformat": parse_time,
    "from_unix_micros": get_fields,
    "strftime": format_time,
    "json": lambda text: dump(json.loads(text)),
}

PATH_PARTS = [
    "\\",
    "/",
    "\\\\",
    "//",
    "C:",
    "d:",
    "c",
    "..",
    ".",
    "a",
    "b.txt",
    ".x",
    "..y",
    "?",
    "UNC",
    "srv",
    " ",
    "\u00e9",
    ":",
]
URL_PARTS = [
    "http:", "HTTPS:", "ftp:", "x-y:", "//", "/", "host", "a.b", "user:pw@", "u@", ":80", ":0080", ":99999", ":x", ":",
    "[::1]", "[1.2.3.4]", "[v1.x]", "[fe80::1%z]", "[", "]", "[zz]", "?q=1", "#f", ";p", ";", "..", ".", "./", "../",
    "\t", "\n", " ", "\u2100", "\u00e9", "@", "mailto:", "%41", "d/", "[1::2:3.4.5.6]", "[:1:2]",
]  # fmt: skip
TIME_PARTS = [
    "2026",
    "-",
    "10",
    "31",
    "T",
    " ",
    ":",
    "15",
    "W",
    "44",
    "5",
    "Z",
    "+",
    "02",
    ".",
    ",",
    "123",
    "24",
    "00",
    "\u00e9",
]
JSON_PARTS = [
    "{", "}", "[", "]", ",", ":", '"a"', '"', "1", "-", "0", "1.5", "e5", "E-3", "null", "true", "NaN", "-Infinity",
    " ", "\n", "\\", "\\n", "\\u00e9", "\\ud83d\\ude00", "\\q", "x", "\x01", "123456789012345678901234567890", ".",
]  # fmt: skip
TIMES = [
    "2026-10-31T15:15:00Z", "2026-10-31", "20261031T151500+0200", "2026-W44-6T12:00:00-05:30", "2026W446T12",
    "2026W44", "2026-W44", "2026-W53-1", "2020-W53-1", "2026-10-31T24:00:00Z", "2026-12-31T24:00Z", "9999-12-31T24:00",
    "2026-10-31T15:15:00.5Z", "2026-10-31T15:15:00,1234567+01:02:03.5", "2026-13-01", "2026-02-29", "2026-10-31T25:00",
    "2026-10-31T10:60", "2026-10-31T10:10:60", "0000-01-01", "0001-W01-1", "2026-10-31T10:00+24:00", "2026-10-31X10",
    "2026-10-31T10:00Z0", "2026-10-31T10:00+", "2026-10-31T1", "2026-10-31T10:00:00+00:00:00.000001", "2026-10-31T10:00-23:59",
    "2026-10-31T24:00:01", "2026-02-30T24:00", "2024-02-28T24:00Z", "2026-W01-0", "9999-W53-7", "2026-10-3110:00", "2026-1031",
]  # fmt: skip


def get_cases(rng, count):
    def join(parts, most=7):
        return "".join(rng.choice(parts) for _ in range(rng.randint(0, most)))

    for name in ["isabs", "splitdrive", "splitroot", "split", "splitext", "normpath", "posix_splitext"]:
        for _ in range(count):
            yield name, [join(PATH_PARTS)]
    for name in ["join", "windows_path"]:
        for _ in range(count):
            yield name, [join(PATH_PARTS), join(PATH_PARTS, 4)]
    for _ in range(count * 4):
        yield "fnmatch", [join("abc-!]", 4), join(["*", "?", "[", "]", "!", "-", "a", "b", "c", "[a-c]", "^", "[!"], 9)]
        yield "fnmatch", [join("ab", 6), join(["*", "?", "a", "b"], 6)]
    for _ in range(count):
        yield "shlex", [join(["a", " ", "\\", '"', "'", "\n", "C:\\", "\u00e9", "#", "\u00a0"], 9)]
        yield "urlparse", [join(URL_PARTS)]
        yield "urlparse", ["http://" + join(URL_PARTS, 5)]
        yield "urlsplit", ["http://" + join(URL_PARTS, 5)]
        yield "urljoin", ["http://" + join(URL_PARTS, 5), join(URL_PARTS, 5)]
        yield (
            "int",
            [
                join(["0x", "0X", "0o", "0b", "0", "1", "7", "_", "f", "-", "+", " ", "\u0663", "\x1c"], 5),
                rng.choice([0, 10, 16]),
            ],
        )
        yield "float", [join(["1", ".", "e", "5", "-", "_", " ", "inf", "nan", "+", "e400", "0", "\u0663"], 6)]
        yield "float", [repr(rng.choice([rng.random(), rng.getrandbits(70), rng.lognormvariate(0, 40)]))]
        yield (
            "repr_str",
            [
                join(
                    [
                        "a",
                        "'",
                        '"',
                        "\\",
                        "\n",
                        "\x00",
                        "\x7f",
                        "\u00a0",
                        "\u00e9",
                        "\u200b",
                        "\U0001f600",
                        "\U000e0001",
                        "\u3000",
                    ]
                )
            ],
        )
        yield "fromisoformat", [join(TIME_PARTS, 9)]
        time = list(rng.choice(TIMES))
        time[rng.randrange(len(time))] = rng.choice("0123456789-:TZW+.")
        yield "fromisoformat", ["".join(time)]
        yield "json", [join(JSON_PARTS, 9)]
        yield "json", ['{"a": [' + join(JSON_PARTS, 5)]
        yield "from_unix_micros", [rng.randint(-62135596800000000, 253402300799999999)]
    for micros in [0, -1, -62135596800000000, -62135596800000001, 253402300799999999, 253402300800000000]:
        yield "from_unix_micros", [micros]
    for time in TIMES:
        yield "fromisoformat", [time]
    yield from get_strftime_cases(random.Random(0), count)
    for text in ['{"a": 1,}', "[1,]", "[1 2]", '{"a" 1}', '{a: 1}', '{"b":{},"a":[],"b":[1.0,1e16,1e-5,{"z":0,"y":"\\u00e9"}]}', "\ufeff1", ""]:  # fmt: skip
        yield "json", [text]


def get_strftime_cases(rng, count):
    # The result of %s depends on the time zone of the machine.
    directives = "aAbBcCdDeFgGhHIjklmMnpPrRStTuUVwWxXyYzZ%fEOq:.\u00e9"
    for i in range(20 * count):
        day = datetime.date.fromordinal(rng.randint(1, datetime.date.max.toordinal()))
        if i % 2:
            day = datetime.date(rng.randint(1890, 2100), rng.choice([1, 12]), rng.choice([1, 2, 3, 4, 28, 29, 30, 31]))
        fields = [day.year, day.month, day.day, rng.randrange(24), rng.randrange(60), rng.randrange(60)]
        text = rng.choice(["", "x\0", "\u65e5 ", "%%"])
        for _ in range(rng.randint(1, 3)):
            flags = "".join(rng.choices("_-0^#", k=rng.choice([0, 0, 0, 1, 2])))
            width = rng.choice(["", "", "", "1", "5", "05", "20", "99999"])
            text += "%" + flags + width + rng.choice(["", "", "", "E", "O"]) + rng.choice(directives) + rng.choice("| ")
        yield "strftime", [[*fields, rng.randrange(1000000)], text + rng.choice(["", "", "%", "%5", "%-", "%E"])]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    cases = {
        json.dumps([name, value]): (name, value) for name, value in get_cases(random.Random(args.seed), args.count)
    }
    lines = []
    for name, value in cases.values():
        lines.append(json.dumps([name, value, get_result(FUNCTIONS[name], value)]))
    Path(__file__).with_name("fixtures.json").write_text("[\n" + ",\n".join(lines) + "\n]\n")


if __name__ == "__main__":
    main()
