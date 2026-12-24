"""
Record the struct layouts and the results of the functions of ``speakeasy.winenv.defs`` for the Rust tests.

    python rust/tests/defs/generate.py

The script writes ``layout.json`` and ``behavior.json`` next to itself.
"""

import ctypes
import importlib
import inspect
import itertools
import json
import pkgutil
import random
from enum import IntEnum, IntFlag
from pathlib import Path

from speakeasy.struct import EmuStruct
from speakeasy.winenv import codepage, defs
from speakeasy.winenv.api import compare
from speakeasy.winenv.defs import lookup, wininet
from speakeasy.winenv.defs.registry import reg
from speakeasy.winenv.defs.windows import com, windows

POINTER_SIZES = (4, 8)
PARAMETERS = {"width": (1, 2), "sub_authority_count": (0, 1, 5)}

URLS = [
    "http://example.com/a/b?c=d#e",
    "HTTPS://user:pass@Example.com:8443/x",
    "ftp://example.com",
    "http://example.com:80",
    "http://example.com:/",
    "http://example.com:99999/a",
    "http://example.com:000080/a",
    "http://example.com:abc/a",
    "http://a:b:c/d",
    "http://a@b@c:1/d",
    "http://[::1]:8080/a",
    "http://[fe80::1%Eth0]/a",
    "http://[fe80::1%]/a",
    "http://[::1/a",
    "http://::1]/a",
    "http://a[::1]/a",
    "http://[::1]a/a",
    "http://[127.0.0.1]/a",
    "http://[v1.fe]/a",
    "http://[v1]/a",
    "http://[vx.a]/a",
    "http://[1:2:3:4:5:6:7::]/a",
    "http://[1:2:3:4::5:6:7:8]/a",
    "http://[::ffff:1.2.3.4]:5/",
    "http://[]/",
    "//example.com/a",
    "example.com/a?b",
    "example.com:80/a",
    "/a/b#c?d",
    "a+b-c.d:e",
    "1a://b/c",
    ":a",
    "",
    "http:",
    "http:/a",
    "http://",
    "http://?a",
    "http://#a",
    "http://a?b?c#d#e",
    "  http://example.com/a",
    "\x01http://example.com/a",
    "ht\ttp://exa\nmple.com/a\r",
    "http://example.com/a ",
    "http://ex\u00e4mple.com/\u00fc?\u20ac",
    "http://\U0001f600.com/\U0001f600",
    "http://a\u2100b/c",
    "http://a\uff0fb/c",
    "http://a\uff20b:1/c",
    "h\u00fcttp://a/b",
    "file:///C:/a.txt",
    "mailto:a@b.c",
]

HEADER_LINES = [
    [],
    ["HTTP/1.1 200 OK"],
    ["HTTP/1.1 200 OK", "Server: a", "content-length:  12 \x1f", "Content-Length: 13"],
    ["HTTP/1.1 200 OK", "Content-Length", ": empty"],
    ["HTTP/1.1 200 OK", "Server: a:b"],
]

SIDS = ["S-1-5-18", "S-1-0", "S-1-16-12288", "S-1-5-21-1111111111-2222222222-4333333333-1001", "S-1", "S", "1-5-18",
        "1-S-5-18", "S-300-281474976710655-1", "S-1-281474976710656-1", "S-1-5-x", "S-1-5- 1_0 ", "S-1-5-+7",
        "S-1-5--7", "S-1-5-1__0", "s-1-5-18"]  # fmt: skip


def get_struct_classes():
    for info in sorted(pkgutil.walk_packages(defs.__path__, defs.__name__ + "."), key=lambda info: info.name):
        module = importlib.import_module(info.name)
        for cls in vars(module).values():
            if inspect.isclass(cls) and issubclass(cls, EmuStruct) and cls.__module__ == info.name:
                yield info.name.removeprefix(defs.__name__ + "."), cls


def get_layouts():
    for module, cls in get_struct_classes():
        parameters = [name for name in inspect.signature(cls.__init__).parameters if name not in ("self", "pack")]
        values = itertools.product(*(PARAMETERS[name] for name in parameters if name != "ptr_size"))
        for ptr_size, arguments in itertools.product(POINTER_SIZES, list(values)):
            struct = cls(*((ptr_size,) if "ptr_size" in parameters else ()), *arguments)
            ctype = struct.get_cstruct()
            fields = [(name, getattr(ctype, name)) for name, _ in ctype._fields_]
            yield {
                "module": module,
                "name": cls.__name__,
                "ptr_size": ptr_size,
                "arguments": arguments,
                "size": struct.sizeof(),
                "fields": [[name, field.offset, field.size] for name, field in fields],
            }


def get_enums():
    modules = [("enums", importlib.import_module(defs.__name__ + ".enums"))]
    modules.append(("windows.kernel32", importlib.import_module(defs.__name__ + ".windows.kernel32")))
    rng = random.Random(1)
    for module_name, module in modules:
        for name, cls in vars(module).items():
            if not (inspect.isclass(cls) and issubclass(cls, (IntEnum, IntFlag)) and cls.__module__ == module.__name__):
                continue
            members = [(name, int(member)) for name, member in cls.__members__.items()]
            values = {0, 0xFFFFFFFF, 0xFFFFFFFF80000002} | {value for _, value in members}
            for _ in range(20):
                picked = rng.sample(members, min(len(members), rng.randint(2, 4)))
                values |= {picked[0][1] | picked[-1][1], sum(value for _, value in picked), rng.getrandbits(32)}
            yield {
                "module": module_name,
                "name": name,
                "flags": issubclass(cls, IntFlag),
                "members": members,
                "decoded": [[value, lookup.decode_flags(cls, value)] for value in sorted(values)],
            }


def get_encoded(code_page):
    """Get the byte of each character that the code page has."""
    characters = (chr(c) for c in range(0x110000) if not 0xD800 <= c < 0xE000)
    encoded = ((c, codepage.encode_code_page(c, code_page)) for c in characters)
    return {c: data[0] for c, data in encoded if data != b"?" or c == "?"}


def get_string_orders():
    rng = random.Random(2)
    special = [c for c in map(chr, range(0x110000)) if len(c.upper()) > 1 or c.casefold() != c.lower() != c]
    cased = [c for c in map(chr, range(0x110000)) if c.upper() != c or c.lower() != c]
    alphabet = (
        "aAbBzZ_[^`09 .\u00df\u1e9e\u0131\u0130\u03a3\u03c3\u03c2\u00b5\u00ff\u0178\u20ac\uffee\U00010400\U00010428"
    )
    pairs = [("_", "A"), ("", ""), ("", "a"), ("a", "A"), ("A\u03a3", "a\u03c2"), ("A\u03a3b", "a\u03c3B")]
    for c in special + rng.sample(cased, 200):
        pairs += [(c, c.upper()), (c, c.casefold()), (c, c.swapcase())]
    pairs += [tuple("".join(rng.choices(alphabet, k=rng.randint(1, 4))) for _ in range(2)) for _ in range(500)]
    for s1, s2 in pairs:
        yield [s1, s2, [compare.get_string_order(s1, s2, fold) for fold in compare.Fold]]


def get_result(function, *arguments):
    """Get the result of a function, or None when it raises ValueError or OverflowError."""
    try:
        return function(*arguments)
    except (ValueError, OverflowError):
        return None


def get_utf8_strings():
    rng = random.Random(3)
    parts = [b"a", b"\xc3\xa9", b"\xe2\x82\xac", b"\xf0\x9f\x98\x80", b"\x80", b"\xc0", b"\xed\xa0\x80", b"\xf4\x90",
             b"\xe2\x82", b"\xf0\x9f\x98", b"\xff", b"\xe0\x80", b"\xc3"]  # fmt: skip
    for _ in range(200):
        data = b"".join(rng.choices(parts, k=rng.randint(1, 5)))
        yield [data.hex(), codepage.decode_code_page(data, codepage.CP_UTF8)]


def get_interface_fields(cls):
    """Get the name of each field, and whether it is an inherited interface."""
    ctype = cls(4).get_cstruct()
    return [[name, issubclass(field_type, ctypes.Structure)] for name, field_type in ctype._fields_]


def get_behavior():
    guids = [bytes(range(16)), bytes(range(240, 256)), bytes.fromhex("0000000000000000c000000000000046")]
    hkeys = [0, 0x80000002, 0xFFFFFFFF80000002, 0xFFFFFFFF80000008, 0x80000004, 0x180000002]
    sids = [(sid, get_result(windows.convert_sid_str_to_struct, 8, sid)) for sid in SIDS]
    header_ids = [0, 5, 21, 22, 65535]
    return {
        "enums": list(get_enums()),
        "decoded_ansi": codepage.decode_ansi(bytes(range(256))),
        "decoded_oem": codepage.decode_code_page(bytes(range(256)), codepage.CP_OEMCP),
        "encoded_ansi": get_encoded(codepage.CP_ACP),
        "encoded_oem": get_encoded(codepage.CP_OEMCP),
        "decoded_utf8": list(get_utf8_strings()),
        "ansi_upper_table": list(compare.ANSI_UPPER_TABLE),
        "string_orders": list(get_string_orders()),
        "interfaces": {name: get_interface_fields(cls) for name, cls in com.IFACE_TYPES.items()},
        "guids": [[data.hex(), com.convert_guid_bytes_to_str(data)] for data in guids],
        "defines": [[text, com.get_clsid(text), com.get_iid(text)]
                    for text in (com.CLSID_WbemLocator, com.IID_IUnknown, com.IID_IWbemContext, "", "{}")],
        "hkeys": [[key, reg.normalize_hkey(key), reg.get_hkey_type(key)] for key in hkeys],
        "sids": [[sid, struct and struct.get_bytes().hex()] for sid, struct in sids],
        "urls": [[url, get_result(wininet.crack_url, url)] for url in URLS],
        "headers": [[header_id, lines, wininet.get_header_text(header_id, lines)]
                    for header_id in header_ids for lines in HEADER_LINES],
    }  # fmt: skip


def main():
    directory = Path(__file__).parent
    layouts = ",\n".join(json.dumps(layout) for layout in get_layouts())
    (directory / "layout.json").write_text(f"[\n{layouts}\n]\n")
    behavior = ",\n".join(f"{json.dumps(name)}: {json.dumps(value)}" for name, value in get_behavior().items())
    (directory / "behavior.json").write_text(f"{{\n{behavior}\n}}\n")


if __name__ == "__main__":
    main()
