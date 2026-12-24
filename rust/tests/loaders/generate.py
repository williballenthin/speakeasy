"""
Write the expected values of the loader tests, from the Python version of Speakeasy.

python generate.py                               write cases.json
python generate.py --seed N --scale N --out FILE  write more cases, for a longer test (see main.rs)

All inputs are synthetic: PE files that this script builds, and random data.
"""

import argparse
import datetime
import gzip
import hashlib
import json
import logging
import random
import re
import struct
import sys
import tempfile
from collections.abc import Callable
from pathlib import Path

import capstone
import pefile
import unicorn

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from speakeasy.windows import api_image, call_site, common, export_manifest, loaders, mapped_imports, unwind  # noqa: E402
from speakeasy.winenv.api import sigdb, sigfmt  # noqa: E402
from speakeasy.winenv.api.api import ApiHandler  # noqa: E402
from speakeasy.winenv.defs.windows import windows as windefs  # noqa: E402

U64 = (1 << 64) - 1
INTERESTING = [0, 1, 2, 4, 8, 0x10, 0x20, 0x28, 0x7F, 0xFF, 0x200, 0xFFF, 0x1000, 0x7FFF, 0xFFFF, 0x7FFFFFFF]
INTERESTING += [0x80000000, 0x80000001, 0xF0000000, 0xFFFFFFFF]

messages: list[str] = []


class Collector(logging.Handler):
    def emit(self, record: logging.LogRecord) -> None:
        messages.append(record.getMessage())


def to_json(value) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"))


def get_digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def describe_error(error: Exception) -> list[str]:
    if isinstance(error, pefile.PEFormatError):
        return ["format", str(error)]
    return ["value" if isinstance(error, ValueError) else "other", str(error)]


class Memory:
    """Guest memory: some ranges, and errors for the rest."""

    def __init__(self) -> None:
        self.ranges: list[tuple[int, bytearray]] = []
        self.used: list[bytearray] = []

    def add(self, address: int, data: bytes) -> None:
        self.ranges.append((address, bytearray(data)))
        self.used.append(bytearray(len(data)))

    def write(self, address: int, data: bytes) -> None:
        for start, contents in self.ranges:
            if start <= address and address + len(data) <= start + len(contents):
                contents[address - start : address - start + len(data)] = data

    def read(self, address: int, size: int) -> bytes:
        for (start, contents), used in zip(self.ranges, self.used, strict=True):
            if start <= address and address + size <= start + len(contents):
                offset = address - start
                used[offset : offset + size] = b"\1" * size
                return bytes(contents[offset : offset + size])
        raise ValueError("unmapped memory")

    def dump(self) -> list:
        """Get the ranges and the bytes that were read, except zeros."""
        result = []
        for (start, contents), used in zip(self.ranges, self.used, strict=True):
            data = bytes(value if read else 0 for value, read in zip(contents, used, strict=True))
            chunks = [[match.start(), match[0].hex()] for match in re.finditer(rb"[^\0]+(?:\0{1,4}[^\0]+)*", data)]
            result.append([start, len(contents), chunks])
        return result


# PE files


def align(value: int, size: int) -> int:
    return -(-value // size) * size


def build_rich_pe(arch: int) -> bytes:
    """Build a PE with each table that the loader or the PE parser reads."""
    is64 = arch == 64
    width = arch // 8
    base = 0x180000000 if is64 else 0x10000000
    rdata_rva = 0x2000
    rdata = bytearray(0x1800)

    def put(offset: int, form: str, *values: int) -> None:
        struct.pack_into("<" + form, rdata, offset, *values)

    def text(offset: int, value: bytes) -> int:
        rdata[offset : offset + len(value) + 1] = value + b"\0"
        return rdata_rva + offset

    pointer = "Q" if is64 else "I"
    flag = 1 << (arch - 1)
    # Two import descriptors: named functions and ordinals, without an import name table in the second.
    text(0x100, b"KERNEL32.dll")
    text(0x110, b"WS2_32.dll")
    names = [text(0x120 + 0x20 * i, b"\0\0" + name) for i, name in enumerate([b"Sleep", b"ExitProcess", b"Beep"])]
    for table in (0x200, 0x240):
        put(table, "4" + pointer, *names, 0)
    put(0x280, "3" + pointer, flag | 3, names[0], 0)
    put(0, "5I", rdata_rva + 0x200, 0, 0, rdata_rva + 0x100, rdata_rva + 0x240)
    put(20, "5I", 0, 0, 0, rdata_rva + 0x110, rdata_rva + 0x280)
    # The delay import descriptor
    text(0x300, b"USER32.dll")
    name = text(0x310, b"\0\0MessageBoxA")
    put(0x340, "3" + pointer, name, flag | 7, 0)
    put(0x360, "3" + pointer, base + 0x1000, base + 0x1008, 0)
    put(0x380, "8I", 1, rdata_rva + 0x300, 0, rdata_rva + 0x360, rdata_rva + 0x340, 0, 0, 0)
    # The exports: a function, data, a forwarder, two names for one address and an export without a name
    export = 0x400
    put(export, "IIHHIIIIIII", 0, 0, 0, 0, rdata_rva + 0x480, 5, 6, 4, rdata_rva + 0x428, rdata_rva + 0x440, 0x2450)
    put(0x428, "6I", 0x1000, 0x3000, rdata_rva + 0x4F0, 0, 0x1010, 0x1000)
    export_names = [b"Alpha", b"Beta", b"Data", b"Forward"]
    put(0x440, "4I", *(text(0x490 + 0x10 * i, name) for i, name in enumerate(export_names)))
    put(0x450, "4H", 0, 5, 1, 2)
    text(0x480, b"rich.dll")
    text(0x4F0, b"NTDLL.RtlExitUserThread")
    # The resources: an entry with an ID and an entry with names
    put(0x600, "IIHHHH", 0, 0, 0, 0, 1, 1)
    put(0x610, "4I", 0x80000100, 0x80000040, 10, 0x80000060)
    for directory, entry in ((0x640, 0x80000080), (0x660, 0x800000A0)):
        put(directory, "IIHHHHII", 0, 0, 0, 0, 0, 1, 101, entry)
    for directory, language, entry in ((0x680, 0x409, 0xC0), (0x6A0, 0, 0xD0)):
        put(directory, "IIHHHHII", 0, 0, 0, 0, 0, 1, language, entry)
    put(0x6C0, "8I", rdata_rva + 0x7C0, 16, 1252, 0, rdata_rva + 0x7D0, 8, 0, 0)
    put(0x700, "H4s", 2, "RC".encode("utf-16le"))
    rdata[0x7C0:0x7D8] = b"resource data 01some.txt"
    # The base relocations
    kind = 10 if is64 else 3
    put(0x800, "IIHHHH", 0x3000, 16, kind << 12 | 0x10, kind << 12 | 0x20, kind << 12 | 0x7F8, 0)
    put(0x810, "IIHH", 0x2000, 12, kind << 12 | 0x360, kind << 12 | 0x368)
    # The TLS directory and the callbacks
    put(0x900, "4" + pointer, base + 0x3000, base + 0x3010, base + 0x3020, base + 0x3040)
    # The load configuration
    put(0xA00, "I", 0x94 if is64 else 0x5C)
    # The debug directory: a CodeView entry
    put(0xC00, "IIHHIIII", 0, 0, 0, 0, 2, 0x30, rdata_rva + 0xC40, 0x800 + 0xC40)
    rdata[0xC40:0xC58] = b"RSDS" + bytes(range(16)) + struct.pack("<I", 1)
    text(0xC58, b"rich.pdb")
    # The exception directory
    if is64:
        put(0xD00, "6I", 0x1000, 0x1010, rdata_rva + 0xD40, 0x1010, 0x1020, rdata_rva + 0xD50)
        rdata[0xD40:0xD48] = bytes([1, 4, 2, 0, 4, 0x32, 1, 0x30])
        rdata[0xD50:0xD60] = bytes([9, 4, 1, 0, 4, 0x32, 0, 0]) + struct.pack("<II", 0x1000, 0)
    # The bound imports
    put(0xE00, "IHHIHH", 1, 0x20, 0, 0, 0, 0)
    text(0xE20, b"KERNEL32.dll")

    data = bytearray(0x200)
    struct.pack_into("<" + pointer, data, 0x10, base + 0x1000)
    struct.pack_into("<" + pointer, data, 0x20, base + 0x1010)
    struct.pack_into("<3" + pointer, data, 0x40, base + 0x1000, base + 0x1010, 0)
    sections = [
        (b".text", 0x1000, 0x40, b"\x55\x8b\xec\xc3" * 16, 0x60000020),
        (b".rdata", rdata_rva, len(rdata), bytes(rdata), 0x40000040),
        (b".data", 0x4000 - 0x1000 + 0x1000, 0x900, bytes(data), 0xC0000040),
    ]
    directories = {
        0: (rdata_rva + export, 0x110),
        1: (rdata_rva, 60),
        2: (rdata_rva + 0x600, 0x200),
        3: (rdata_rva + 0xD00, 24) if is64 else (0, 0),
        5: (rdata_rva + 0x800, 28),
        6: (rdata_rva + 0xC00, 28),
        9: (rdata_rva + 0x900, 40 if is64 else 24),
        10: (rdata_rva + 0xA00, 0x94 if is64 else 0x5C),
        11: (rdata_rva + 0xE00, 16),
        13: (rdata_rva + 0x380, 64),
    }
    header = bytearray(0x400)
    header[:2] = b"MZ"
    struct.pack_into("<I", header, 0x3C, 0x80)
    header[0x80:0x84] = b"PE\0\0"
    optional_size = 240 if is64 else 224
    machine = 0x8664 if is64 else 0x14C
    struct.pack_into("<HHIIIHH", header, 0x84, machine, 3, 0x60000000, 0, 0, optional_size, 0x2022)
    optional = 0x98
    struct.pack_into("<HBBIIIII", header, optional, 0x20B if is64 else 0x10B, 14, 0, 0x200, 0x1A00, 0, 0x1000, 0x1000)
    if is64:
        struct.pack_into("<Q", header, optional + 24, base)
    else:
        struct.pack_into("<II", header, optional + 24, rdata_rva, base)
    struct.pack_into("<IIHHHHHH", header, optional + 32, 0x1000, 0x200, 6, 0, 0, 0, 6, 0)
    struct.pack_into("<IIIIHH", header, optional + 52, 0, 0x5000, 0x400, 0, 2, 0x140)
    form = "<QQQQII" if is64 else "<IIIIII"
    struct.pack_into(form, header, optional + 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    for index, (rva, size) in directories.items():
        struct.pack_into("<II", header, optional + (112 if is64 else 96) + 8 * index, rva, size)
    body = bytearray()
    for index, (name, rva, size, contents, characteristics) in enumerate(sections):
        raw_size = align(len(contents), 0x200)
        fields = (name, size, rva, raw_size, 0x400 + len(body), 0, 0, 0, 0, characteristics)
        struct.pack_into("<8sIIIIIIHHI", header, optional + optional_size + 40 * index, *fields)
        body += contents.ljust(raw_size, b"\0")
    # The CodeView entry has the offset of its data in the file.
    struct.pack_into("<I", body, 0x200 + 0xC18, 0x400 + 0x200 + 0xC40)
    return bytes(header + body)


def make_mutation(rng: random.Random, data: bytes) -> list:
    """Get a list of (offset, bytes) changes, and a size for the file."""
    optional = 0x98
    changes = []
    for _ in range(rng.choice([1, 1, 1, 2, 3, 5])):
        kind = rng.random()
        width = rng.choice([1, 2, 4, 4, 4, 8])
        if kind < 0.2:
            offset = 0x80 + rng.randrange(0x18 + 0x60)
        elif kind < 0.4:
            offset = optional + (96 if len(data) and data[optional + 1] == 1 else 112) + 4 * rng.randrange(32)
            width = 4
        elif kind < 0.5:
            offset = optional + 224 + rng.randrange(0x90)
        else:
            table = rng.choice([0, 0x20, 0x100, 0x200, 0x240, 0x280, 0x340, 0x360, 0x380, 0x400, 0x428, 0x440, 0x450])
            table = rng.choice([table, 0x600, 0x640, 0x680, 0x6C0, 0x800, 0x810, 0x900, 0xA00, 0xC00, 0xD00, 0xE00])
            offset = 0x600 + table + (rng.randrange(0x40) & ~rng.choice([0, 3, 3]))
        current = int.from_bytes(data[offset : offset + width], "little")
        value = rng.choice(
            [
                rng.choice(INTERESTING),
                rng.getrandbits(8 * width),
                current + rng.choice([-0x1000, -8, -4, -1, 1, 4, 8, 0x200, 0x1000]),
                current ^ (1 << rng.randrange(8 * width)),
                rng.randrange(0x1000, 0x5000),
            ]
        )
        changes.append([offset, (value & ((1 << 8 * width) - 1)).to_bytes(width, "little").hex()])
    size = rng.randrange(0x100, len(data)) if rng.random() < 0.05 else len(data)
    return [changes, size]


def describe_image(image: loaders.LoadedImage) -> dict:
    exports = image.exports
    metadata = image.pe_metadata
    relocations = image.relocations
    return {
        "arch": image.arch,
        "module_type": image.module_type,
        "name": image.name,
        "emu_path": image.emu_path,
        "image_base": image.image_base,
        "image_size": image.image_size,
        "regions": [[r.base, len(r.data), get_digest(r.data), r.name, r.perms] for r in image.regions],
        "imports": [[i.iat_address, i.dll_name, i.func_name, i.source] for i in image.imports],
        "exports": [[e.name, e.address, e.ordinal, e.kind, e.forwarder] for e in exports.entries],
        "first": sorted([rva, e.ordinal] for rva, e in exports.first.items()),
        "first_names": sorted([rva, name] for rva, name in exports.first_names.items()),
        "names": sorted([name.encode().hex(), rva] for name, rva in exports.names.items()),
        "ordinals": sorted([ordinal, rva] for ordinal, rva in exports.ordinals.items()),
        "rvas": list(exports.rvas),
        "stubs": list(exports.stubs),
        "stub_numbers": sorted([rva, number] for rva, number in exports.stub_numbers.items()),
        "data": list(exports.data),
        "entry_points": image.entry_points,
        "visible_in_peb": image.visible_in_peb,
        "stack_size": image.stack_size,
        "tls_callbacks": [rva & U64 for rva in image.tls_callbacks],
        "tls_directory": image.tls_directory,
        "resource_directory": image.resource_directory,
        "sections": [[s.name, s.virtual_address, s.virtual_size, s.perms] for s in image.sections],
        "metadata": metadata
        and [
            metadata.subsystem,
            metadata.timestamp,
            metadata.machine,
            metadata.magic,
            metadata.dll_characteristics,
            [[r.id, r.data_rva, r.size, r.type_id, r.entry_rva, r.lang_id] for r in metadata.resources],
        ],
        "source": image.source,
        "relocations": None if relocations is None else [[r.rva, r.type] for r in relocations],
        "problems": image.problems,
        "is_dep_enabled": loaders.is_dep_enabled(image),
    }


def describe_pe(data: bytes) -> dict:
    messages.clear()
    result: dict = {}
    try:
        image = loaders.PeLoader(data=data, emu_path="C:\\Windows\\Rich.X.dll").make_image()
        result["image"] = describe_image(image)
    except Exception as error:
        result["image"] = describe_error(error)
    else:
        for base in (image.image_base + 0x20000, 0x10000):
            try:
                relocated = loaders.relocate_image(image, base)
            except ValueError as error:
                result[f"at_{base:x}"] = str(error)
                continue
            module = loaders.RuntimeModule(relocated)
            description = describe_image(relocated)
            exports = [[e.name, e.address] for e in module.get_exports()]
            result[f"at_{base:x}"] = [description, repr(module), module.get_ep(), module.file_stem, exports]
    result["log"] = list(messages)
    try:
        pe = common._PeParser(data=data, emu_path="emu")
        imports = [[address, dll, name] for address, (dll, name) in pe.imports.items()]
        values = [pe.file_size, pe.base, pe.hash, pe.image_size, get_digest(pe.mapped_image), pe.ep, pe.stack_commit]
        result["parser"] = [imports, *values, pe.arch, pe.is_dotnet(), bool(pe.is_dll()), bool(pe.is_exe())]
        pe.rebase(pe.base + 0x20000)
        result["rebased"] = [pe.base, get_digest(pe.mapped_image), len(pe.imports)]
    except Exception as error:
        result["parser_error"] = describe_error(error)
    return result


def make_pe_cases(rng: random.Random, scale: int) -> list:
    cases = []
    for arch in (32, 64):
        data = build_rich_pe(arch)
        shellcode = loaders.ShellcodeLoader(data=data[0x400:0x440], arch=arch).make_image()
        case = {"file": data.hex(), "arch": arch, "expected": describe_pe(data)}
        case["shellcode"] = describe_image(shellcode)
        case["mutations"] = []
        for _ in range(200 * scale):
            changes, size = make_mutation(rng, data)
            mutated = bytearray(data)
            for offset, value in changes:
                mutated[offset : offset + len(value) // 2] = bytes.fromhex(value)
            digest = get_digest(to_json(describe_pe(bytes(mutated[:size]))).encode())
            case["mutations"].append([changes, size, digest])
        cases.append(case)
    return cases


# Synthetic API modules


def make_handler(functions: dict[str, int | None], data: list[str]) -> ApiHandler:
    """Make a handler object with these hooks."""
    hooks: dict[str, Callable] = {}
    for index, (name, ordinal) in enumerate(functions.items()):

        def handler(self, emu, argv, ctx=None):
            return 0

        hooks[f"h{index}"] = ApiHandler.apihook(name, argc=1, ordinal=ordinal)(handler)
    for index, name in enumerate(data):

        def data_handler(self, ptr=0):
            return 0

        hooks[f"d{index}"] = ApiHandler.impdata(name)(data_handler)
    handler_class = type("Handler", (ApiHandler,), hooks)
    return handler_class.__new__(handler_class)


def make_api_image_cases(database: sigdb.SignatureDatabase) -> list:
    nt_functions = {"NtClose": None, "ZwOpenKey": None, "ExFreePool": None}
    handlers: dict[str, tuple[dict[str, int | None], list[str]]] = {
        "kernel32": ({"Sleep": None, "NotInTheManifest": None, "CreateFile": None}, ["BaseThreadInitThunk"]),
        "ntdll": ({"RtlExitUserThread": None}, []),
        "ntoskrnl": (nt_functions, ["PsLoadedModuleList"]),
        "wsock32": ({"send": 19}, []),
        "mfc42": ({"ordinal_only": None}, []),
        "custom": ({"One": 1, "Seven": 7, "Four": None, "X" * 40: None}, ["Table", "Four"]),
        "bad": ({"One": 1, "Uno": 1}, []),
        "worse": ({"One": 1}, ["Uno", "One"]),
        "large": ({"One": 0x10000}, []),
        "caf\u00e9": ({"One": None}, []),
        "caf\u00e9s": ({"caf\u00e9": None}, []),
        "speakeasy_callbacks": ({}, []),
    }
    cases = []
    for name, (functions, data) in handlers.items():
        for arch, base in ((32, 0x71000000), (64, 0x7FF000000000), (32, 0xFFFF0000)):
            api = make_handler(functions, data) if name != "speakeasy_callbacks" else None
            nt_handler = None
            if name == "ntdll":
                nt_handler = make_handler(nt_functions, ["PsLoadedModuleList"])
                api._nt_handler = nt_handler
            emu_path = f"C:\\Windows\\system32\\{name}.dll"
            loader = api_image.ApiModuleLoader(
                name=name, arch=arch, base=base, emu_path=emu_path, signature_db=database, api=api
            )
            try:
                expected = describe_image(loader.make_image())
                expected = get_digest(to_json(expected).encode()) if len(expected["exports"]) > 50 else expected
            except UnicodeEncodeError:
                expected = "not ASCII"
            except ValueError as error:
                expected = str(error)
            case = {"name": name, "arch": arch, "base": base, "emu_path": emu_path, "expected": expected}
            if api is not None:
                case["handler"] = [functions, data]
            if nt_handler is not None:
                case["nt_handler"] = [nt_functions, ["PsLoadedModuleList"]]
            cases.append(case)
    return cases


def make_stub_cases(rng: random.Random) -> list:
    cases = []
    for arch in (32, 64):
        for _ in range(10):
            address, target = rng.getrandbits(arch), rng.getrandbits(arch)
            jump = api_image.encode_jump(arch, address, target).hex()
            cases.append([arch, address, target, jump, api_image.encode_api_stub(arch, address, target).hex()])
    return cases


def make_manifest_cases() -> list:
    cases = []
    for root in (export_manifest.MANIFEST_ROOT, export_manifest.ORDINAL_NAMES_ROOT):
        for arch in ("x64", "x86"):
            for name in sorted(export_manifest.get_resource_names(root, arch)):
                manifest = export_manifest.get_export_manifest(name, arch)
                names = export_manifest.get_ordinal_names(name, arch)
                if root == export_manifest.MANIFEST_ROOT:
                    values = [manifest.file, manifest.export_name, manifest.file_version, manifest.timestamp]
                    values += [manifest.size_of_image, manifest.sha256]
                    entries = [[e.ordinal, e.name, e.forwarder, e.kind] for e in manifest.exports]
                    exports = len(export_manifest.get_export_names(name, arch))
                else:
                    values = []
                    entries = [[e.ordinal, e.name, e.kind] for e in names.names]
                    exports = 0
                ordinals = [[n, export_manifest.get_ordinal_name(name, arch, n)] for n in (0, 1, 2, 17, 500, 70000)]
                digest = get_digest(to_json([values, entries]).encode())
                cases.append([root.name, arch, name, digest, exports, ordinals])
    return cases


# Unwinding


def make_unwind_cases(rng: random.Random, scale: int) -> list:
    cases = []
    base, stack = 0x140000000, 0x20000
    for _ in range(150 * scale):
        memory = Memory()
        memory.add(base, bytes(0x4000))
        memory.add(stack, struct.pack("<512Q", *(rng.choice([rng.getrandbits(64), base + 0x1000]) for _ in range(512))))
        memory.write(base, b"MZ")
        memory.write(base + 0x3C, struct.pack("<I", 0x80))
        begins = sorted(rng.randrange(0x1000, 0x2000) for _ in range(6))
        if rng.random() < 0.1:
            rng.shuffle(begins)
        infos = [0x3000 + 0x80 * i for i in range(6)]
        entries = []
        for i, begin in enumerate(begins):
            end = begins[i + 1] if i + 1 < 6 else begin + 0x100
            indirect = rng.random() < 0.1
            entries.append((begin, end, 0x2800 + 12 * rng.randrange(6) | 1 if indirect else infos[i]))
        memory.write(base + 0x2800, b"".join(struct.pack("<III", *entry) for entry in entries))
        size = 72 if rng.random() < 0.9 else rng.choice([0, 13, 71, 0x10000])
        memory.write(base + 0x80 + 0x88 + 24, struct.pack("<II", 0x2800 if rng.random() < 0.95 else 0, size))
        for i, info in enumerate(infos):
            codes = bytearray()
            count = rng.randrange(8)
            while len(codes) < 2 * count:
                op = rng.choice([0, 0, 1, 2, 2, 3, 4, 5, 8, 9, 10, 6, 15])
                codes += bytes([rng.choice([0, 4, 8, 20]), op | rng.randrange(16) << 4])
                if op in (1, 4, 5, 8, 9):
                    codes += struct.pack("<H", rng.randrange(0x40))
                    if op in (5, 9) or (op == 1 and codes[-3] >> 4):
                        codes += struct.pack("<H", 0)
            flags = rng.choice([0, 1, 2, 3, 4, 4])
            header = bytes([1 | flags << 3, rng.choice([0, 4, 20]), len(codes) // 2, rng.choice([0, 5, 0x25, 0x13])])
            codes = codes.ljust(align(len(codes), 4), b"\0")
            chain = struct.pack("<III", *entries[rng.randrange(6)]) if flags & 4 else struct.pack("<III", 0x1234, 5, 6)
            memory.write(base + info, header + codes + chain)
        context = windefs.CONTEXT64(8)
        registers = {name: rng.choice([stack + 8 * rng.randrange(256), rng.getrandbits(64)]) for name in unwind.GPRS}
        registers["Rsp"] = stack + 8 * rng.randrange(256)
        for name, value in registers.items():
            setattr(context, name, value)
        pc = base + rng.randrange(0xF00, 0x2100)
        handler_type = rng.choice([0, 1, 2])
        case = {"base": base, "pc": pc, "registers": registers, "type": handler_type}
        table = unwind.FunctionTable(base + 0x2800, base, base + 0x1000, base + 0x2000, rng.choice([6, 6, 3, 900]))
        case["count"] = table.count
        for key, find in (
            ("search", lambda: unwind.search_function_table(memory.read, table, pc)),
            ("table", lambda: list(unwind.read_function_table(memory.read, table.identifier, table.count))),
            ("function", lambda: unwind.lookup_function_entry(memory.read, base, pc)),
        ):
            try:
                found = find()
            except (ValueError, struct.error):
                case[key] = "error"
            else:
                if isinstance(found, unwind.RuntimeFunction):
                    found = [found.image_base, found.address, found.begin, found.end, found.unwind_info]
                case[key] = found
        if isinstance(case["function"], list):
            function = unwind.RuntimeFunction(*case["function"])
            try:
                info = unwind.virtual_unwind(memory.read, function, pc, context, handler_type)
            except (ValueError, struct.error, unwind.UnwindError):
                case["unwound"] = "error"
            else:
                state = [getattr(context, name) for name in (*unwind.GPRS, "Rip")]
                xmm = [[getattr(context, f"Xmm{i}").Low, getattr(context, f"Xmm{i}").High & U64] for i in range(16)]
                frame = [info.establisher_frame & U64, info.handler, info.handler_data]
                case["unwound"] = [frame, state, xmm]
        cases.append(case | {"memory": memory.dump()})
    return cases


# Calls


class CallGuest:
    """The parts of the emulator that find_call_site uses."""

    def __init__(self, arch: int, memory: Memory, registers: dict[str, int], return_address: int) -> None:
        self.arch = arch
        self.memory = memory
        self.registers = registers
        self.return_address = return_address
        mode = capstone.CS_MODE_64 if arch == 64 else capstone.CS_MODE_32
        self.call_site_decoder = call_site.CallSiteDecoder(mode)

    def get_ret_address(self) -> int:
        return self.return_address

    def get_ptr_size(self) -> int:
        return self.arch // 8

    def reg_read(self, name: str) -> int:
        return self.registers.get(name, 0)

    def mem_read(self, address: int, size: int) -> bytes:
        try:
            return self.memory.read(address, size)
        except ValueError:
            raise unicorn.UcError(unicorn.UC_ERR_READ_UNMAPPED) from None


def make_call_site_cases(rng: random.Random, scale: int) -> list:
    cases = []
    for _ in range(300 * scale):
        arch = rng.choice([32, 64])
        width = arch // 8
        base, entry = 0x401000, rng.choice([0x70001010, 0x402200, 0xFFFFFFF0])
        memory = Memory()
        memory.add(base, bytes(rng.choice([0x90, 0xCC, 0, 0x48, 0xFF, rng.randrange(256)]) for _ in range(0x1000)))
        memory.add(0x402000, bytes(0x1000))
        slot = 0x402000 + 8 * rng.randrange(8)
        names = ["ax", "bx", "cx", "dx", "si", "di", "bp", "sp"]
        registers = {("r" if arch == 64 else "e") + name: rng.randrange(0x402000, 0x402100) for name in names}
        if arch == 64:
            registers |= {f"r{i}": rng.randrange(0x402000, 0x402100) for i in range(8, 16)}
        site = base + rng.choice([0, 1, 5, 0x100, 0xFF0 + rng.randrange(8)])
        thunk = base + 0x800
        target = rng.choice([entry, entry, thunk])
        memory.write(slot, target.to_bytes(8, "little"))

        def relative(address: int, size: int, to: int) -> bytes:
            return struct.pack("<I", (to - address - size) & 0xFFFFFFFF)

        def indirect(address: int, code: bytes, to: int) -> bytes:
            size = len(code) + 4
            return code + (relative(address, size, to) if arch == 64 else struct.pack("<I", to))

        register = rng.choice(list(registers))
        number = capstone_register_number(register)
        prefix = b"\x41" if number >= 8 else b""
        kind = rng.randrange(8)
        if kind == 0:
            code = b"\xe8" + relative(site, 5, target)
        elif kind == 1:
            code = indirect(site, b"\xff\x15", slot)
        elif kind == 2:
            registers[register] = target - (width if number == 4 else 0)
            code = prefix + bytes([0xFF, 0xD0 | number & 7])
        elif kind == 3 and number & 7 != 4:
            registers[register] = slot - 0x10
            code = prefix + bytes([0xFF, 0x50 | number & 7, 0x10])
        elif kind == 4:
            memory.write(slot + 0x100, target.to_bytes(8, "little"))
            index, base_register = ("rcx", "rbx") if arch == 64 else ("ecx", "ebx")
            registers[index], registers[base_register] = 0x20, slot
            code = b"\xff\x54\x8b\x80"
            memory.write(slot, target.to_bytes(8, "little"))
        elif kind == 5:
            code = b"\x64" + indirect(site + 1, b"\xff\x15", slot)
        elif kind == 6:
            code = b"\xff\x54\x24\x08"
            registers["rsp" if arch == 64 else "esp"] = slot - 8 - width
        else:
            code = indirect(site + 1, b"\xff\x15", slot) if arch == 32 else b"\x48" + indirect(site + 1, b"\xff\x15", slot)
        memory.write(site, code)
        end = site + len(code)
        if rng.random() < 0.4:
            memory.write(end, rng.choice([b"\x0f\x1f\x44\x00\x00", b"\x90", b"\x66\x90"]))
        hops = rng.choice([1, 1, 2, 4, 5, 6])
        for hop in range(hops):
            address = thunk + 0x10 * hop
            to = entry if hop + 1 == hops else address + 0x10
            memory.write(slot + 0x40 + 8 * hop, to.to_bytes(8, "little"))
            jump = b"\xe9" + relative(address, 5, to)
            if rng.random() < 0.4:
                jump = indirect(address, b"\xff\x25", slot + 0x40 + 8 * hop)
            memory.write(address, jump)
        if rng.random() < 0.05:
            end = rng.choice([0, 5, 0x401003, 0x500000, end + 1])
        guest = CallGuest(arch, memory, registers, end)
        found = call_site.find_call_site(guest, entry)
        case = {"arch": arch, "memory": memory.dump(), "registers": registers, "return_address": end}
        cases.append(case | {"entry": entry, "expected": found})
    return cases


def capstone_register_number(name: str) -> int:
    if name[1:].isdigit():
        return int(name[1:])
    return ["ax", "cx", "dx", "bx", "sp", "bp", "si", "di"].index(name[1:])


def make_disasm_cases(rng: random.Random, scale: int) -> list:
    cases = []
    for arch, mode in ((32, capstone.CS_MODE_32), (64, capstone.CS_MODE_64)):
        engine = capstone.Cs(capstone.CS_ARCH_X86, mode)
        for _ in range(200 * scale):
            prefix = rng.choice([b"", b"", b"\x0f", b"\x66\x0f", b"\xf3\x0f", b"\xc5", b"\x48", b"\x62"])
            data = prefix + rng.randbytes(15)
            address = rng.getrandbits(arch - 1)
            text = [list(instruction) for instruction in engine.disasm_lite(data, address)]
            cases.append([arch, data.hex(), address, text])
    return cases


# Imports of mapped images


def make_mapped_import_cases(rng: random.Random, scale: int) -> list:
    cases = []
    base = 0x500000
    for number in range(100 * scale):
        arch = rng.choice([32, 64])
        data = build_rich_pe(arch)
        image = bytearray(loaders.PeLoader(data=data).make_image().regions[0].data.ljust(0x5000, b"\0"))
        for _ in range(rng.choice([1, 2, 3]) if number > 3 else 0):
            offset = rng.choice([0x2000, 0x2100, 0x2110, 0x2120, 0x2200, 0x2240, 0x2280, 0xF8, 0x80, 0x98])
            offset += rng.randrange(0x20)
            size = rng.choice([1, 2, 4])
            value = rng.choice([rng.getrandbits(32), 0, 0x3FFE, 0x4FFF, rng.randrange(0x5000), 0xE9])
            image[offset : offset + size] = value.to_bytes(4, "little")[:size]
        memory = Memory()
        memory.add(base, bytes(image[: rng.choice([0x5000, 0x5000, 0x5000, 0x2290, 0x2104, 0x2000])]))
        ptr_size = arch // 8 if rng.random() < 0.95 else 12 - arch // 8
        messages.clear()
        slots = []
        try:
            for slot in mapped_imports.get_import_slots(memory.read, base, ptr_size):
                try:
                    reference = slot.get_reference()
                except ValueError:
                    reference = None
                flags = [slot.has_ilt, slot.is_ordinal, slot.is_bound_externally]
                slots.append([slot.dll, slot.iat, slot.thunk, slot.current, *flags, reference])
                if len(slots) == 40:
                    break
        except (ValueError, struct.error) as error:
            slots = str(error)
        case = {"memory": memory.dump(), "base": base, "ptr_size": ptr_size}
        cases.append(case | {"expected": slots, "log": list(messages)})
    return cases


# Signatures

SIGNATURES = {
    "format": 2,
    "source": "test",
    "version": "1",
    "commit": "abc",
    "dll_aliases": {"alias": "one"},
    "name_prefixes": {"psapi": ["K32"]},
    "enums": {
        "COLOR": {"v": [["RED", 1], ["GREEN", 2], ["BLUE", 4], ["PURPLE", 5]]},
        "ACCESS": {"v": [["READ", 1], ["WRITE", 2], ["ALL", 3], ["HUGE", 0x100000000]], "f": 1},
    },
    "structs": {
        "POINT": {"s": [8, 8], "f": [["x", "i32", 0, 0], ["y", "i32", 4, 4]]},
        "NODE": {
            "s": [84, 104],
            "f": [
                ["Next", "ps:NODE", 0, 0],
                ["Name", "S", 4, 8],
                ["Color", "u32:COLOR", 8, 16],
                ["Flag", "b", 12, 20],
                ["Point", "st:POINT:8", 16, 24],
                ["Id", "g", 24, 32],
                ["Text", "arr:4:u16", 40, 48],
                ["Bytes", "arr:20:u8", 48, 56],
                ["Numbers", "arr:3:i32", 68, 76],
                ["Ratio", "f32", 80, 88],
            ],
        },
        "UNICODE_STRING": {
            "s": [8, 16],
            "f": [["Length", "u16", 0, 0], ["MaximumLength", "u16", 2, 2], ["Buffer", "S", 4, 8]],
        },
        "ANSI_STRING": {
            "s": [8, 16],
            "f": [["Length", "u16", 0, 0], ["MaximumLength", "u16", 2, 2], ["Buffer", "s", 4, 8]],
        },
        "LARGE_INTEGER": {"s": [8, 8], "f": [["QuadPart", "i64", 0, 0]], "u": 1},
        "OPAQUE": {"s": [12, 24], "f": []},
        "HOLDER": {
            "s": [28, 48],
            "f": [
                ["String", "st:UNICODE_STRING:8/16", 0, 0],
                ["Time", "st:LARGE_INTEGER:8", 8, 16],
                ["Hidden", "st:OPAQUE:12/24", 16, 24],
                ["Many", "arr:10:u16", 26, 46],
            ],
        },
    },
    "functions": {
        "Aggregates": [
            {
                "dll": "one",
                "ret": "v",
                "params": [["p", "st:POINT:8", "i"], ["g", "g", "i"], ["s", "st:OPAQUE:12/24", "i"], ["i", "i64", ""]],
            }
        ],
        "Buffers": [
            {
                "dll": "one",
                "ret": "b",
                "params": [
                    ["a", "a:u16", "o", {"c": 1}],
                    ["n", "u32", "i"],
                    ["b", "p", "o", {"n": 4}],
                    ["c", "a:u32", "o", {"k": 6}],
                    ["m", "p:u32", "io"],
                    ["e", "p", "o"],
                    ["f", "ps:NODE", "o"],
                    ["h", "p:u32", "o?"],
                    ["j", "S", "o"],
                ],
                "sle": 1,
            }
        ],
        "Floats": [{"dll": "Two.DLL", "ret": "f64", "params": [["a", "f32", "i"], ["b", "f64", "i"], ["c", "u8", "i"]]}],
        "K32Enum": [{"dll": "kernel32", "ret": "u64", "params": []}],
        "Mixed": [
            {
                "dll": "one",
                "ret": "h",
                "params": [
                    ["a", "s", "i"],
                    ["b", "S", "i"],
                    ["c", "u32:COLOR", "i"],
                    ["d", "u32:ACCESS", "i"],
                    ["e", "b", "i"],
                    ["f", "B", "i"],
                    ["g", "h", "i"],
                    ["h", "ps:NODE", "i"],
                    ["i", "ps:UNICODE_STRING", "i"],
                    ["j", "ps:ANSI_STRING", "i"],
                    ["k", "ps:HOLDER", "i"],
                    ["l", "ps:LARGE_INTEGER", "i"],
                    ["m", "ps:MISSING", "i"],
                    ["n", "u16:MISSING", "i"],
                    ["o", "up", "i"],
                ],
                "conv": "cdecl",
            },
            {"dll": "two", "ret": "u64", "params": [["x", "u32", "i"]], "arch": ["x64", "arm64"]},
            {"dll": "two", "ret": "u64", "params": [["y", "u32", "i"]], "arch": ["x86"], "skip": "inline"},
        ],
        "Variadic": [{"dll": "two", "ret": "i32", "params": [["f", "s", "i"]], "variadic": 1, "conv": "cdecl"}],
    },
}


def describe_signature(signature: sigdb.FuncSig | None, ptr_size: int) -> list | None:
    if signature is None:
        return None
    params = [
        [p.name, p.code, p.flags, p.buffer_len and list(p.buffer_len), p.slots(ptr_size), p.is_in, p.is_out]
        for p in signature.params
    ]
    s = signature
    result = [s.name, s.dll, s.ret, params, s.conv, s.variadic, s.arch and list(s.arch), s.set_last_error, s.skip]
    return [*result, s.supports_emulation(ptr_size)]


def make_signature_cases(rng: random.Random, scale: int, database: sigdb.SignatureDatabase) -> dict:
    lookups = []
    names = [*SIGNATURES["functions"], "Enum", "Missing"]
    for arch, ptr_size in (("x86", 4), ("x64", 8)):
        for dll in ("ONE.dll", "two", "alias", "psapi.dll", "other"):
            for name in names:
                signature = describe_signature(database.lookup(dll, name, arch), ptr_size)
                lookups.append([dll, name, arch, ptr_size, signature])
            functions = database.get_functions(dll, arch).values()
            lookups.append([dll, None, arch, ptr_size, [describe_signature(s, ptr_size) for s in functions]])
    calls = []
    for _ in range(80 * scale):
        ptr_size = rng.choice([4, 8])
        memory = Memory()
        base = 0x10000
        memory.add(base, rng.randbytes(0x400) + bytes(0x400))
        pointers = [base + 0x20 * i for i in range(32)] + [0, 0x5000, base + 0x7F8, base + 0x7FF]
        for i in range(0, 0x400, ptr_size):
            if rng.random() < 0.6:
                value = rng.choice([rng.choice(pointers), rng.randrange(8), 0x410041, 0x41424344])
                memory.write(base + i, value.to_bytes(ptr_size, "little"))
        name = rng.choice(["Aggregates", "Buffers", "Floats", "Mixed", "Mixed", "Mixed"])
        signature = database.lookup("one", name, "x64" if ptr_size == 8 else "x86")
        slots = []
        for param in signature.params:
            for _ in range(param.slots(ptr_size)):
                is_small = param.kind in sigdb.INT_KINDS + sigdb.BOOL_KINDS
                values = [0, 1, 2, 3, 5, 6, 16, rng.getrandbits(32)]
                slots.append(rng.choice(values if is_small else pointers + values[-1:]) & ((1 << 8 * ptr_size) - 1))
        xmm = [rng.getrandbits(64), struct.unpack("<Q", struct.pack("<d", 1.5))[0]]
        formatter = sigfmt.ArgFormatter(database, ptr_size, memory.read, lambda index: xmm[index])
        values = signature.values_from_slots(slots, ptr_size)
        rendered = []
        for index, (param, value) in enumerate(zip(signature.params, values)):
            try:
                rendered.append(formatter.render_param(param, value, index))
            except (OverflowError, IndexError):
                rendered.append(sigfmt.RenderedArg("error", sigfmt.ApiArgType.TEXT))

        def read_uint(address: int, size: int) -> int | None:
            try:
                return int.from_bytes(memory.read(address, size), "little")
            except ValueError:
                return None

        sizes = [
            sigdb.out_buffer_size(signature, i, values, ptr_size, database.lookup_struct, read_uint)
            for i in range(len(signature.params))
        ]
        args = [arg.model_dump(mode="json") for arg in sigfmt.get_call_args(signature, ptr_size, rendered, slots)]
        case = {"function": name, "ptr_size": ptr_size, "memory": memory.dump(), "slots": slots, "xmm": xmm}
        calls.append(case | {"args": args, "sizes": sizes})
    return {"document": SIGNATURES, "lookups": lookups, "calls": calls}


# Small functions


def make_common_cases() -> dict:
    dlls = ["KERNEL32", "api-ms-win-core-file-l1-1-0", "API-MS-Win-Core-ProcessThreads-l1-1-1", "ucrtbase", "MSVCR100"]
    dlls += ["wsock32", "ntoskrnl", "kernelbase", "foo", "api-ms-win-core-string-l2-1-0", "sspicli", "crtdll", ""]
    forwarders = ["NTDLL.RtlExit", "a.#1", "a.#0", "a.#65535", "a.#65536", "a.#", "a.#0001", "a.b.c", ".a", "a.", "a"]
    forwarders += ["a\\b.c", "a:.c", "a b.c", "a.b\0", "", "caf\u00e9.x", "..x", "a..x", "a.#1x", "\x7f.a", "\x1f.a"]

    def check(value: str) -> str | None:
        try:
            loaders.validate_forwarder(value)
        except ValueError as error:
            return str(error)
        return None

    names = ["?f@C@@QAEXXZ", "?f@C@@SAXXZ", "?f@@YAXXZ", "??0C@@QAE@XZ", "?f@C@@QEAAXXZ", "?f@C@@UBEHXZ", "x?f@C@@QAEXXZ"]
    times = [0, 1, 9, 10, 116444736000000000, 133000000000000000, 2650467743999999999, 2650467744000000000, U64]
    dates = []
    for value in times:
        try:
            when = common.get_datetime_from_filetime(value)
        except OverflowError:
            dates.append([value, None])
        else:
            dates.append([value, common.get_filetime(when)])
    now = datetime.datetime(2024, 2, 29, 12, 30, 15, 250001)
    return {
        "dlls": [[name, list(common.get_dll_hosts(name)), common.normalize_dll_name(name)] for name in dlls],
        "forwarders": [[value, check(value)] for value in forwarders],
        "thiscall": [[name, bool(common.THISCALL_MEMBER.match(name))] for name in names],
        "filetimes": dates,
        "local_time": [now.isoformat(), common.get_filetime(now.replace(tzinfo=datetime.timezone.utc))],
        "perms": [
            [chars, loaders.perms_from_section_chars(chars), loaders.get_prot_string(loaders.perms_from_section_chars(chars))]
            for chars in (0, 0x20000000, 0x40000000, 0x80000000, 0xE0000020)
        ],
    }


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--seed", type=int, default=1)
    parser.add_argument("--scale", type=int, default=1)
    parser.add_argument("--out", type=Path, default=Path(__file__).with_name("cases.json"))
    args = parser.parse_args()
    logger = logging.getLogger("speakeasy")
    logger.addHandler(Collector())
    logger.setLevel(logging.WARNING)
    logger.propagate = False
    rng = random.Random(args.seed)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "signatures.json.gz"
        path.write_bytes(gzip.compress(json.dumps(SIGNATURES).encode()))
        source = sigdb.Win32MetadataSource(str(path))
        database = sigdb.SignatureDatabase([source])
        cases = {
            "pe": make_pe_cases(rng, args.scale),
            "api_images": make_api_image_cases(database),
            "stubs": make_stub_cases(rng),
            "manifests": make_manifest_cases(),
            "unwind": make_unwind_cases(rng, args.scale),
            "call_sites": make_call_site_cases(rng, args.scale),
            "disasm": make_disasm_cases(rng, args.scale),
            "mapped_imports": make_mapped_import_cases(rng, args.scale),
            "signatures": make_signature_cases(rng, args.scale, database),
            "common": make_common_cases(),
        }
    lines = ",\n".join(f"{json.dumps(name)}: {to_json(value)}" for name, value in cases.items())
    args.out.write_text("{\n" + lines + "\n}\n")


if __name__ == "__main__":
    main()
