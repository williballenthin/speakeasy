"""Write fixtures.json: the results of random operations on the managers of the Python version."""

import argparse
import hashlib
import hmac
import json
import logging
import random
import struct
from pathlib import Path

from speakeasy.config import SpeakeasyConfig
from speakeasy.profiler_events import NetTrafficProtocol
from speakeasy.windows import fileman, netman
from speakeasy.windows.cryptman import CryptoApiError, CryptoApiKey, CryptoManager
from speakeasy.windows.driveman import DriveManager
from speakeasy.windows.fileman import FileManager
from speakeasy.windows.handles import HandleTable
from speakeasy.windows.ioman import IoManager
from speakeasy.windows.netman import NetworkManager, WininetComponent, WininetInstance, WininetRequest, WininetSession
from speakeasy.windows.objman import HandleAllocator
from speakeasy.windows.regman import RegistryManager, get_program_files_values
from speakeasy.windows.sessman import SessionManager, Window
from speakeasy.winenv.defs.enums import REG_VALUE_TYPE

FILL = {"byte": "0x41", "size": 5}
CONFIG = {
    "process": {"current_dir": "C:\\Work", "env": {"Temp": "C:\\Temp;D:\\t\\;*\\x", "path": "C:\\a;rel;;E:\\*"}},
    "filesystem": {
        "files": [
            {"mode": "full_path", "emu_path": "C:\\Data\\Fill.bin", "byte_fill": FILL},
            {"mode": "full_path", "emu_path": "C:\\Data\\sub\\web.bin", "path": "$ROOT$/resources/web/stager.bin"},
            {"mode": "full_path", "emu_path": "C:\\Data\\sub\\deep\\x.TXT", "path": "/missing/host/file"},
            {"mode": "full_path", "emu_path": "\\\\.\\pipe\\known*", "byte_fill": {"byte": "7", "size": 3}},
            {"mode": "by_ext", "ext": ".Exe", "byte_fill": {"byte": "ff", "size": 2}},
        ]
    },
    "modules": {
        "user": [{"name": "ntdll", "base_addr": 1, "path": "C:\\Windows\\system32\\ntdll.dll"}],
        "system": [{"name": "hal", "base_addr": 2, "path": "C:\\Windows\\hal.dll"}],
    },
    "registry": {
        "keys": [
            {
                "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Acme",
                "values": [
                    {"name": "default", "type": "REG_SZ", "data": "\u00e9\u20ac\u0416"},
                    {"name": "Num", "type": "REG_DWORD", "data": "-2"},
                    {"name": "Big", "type": "REG_QWORD", "data": "0x1ffffffffffffffff"},
                    {"name": "Bin", "type": "REG_BINARY", "data": "\u00e9b"},
                    {"name": "Multi", "type": "REG_MULTI_SZ", "data": "a\0b"},
                    {"name": "Exp", "type": "REG_EXPAND_SZ", "data": "%x%"},
                ],
            },
            {"path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Acme\\Sub\\Deep"},
            {"path": "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\svc"},
            {
                "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion",
                "values": [{"name": "productname", "type": "REG_SZ", "data": "Mine"}],
            },
        ]
    },
    "network": {
        "dns": {
            "names": {"default": "10.0.0.9", "Upper.com": "1.1.1.1", "known.com": "2.2.2.2"},
            "txt": [
                {"name": "t.com", "path": "$ROOT$/resources/web/stager.bin"},
                {"path": "/missing"},
                {"name": "none.com"},
            ],
        },
        "http": {
            "responses": [
                {
                    "verb": "GET",
                    "files": [
                        {"mode": "by_ext", "ext": "gif", "path": "$ROOT$/resources/web/stager.bin"},
                        {"mode": "by_ext", "ext": "bad", "path": "/missing/response"},
                        {"mode": "default", "path": "$ROOT$/resources/web/default.bin"},
                    ],
                },
                {"verb": "POST", "files": [{"mode": "by_ext", "ext": "gif", "byte_fill": FILL}]},
                {"files": [{"mode": "default", "path": "$ROOT$/resources/web/default.bin"}]},
            ]
        },
        "winsock": {"responses": [{"mode": "default", "path": "$ROOT$/resources/web/stager.bin"}]},
    },
}
PATHS = [
    "C:\\Data\\fill.bin",
    "C:\\Data\\sub\\web.bin",
    "c:\\data\\sub\\deep\\x.txt",
    "a.txt",
    "C:\\Work\\A.TXT",
    "..\\Work\\a.txt",
    "C:\\sample.exe",
    "sample.exe",
    "sub\\b.bin",
    "C:\\x\\tool.exe",
    "NUL",
    "\\\\.\\nul",
    "\\??\\NUL",
    "\\\\.\\pipe\\known1",
    "\\\\.\\pipe\\New",
    "C:\\Windows\\hal.dll",
    "C:\\Windows\\System32\\..\\hal.dll",
    "D:\\n\\m.bin",
    "",
    "C:",
    "C:\\",
    "/unix/p",
    "C:\\Data",
    "C:\\Data\\sub",
    "C:\\Temp",
    "D:\\t",
    "C:\\noext.",
    "C:\\a.b.exe.",
]
PATTERNS = [
    "C:\\*",
    "C:\\Data\\*",
    "C:\\data\\*.BIN",
    "C:\\Data\\sub\\",
    "C:\\Windows\\[h]*",
    "*",
    "\\\\.\\pipe\\*",
    "C:\\Data\\sub\\?eep",
]
KEYS = [
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Acme", "hklm\\software\\acme\\", "\\Registry\\Machine\\Software\\Acme\\Sub", "HKLM\\SOFTWARE\\New\\Key",
    "HKEY_LOCAL_MACHINE\\SYSTEM\\ControlSet001\\Services\\svc", "\\REGISTRY\\MACHINE\\System\\ControlSet001\\Services", "HKLM\\SOFTWARE\\*",
    "HKEY_CURRENT_USER\\x", "", "\\", "HKEY_LOCAL_MACHINE", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", "h\u212alm\\a",
    "HKEY_USERS\\\u0130x\\y",
]  # fmt: skip
VALUE_NAMES = ["", "default", "NUM", "Big", "bin", "Multi", "Exp", "New", "ProductName", "CurrentBuild"]
DOMAINS = ["known.com", "KNOWN.com", "upper.com", "other", "default", "t.com", "none.com", ""]
SERVERS = [
    "1.2.3.4", "1.2.3.4 x", "1.2.3", "0x7f.1", "08.1.1.1", "4294967295", "4294967296", "1.2.3.256", "256.1.1.1", "1.2.65536",
    "1.16777216", "", " 1.2.3.4", "1.2.3.4\n", "1..2", "1.2.3.4.5", "0x", "known.com", "1.2.3.4\0", "0X10.017.1.2", "1.2.3.\u0663",
    "1.2.3.", "-1", "+1", "1.2.3.4\x1c",
]  # fmt: skip
URLS = [
    "/a/b.GIF",
    "/a.gif?x=1#f",
    "",
    "http://h:80/x.bad",
    "/x.y/z",
    "//[bad/x",
    "/p;q.gif",
    "a.exe",
    "/.gif",
    "/x.gif.",
]


class Emulator:
    """The part of the emulator that the managers use. It keeps the events."""

    def __init__(self, config):
        self.config = config
        self.events = []
        self.allocator = HandleAllocator(p.pid for p in config.processes if p.pid is not None)
        self.table = HandleTable(self.allocator, lambda obj: None)
        self.process = None
        self.fileman = FileManager(config, self)
        self.regman = RegistryManager(self.get_handle_table, config.registry, os_ver=config.system.os_ver, emu=self)
        self.netman = NetworkManager(self.allocator, config=config.network, emu=self)
        self.cryptman = CryptoManager(self.allocator)
        self.driveman = DriveManager(config=config.system.drives)
        self.sessman = SessionManager(config, self.allocator)

    def get_handle_table(self):
        return self.table

    def get_current_process(self):
        return self.process

    def record_file_event(
        self, path, event_type, data=None, handle=0, disposition=None, access=None, buffer=0, size=None
    ):
        self.record_access("file", path, event_type, None, data, handle, disposition, access, buffer, size)

    def record_registry_event(
        self, path, event_type, value_name=None, data=None, handle=0, disposition=None, access=None, buffer=0, size=None
    ):
        self.record_access("reg", path, event_type, value_name, data, handle, disposition, access, buffer, size)

    def record_access(self, kind, path, event_type, name, data, handle, disposition, access, buffer, size):
        self.events.append([
            kind, path, event_type.value, name, list(data or b""), handle or 0, disposition or [], access or [], buffer, size,
        ])  # fmt: skip

    def record_dns_event(self, domain, ip=""):
        self.events.append(["dns", domain, ip])

    def record_network_event(self, server, port, typ=None, proto=NetTrafficProtocol.UNKNOWN, data=b"", method=""):
        self.events.append(["net", server, port, typ and typ.value, proto.value, list(data), method])

    def record_http_event(self, server, port, headers="", body=b"", secure=False):
        self.events.append(["http", server, port, headers, list(body), secure])


class Process:
    def __init__(self, path):
        self.path = path


def describe_file(f):
    if f is None:
        return None
    return [type(f).__name__, f.path, f.pos, f.bytes_written, f.is_dir, f.append, f.origin is not None, f.config != {}]


def describe_key(key):
    if key is None:
        return None
    values = [
        [v.name, int(v.type), list(v.get_bytes(1)), list(v.get_bytes(2)), describe_data(v.data)] for v in key.values
    ]
    return [key.path, values]


def describe_data(data):
    return data.decode("latin-1") if isinstance(data, bytes) else str(data) if isinstance(data, int) else data


class Files:
    names = [
        "open", "open", "open", "read", "read", "write", "write", "seek", "size", "delete", "copy", "move", "exists", "mkdir", "rmdir",
        "is_dir", "find", "pipe", "open_pipe", "map", "open_map", "download", "append", "clear", "info", "dropped", "close", "path_info",
    ]  # fmt: skip

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng
        self.handles = [0]
        self.pick = rng.choice

    def make(self, name):
        rng = self.rng
        path, handle = self.pick(PATHS), rng.choice(self.handles[-6:])
        data = rng.randbytes(rng.randrange(6)).hex()
        return [name] + {
            "open": [path, rng.random() < 0.3, rng.random() < 0.2],
            "read": [handle, rng.choice([-1, 0, 2, 100])],
            "write": [handle, data, rng.random() < 0.3],
            "seek": [handle, rng.choice([-9, -1, 0, 3, 20]), rng.randrange(4)],
            "copy": [path, self.pick(PATHS)],
            "move": [path, self.pick(PATHS)],
            "find": [self.pick(PATTERNS)],
            "pipe": [path],
            "map": [rng.choice([handle, 0, 0xFFFFFFFF, (1 << 64) - 1]), rng.choice([None, "", "Global\\M", "\\BaseNamedObjects\\Local\\N"])],
            "open_map": [rng.choice(["m", "M", "local\\n", "N", ""])],
            "append": [handle],
            "clear": [handle],
            "info": [handle],
            "close": [handle],
            "dropped": [],
        }.get(name, [path])  # fmt: skip

    def run(self, op, *args):
        fm = self.emu.fileman
        if op == "open":
            path, create, truncate = args
            handle = fm.file_open(path, create=create, truncate=truncate, disposition=["d"], access=["a", "b"])
            self.handles.append(handle or 0)
            return handle
        if op in ("read", "write", "seek", "append", "clear"):
            f = self.emu.table.get(args[0], fileman.File)
            if f is None:
                return None
            if op == "read":
                return list(fm.read_file(f, args[1], 7))
            if op == "write":
                fm.write_file(f, bytes.fromhex(args[1]), 9, at_end=args[2])
            elif op == "seek":
                f.seek(args[1], args[2])
            elif op == "append":
                f.append = not f.append
            else:
                f.remove_data()
            return describe_file(f)
        if op == "size":
            return fm.get_file_size(args[0])
        if op == "delete":
            return fm.delete_file(args[0])
        if op in ("copy", "move"):
            return describe_file((fm.copy_file if op == "copy" else fm.move_file)(*args))
        if op == "exists":
            return [fm.does_file_exist(args[0]), fm.does_file_exist_by_path(args[0]), fm.get_full_path(args[0])]
        if op == "mkdir":
            return fm.create_directory(args[0])
        if op == "rmdir":
            return fm.remove_directory(args[0])
        if op == "is_dir":
            return [fm.is_directory(args[0]), sorted(fm.get_directories())]
        if op == "find":
            return [list(item) for item in fm.find_matching_entries(args[0])]
        if op == "pipe":
            handle = fm.pipe_open(args[0], 1, 2, 3, 4)
            self.handles.append(handle)
            return handle
        if op == "open_pipe":
            handle = fm.open_named_pipe(args[0], disposition=["d"], access=[])
            self.handles.append(handle or 0)
            return handle
        if op == "map":
            handle = fm.file_create_mapping(args[0], args[1], 0x1000, 4)
            if handle is not None:
                fm.get_mapping(handle).add_view(handle * 0x1000, 1, 2, 3)
                found = fm.get_mapping_from_addr(handle * 0x1000)
                return [handle, found is fm.get_mapping(handle), describe_file(found.backed_file)]
            return handle
        if op == "open_map":
            return fm.open_mapping(args[0])
        if op == "download":
            return fm.record_download(args[0])
        if op == "dropped":
            return [[f.path, f.get_hash(), f.get_size()] for f in fm.get_dropped_files()]
        if op == "close":
            return self.emu.table.close(args[0])
        if op == "path_info":
            return [
                fileman.is_null_device(args[0]),
                fileman.get_path_key(args[0]),
                fileman.get_object_name_key(args[0]),
            ]
        f, pipe = fm.get_file(args[0]), fm.get_pipe(args[0])
        contents = f or pipe
        contents = None if contents is None else list(contents.get_contents())
        return [describe_file(f), describe_file(pipe), contents, fm.get_object_from_handle(args[0]) is not None]


class Registry:
    names = [
        "open",
        "open",
        "open",
        "read",
        "read",
        "write",
        "write",
        "delete_value",
        "delete",
        "list",
        "info",
        "close",
        "create",
    ]

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng
        self.handles = [0x80000002, 0xFFFFFFFF80000001, 0]
        is_x64 = rng.random() < 0.5
        self.setup = is_x64
        values = get_program_files_values(emu.config.process.env, is_x64)
        emu.regman.add_default_values("HKLM\\SOFTWARE\\Acme\\Env", values)

    def make(self, name):
        rng = self.rng
        handle, value = rng.choice(self.handles[-6:]), rng.choice(VALUE_NAMES)
        data = rng.choice(
            [["str", "t\u00e9xt"], ["str", "0x10"], ["str", "5"], ["int", -7], ["int", 300], ["bytes", "0102ff"], None]
        )
        return [name] + {
            "open": [rng.choice(KEYS), rng.random() < 0.3],
            "create": [rng.choice(KEYS)],
            "read": [handle, value, rng.choice([1, 2])],
            "write": [handle, value, rng.choice([0, 1, 2, 3, 4, 4, 5, 7, 11, 11, 99]), data],
            "delete_value": [handle, value],
        }.get(name, [handle])

    def run(self, op, *args):
        rm = self.emu.regman
        if op == "open":
            handle = rm.open_key(args[0], create=args[1], disposition=["d"], access=["a"])
            self.handles.append(handle or 0)
            return handle
        if op == "create":
            return describe_key(rm.create_key(args[0]))
        if op == "close":
            return rm.close_key(args[0])
        if op == "delete":
            return rm.delete_key(args[0])
        key = rm.get_key(args[0])
        if key is None:
            return None
        if op == "info":
            return describe_key(key)
        if op == "list":
            return rm.list_subkeys(key, args[0])
        if op == "read":
            value = rm.read_value(key, args[1], args[2], handle=args[0], buffer=5, size=6)
            return value and value.name
        if op == "delete_value":
            return rm.delete_value(key, args[1], args[0])
        data = args[3]
        if data is not None:
            data = bytes.fromhex(data[1]) if data[0] == "bytes" else data[1]
        value_type = REG_VALUE_TYPE(args[2]) if args[2] in REG_VALUE_TYPE._value2member_map_ else args[2]
        rm.write_value(key, args[1], value_type, data, raw=b"raw", handle=args[0], buffer=8)
        return describe_key(key)


class Network:
    names = [
        "socket", "connect", "bind", "accept", "recv", "send", "close_socket", "lookup", "txt", "instance", "session", "session", "request",
        "request", "request", "send_request", "response", "response", "headers", "size", "close", "open_url", "is_ip",
    ]  # fmt: skip

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng
        self.sockets, self.inets = [0], [0]

    def make(self, name):
        rng = self.rng
        socket, inet, port = rng.choice(self.sockets), rng.choice(self.inets), rng.randrange(65536)
        flags = rng.choice([0, 0x00800000, 0x00400000, 0x04000000, 0xFFFFFFFF])
        server = rng.choice(SERVERS)
        return [name] + {
            "socket": [rng.randrange(5)],
            "connect": [socket, server, port],
            "bind": [socket, server, port],
            "recv": [socket, rng.choice([0, 5, 1 << 20, -1]), rng.random() < 0.4],
            "send": [socket, rng.randbytes(3).hex()],
            "lookup": [rng.choice(DOMAINS)],
            "txt": [rng.choice(DOMAINS)],
            "instance": [rng.choice([None, "", "Agent/1"])],
            "session": [inet, rng.choice([server, server, "known.com", None]), port],
            "request": [inet, rng.choice([None, "", "Get", "post", "HEAD"]), rng.choice([None, *URLS, *URLS]),
                        rng.choice([None, "", "http/1.0"]), flags],
            "send_request": [inet, rng.choice([None, "", "A: b\r\n"]), rng.randbytes(3).hex()],
            "response": [inet, rng.choice([-1, 4])],
            "open_url": [inet, rng.choice(URLS), server, port, flags],
            "is_ip": [server],
        }.get(name, [socket if name in ("accept", "close_socket") else inet])  # fmt: skip

    def run(self, op, *args):
        nm = self.emu.netman
        if op == "socket":
            sock = nm.new_socket(2, args[0], 6, 0)
            self.sockets.append(sock.fd)
            return [sock.fd, sock.get_protocol().value]
        if op == "is_ip":
            return netman.is_ip_address(args[0])
        if op == "lookup":
            return nm.name_lookup(args[0])
        if op == "txt":
            data = nm.get_dns_txt(args[0])
            return None if data is None else hashlib.md5(data).hexdigest()
        if op == "instance":
            inst = nm.new_wininet_inst(args[0], 1, None, None, 0)
            self.inets.append(inst.get_handle())
            return inst.get_handle()
        if op in ("connect", "bind", "accept", "recv", "send", "close_socket"):
            if op == "close_socket":
                return nm.close_socket(args[0])
            sock = nm.get_socket(args[0])
            if sock is None:
                return None
            if op == "connect":
                return nm.connect(sock, *args[1:])
            if op == "bind":
                return nm.bind(sock, *args[1:])
            if op == "send":
                return nm.send(sock, bytes.fromhex(args[1]))
            if op == "recv":
                return list(nm.recv(sock, args[1], args[2]))
            new = nm.accept(sock)
            self.sockets.append(new.fd)
            return [new.fd, new.connected_host, new.connected_port]
        if op == "close":
            return nm.close_wininet_object(args[0])
        cls = {"session": WininetInstance, "open_url": WininetInstance, "request": WininetSession}.get(
            op, WininetRequest
        )
        obj = nm.get_wininet(args[0], cls)
        if obj is None:
            return nm.get_wininet(args[0], WininetComponent) is not None
        if op == "session":
            new = obj.new_session(args[1] if args[1] is not None else 0, args[2], 0, 0, 3, 0, 0)
        elif op == "request":
            new = obj.new_request(args[1], args[2], args[3], None, None, args[4], 0)
        elif op == "open_url":
            new = nm.open_url(obj, args[1], args[2], args[3], "H: 1", args[4], 0, secure=True)
        elif op == "send_request":
            return nm.send_request(obj, args[1], bytes.fromhex(args[2]))
        elif op == "response":
            return list(obj.get_response().read(args[1]))
        elif op == "headers":
            return obj.get_response_headers()
        else:
            return obj.get_response_size()
        self.inets.append(new.get_handle())
        return new.get_handle()


HASHES = {
    "md5": hashlib.md5,
    "sha1": hashlib.sha1,
    "sha256": hashlib.sha256,
    "sha384": hashlib.sha384,
    "sha512": hashlib.sha512,
}
ALGORITHMS = [0x6801, 0x6801, 0x660E, 0x660F, 0x6610, 0xA400, 0x2400, 0x6602]
PRIMES = [(1 << 127) - 1, (1 << 89) - 1, (1 << 61) - 1]


class Crypto:
    names = [
        "context", "blob", "blob", "blob", "random", *["encrypt", "decrypt"] * 6, "export", "param", "param", "size",
        "destroy", "close", "hash", "update", "digest", "destroy_hash", "import",
    ]  # fmt: skip

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng
        self.contexts, self.keys, self.hashes = [0], [0], [0]
        self.outputs = [b""]
        self.counter = 0

    def randbytes(self, size):
        data = bytes((self.counter + i) & 0xFF for i in range(size))
        self.counter += size
        return data

    def make_blob(self):
        rng = self.rng
        algorithm = rng.choice(ALGORITHMS)
        if rng.random() < 0.3:
            modulus = PRIMES[0] * PRIMES[1] * rng.choice([1, 1, 2, 3, 65537])
            size = rng.choice([32, 32, 28, 27, 2])
            exponent = rng.choice([3, 65537, 0, 1, 3])
            blob = struct.pack(
                "<BBHIIII", 6, 2, 0, rng.choice([0xA400, 0xA400, 0x2400, algorithm]), 0x31415352, size * 8, exponent
            )
            blob += modulus.to_bytes(40, "little")[:size]
        else:
            size = {0x660E: 16, 0x660F: 24, 0x6610: 32}.get(algorithm, rng.choice([5, 16, 0, 256, 257]))
            size += rng.random() < 0.05
            blob = struct.pack("<BBHII", rng.choice([8, 8, 8, 8, 8, 1, 7]), 2, 0, algorithm, size) + rng.randbytes(size)
        return blob[: rng.choice([len(blob)] * 12 + [3, 8, 11, 12, 15, 19, 20, len(blob) - 1])]

    def make(self, name):
        rng = self.rng
        context, key, hash_ = (rng.choice(handles[-3:]) for handles in (self.contexts, self.keys, self.hashes))
        text = rng.randbytes(rng.choice([0, 1, 5, 16, 16, 32, 40]))
        return [name] + {
            "context": [rng.choice([None, 1, 24, "AES"])],
            "blob": [context, self.make_blob().hex(), rng.choice([0, 1, 0x10, 0x11])],
            "random": [
                context,
                rng.choice(ALGORITHMS),
                rng.choice([0, 1, 128 << 16, 40 << 16, 256 << 16, 41 << 16, 1 << 40]),
            ],
            "encrypt": [key, text.hex(), rng.random() < 0.6],
            "decrypt": [key, rng.choice([text, *self.outputs[-3:]]).hex(), rng.random() < 0.6],
            "export": [key, rng.choice([8, 8, 6])],
            "param": [key, rng.choice([1, 2, 4]), rng.randbytes(16).hex()],
            "size": [key, rng.randrange(40), rng.random() < 0.5],
            "close": [context],
            "import": [context],
            "hash": [rng.choice(sorted(HASHES)), rng.choice([None, "", "6b6579", "61" * 200])],
            "update": [hash_, text.hex()],
            "digest": [hash_, rng.random() < 0.4],
            "destroy_hash": [hash_],
        }.get(name, [key])

    def run(self, op, *args):
        try:
            return self.run_op(op, *args)
        except CryptoApiError as err:
            return {"code": err.code}

    def run_op(self, op, *args):
        cm = self.emu.cryptman
        if op == "context":
            self.contexts.append(cm.crypt_open("c", "p", args[0], 0))
            return self.contexts[-1]
        if op == "close":
            return cm.crypt_close(args[0])
        if op == "hash":
            new = HASHES[args[0]]
            hasher = new() if args[1] is None else hmac.new(bytes.fromhex(args[1]), digestmod=new)
            self.hashes.append(cm.create_hash(hasher))
            return [self.hashes[-1], hasher.digest_size]
        if op in ("update", "digest", "destroy_hash"):
            if op == "destroy_hash":
                return cm.destroy_hash(args[0])
            obj = cm.get_hash_object(args[0])
            if obj is None:
                return None
            if op == "update":
                return obj.hasher.update(bytes.fromhex(args[1]))
            return (obj.finish() if args[1] else obj.hasher.digest()).hex()
        if op in ("blob", "random", "import"):
            context = cm.get_context(args[0])
            if context is None:
                return None
            if op == "blob":
                handle = context.add_key(CryptoApiKey.from_blob(context, bytes.fromhex(args[1]), args[2]))
            elif op == "random":
                handle = context.add_key(CryptoApiKey.from_random(context, args[1], args[2], self.randbytes))
            else:
                handle = context.import_key(blob=b"k", flags=1)
            self.keys.append(handle)
            return handle
        if op == "destroy":
            if cm.get_key(args[0]) is not None:
                return ["cng", cm.delete_key(args[0])]
            return cm.destroy_crypto_api_key(args[0])
        key = cm.get_crypto_api_key(args[0])
        if key is None:
            return None
        if op == "encrypt":
            out = key.encrypt(bytes.fromhex(args[1]), args[2], self.randbytes)
            self.outputs.append(out)
            return out.hex()
        if op == "decrypt":
            return key.decrypt(bytes.fromhex(args[1]), args[2]).hex()
        if op == "export":
            return key.get_blob(args[1]).hex()
        if op == "size":
            return key.get_encrypted_size(args[1], args[2])
        if key.block_len:
            key.mode, key.iv = args[1], bytes.fromhex(args[2])
            key.reset()
        return [key.block_len, len(key.salt)]


class Gui:
    names = ["window", "class", "get", "tree", "get_class"]

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng
        self.handles = [0]

    def make(self, name):
        rng = self.rng
        handle = rng.choice(self.handles)
        return [name] + {
            "window": [rng.choice([None, "", "W", "w"]), rng.choice([None, "C", handle]), rng.random() < 0.3],
            "class": [rng.choice([None, "", "C", "D"])],
            "get_class": [rng.choice([handle, "C", "c", ""])],
            "tree": [],
        }.get(name, [handle])

    def run(self, op, *args):
        sm = self.emu.sessman
        if op == "window":
            if args[2]:
                self.handles.append(Window(sm.handles, args[0], args[1]).get_handle())
            else:
                self.handles.append(sm.create_window(args[0], args[1], 1, 2, 3, 4))
            return self.handles[-1]
        if op == "class":
            self.handles.append(sm.create_window_class(None, args[0]))
            return self.handles[-1]
        if op == "get":
            window = sm.get_window(args[0])
            return window and [
                window.name,
                window.class_name,
                window.style,
                window.parent,
                window.thread_id,
                window.process_id,
            ]
        if op == "get_class":
            window_class = sm.get_window_class(args[0])
            return window_class and [window_class.get_handle(), window_class.name]
        station = sm.get_current_station()
        desktop = sm.get_current_desktop()
        return [
            station.name, station.get_handle(), desktop.name, desktop.get_handle(), desktop.desktop_window.get_handle(),
            [[handle, d.name] for handle, d in station.desktops.items()], sm.get_device_context(),
            [[key, window.get_handle()] for key, window in sm.windows.items()],
        ]  # fmt: skip


class Mixed:
    """Operations without a state: drives and device requests."""

    names = ["drive", "ioctl"]

    def __init__(self, emu, rng):
        self.emu, self.rng = emu, rng

    def make(self, name):
        if name == "drive":
            guid = self.emu.config.system.drives[2].volume_guid_path
            return [name, self.rng.choice(["", "C:\\", "c:\\", "D:\\", "Z:\\"]), self.rng.choice(["", guid, "x"])]
        return [name, self.rng.choice([4, 8]), self.rng.choice(["volmgr", "Volmgr", "disk", ""])]

    def run(self, op, *args):
        if op == "drive":
            dm = self.emu.driveman
            drive = dm.get_drive(*args)
            return [drive and drive.root_path, int(dm.get_drive_type(args[0])), "".join(dm.drive_letters)]
        driver = type("Driver", (), {"get_basename": lambda self: args[1]})()
        device = type("Device", (), {"driver": driver})()
        status, data = IoManager().dev_ioctl(args[0], device, 0x560000, b"")
        return [status, data.hex()]


SCENARIOS = {"files": Files, "registry": Registry, "network": Network, "crypto": Crypto, "gui": Gui, "mixed": Mixed}


def make_config(rng, name):
    config = json.loads(json.dumps(CONFIG))
    config["process"]["command_line"] = rng.choice(
        [None, "", "  ", '"open', "sample.exe -x", '"C:\\\\sample.exe" a', "'C:\\sample.exe'"]
    )
    if name != "files":
        config["process"]["command_line"] = None
    if rng.random() < 0.3:
        config["filesystem"]["files"].append({"mode": "default", "path": "$ROOT$/resources/web/default.bin"})
        config["network"]["winsock"]["responses"] = []
        del config["network"]["dns"]["names"]["default"]
    if rng.random() < 0.2:
        config["network"]["http"]["responses"] = []
    major, minor = rng.choice([(6, 1), (10, 0), (6, 0), (5, 1), (None, 1)])
    config["system"] = {"os_ver": {"major": major, "minor": minor, "build": rng.choice([None, 7601])}}
    return config


def run_scenario(rng, name, count):
    config = make_config(rng, name)
    try:
        emu = Emulator(SpeakeasyConfig.model_validate(config))
    except Exception as err:
        return {"name": name, "config": config, "error": str(err)}
    process_path = rng.choice([None, "C:\\sample.exe", "C:\\other.exe"])
    if process_path:
        emu.process = Process(process_path)
        emu.fileman.add_existing_file("C:\\Sample.exe", b"MZ")
    scenario = SCENARIOS[name](emu, rng)
    steps = []
    for _ in range(count):
        op = scenario.make(rng.choice(scenario.names))
        try:
            result = {"ok": scenario.run(*op)}
        except Exception as err:
            result = {"error": str(err)}
        steps.append([op, result, emu.events])
        emu.events = []
    return {
        "name": name,
        "config": config,
        "process": process_path,
        "setup": getattr(scenario, "setup", None),
        "steps": steps,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--count", type=int, default=2, help="number of runs of each scenario")
    parser.add_argument("--steps", type=int, default=60, help="number of operations of each run")
    parser.add_argument("--seed", type=int, default=0)
    args = parser.parse_args()
    logging.disable()
    rng = random.Random(args.seed)
    runs = [run_scenario(rng, name, args.steps) for _ in range(args.count) for name in SCENARIOS]
    lines = ",\n".join(json.dumps(run) for run in runs)
    Path(__file__).with_name("fixtures.json").write_text(f"[\n{lines}\n]\n")


if __name__ == "__main__":
    main()
