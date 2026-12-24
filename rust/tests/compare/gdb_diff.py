"""
Send the same GDB packets to the Python version and to the Rust version, and print each difference of the replies.

Each script is a function that gets a ``Client``. It can use the replies to choose the next packets, for example the pc
after a step. The transcript of the packets and the replies must be the same in both versions. The scripts run with
programs of a few instructions, and with the test programs of the repository. ``--gdb`` runs sessions of the GDB program
also.
"""

import argparse
import difflib
import lzma
import re
import socket
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tests"))

from pe_builder import build_pe  # noqa: E402

TIMEOUT = 60
PACKET_SIZE = 0x10000


def make_packet(payload):
    return b"$" + payload + b"#%02x" % (sum(payload) & 0xFF)


def unescape(data):
    return re.sub(rb"}(.)", lambda match: bytes([match[1][0] ^ 0x20]), data, flags=re.DOTALL)


# The hexadecimal digits of ss, fctrl, ftag and mxcsr in the reply to g, by the length of the reply
CHANGED_REGISTERS = {
    616: ((88, 96), (288, 296), (304, 312), (608, 616)),
    1072: ((288, 296), (488, 496), (504, 512), (1064, 1072)),
}
# The values of the same registers in the reply to p
CHANGED_VALUES = (
    *(b"23000000", b"2b000000", b"83000000", b"8b000000", b"90000000"),
    *(b"7f030000", b"ffff0000", b"55550000", b"56550000", b"801f0000"),
)


def remove_changed_registers(reply):
    """
    Clear SS and the x87 and SSE control fields of a new engine.

    Unicorn starts with zeros in the control fields, and icicle with the values of a processor after FNINIT. Unicorn
    also needs a ring 0 selector in SS.
    """
    for begin, end in CHANGED_REGISTERS.get(len(reply), ()):
        reply = reply[:begin] + b"0" * (end - begin) + reply[end:]
    return b"00000000" if reply in CHANGED_VALUES else reply


def remove_extensions(reply):
    """Remove the registers of a stop reply and the feature of the binary read, which only the Rust version has."""
    if reply.startswith(b"T"):
        return re.sub(rb"(?<=;)[0-9a-f]{2}:[0-9a-f]*;", b"", reply)
    return reply.replace(b"binary-upload+;", b"") if reply.startswith(b"PacketSize=") else reply


class Client:
    """A GDB client that records its packets and the replies."""

    def __init__(self, port, is_x64):
        self.is_x64 = is_x64
        self.width = 8 if is_x64 else 4
        self.pc_index, self.sp_index = (16, 7) if is_x64 else (8, 4)
        self.transcript = []
        self.buffer = b""
        self.has_acks = True
        deadline = time.monotonic() + TIMEOUT
        while True:
            try:
                self.socket = socket.create_connection(("127.0.0.1", port), timeout=TIMEOUT)
                return
            except ConnectionRefusedError:
                if time.monotonic() > deadline:
                    raise
                time.sleep(0.05)

    def record(self, text):
        self.transcript += text.splitlines()

    def receive(self, size=65536):
        try:
            data = self.socket.recv(size)
        except ConnectionError:
            data = b""
        self.buffer += data
        return data

    def send_raw(self, data):
        self.record(f"-> {data[:200]!r}")
        self.socket.sendall(data)

    def read_byte(self):
        while not self.buffer:
            if not self.receive():
                self.record("<- closed")
                return b""
        byte, self.buffer = self.buffer[:1], self.buffer[1:]
        self.record(f"<- {byte!r}")
        return byte

    def read_reply(self, *, is_recorded=True):
        """Read one packet. The result is None if the server closed the connection."""
        while True:
            match = re.match(rb"([^$]*)\$([^#]*)#(..)", self.buffer, re.DOTALL)
            if match:
                break
            if not self.receive():
                self.record(f"<- closed {self.buffer!r}")
                return None
        self.buffer = self.buffer[match.end() :]
        assert int(match[3], 16) == sum(match[2]) & 0xFF
        if self.has_acks:
            self.socket.sendall(b"+")
        reply = remove_extensions(remove_changed_registers(unescape(match[2])))
        if is_recorded:
            acks = f"{match[1]!r} " if match[1] else ""
            self.record(f"<- {acks}{reply!r}")
        return reply

    def send(self, payload, *, is_recorded=True):
        payload = payload.encode("latin-1") if isinstance(payload, str) else payload
        if is_recorded:
            self.record(f"-> {payload[:200]!r}")
        self.socket.sendall(make_packet(payload))
        return self.read_reply(is_recorded=is_recorded)

    def disable_acks(self):
        self.send("QStartNoAckMode")
        self.has_acks = False

    def read_register(self, index):
        return int.from_bytes(bytes.fromhex(self.send(f"p{index:x}").decode()), "little")

    def get_pc(self):
        return self.read_register(self.pc_index)

    def get_sp(self):
        return self.read_register(self.sp_index)

    def read_xfer(self, name, annex=""):
        """Read an object, and record its parts in a form that shows the differences line by line."""
        data = b""
        while True:
            reply = self.send(f"qXfer:{name}:read:{annex}:{len(data):x},7ff", is_recorded=False)
            data += reply[1:]
            if reply[:1] != b"m":
                break
        self.record(f"{name}: " + data.decode().replace("><", ">\n<"))
        return data

    def is_stopped(self, reply):
        return reply is not None and reply.startswith((b"T", b"S"))


def query(client):
    """The queries that do not read the target."""
    client.send("qSupported:multiprocess+;swbreak+")
    client.disable_acks()
    for payload in (
        "?|vCont?|qAttached|qAttached:1|qC|qfThreadInfo|qsThreadInfo|qSymbol::|qSymbol|!|qUnknown|QUnknown|v|Q|"
        "H|Hg|Hg0|Hg1|Hg-1|Hg2|Hc0|Hc-1|Hx0|T|T0|T1|T-1|T2|qGetTIBAddr:1:0:0|qGetTIBAddr:|vMustReplyEmpty|vCont|"
        "vCont;x|vCont;|qXfer|qXfer:|qXfer:features|qXfer:features:read|qXfer:features:read:target.xml|"
        "qXfer:features:read:target.xml:0|qXfer:features:read:target.xml:0,0|qXfer:features:read:target.xml:-1,5|"
        "qXfer:features:read:target.xml:x,5|qXfer:features:read:target.xml:fffff,5|qXfer:features:read:target.xml:5,1|"
        "qXfer:features:read:other.xml:0,5|qXfer:features:write:target.xml:0,5|qXfer:libraries:read:x:0,5|"
        "qXfer:threads:read:x:0,5|qXfer:threads:read::0,ffffffffffffffffffff|qXfer:threads:read::5,8|"
        "qXfer:memory-map:read:x:0,5|qXfer:auxv:read::0,5|qXfer:exec-file:read:1:0,fff|qXfer:exec-file:read::0,fff"
    ).split("|"):
        client.send(payload)
    client.send(b"")
    client.send(b"\xff\xfe")
    client.send(b"qXfer:threads:read::\xff,5")
    for name, annex in (("features", "target.xml"), ("libraries", ""), ("threads", ""), ("exec-file", "")):
        client.read_xfer(name, annex)
    client.send("k")
    client.read_byte()


def read_memory_map(client):
    client.disable_acks()
    client.read_xfer("memory-map")
    client.send("D")
    client.read_byte()


def access_registers(client):
    client.disable_acks()
    values = client.send("g")
    for index in range(0x50):
        client.send(f"p{index:x}")
    for text in ("", "x", "-1", "ffffffffffffffffffff", "0x1", " 1", "1_0"):
        client.send(f"p{text}")
    sizes = {client.width * 2: 3, 20: 24, 32: 40}
    for size, index in sizes.items():
        value = bytes(range(1, size // 2 + 1)).hex()
        for text in (value, value[:-2], value + "00", value[:-1], "zz" * (size // 2), value[:2] + " " + value[2:]):
            client.send(f"P{index:x}={text}")
            client.send(f"p{index:x}")
    client.send("P")
    client.send("P0")
    client.send("P50=00")
    client.send("P0=")
    control = 32 if client.is_x64 else 24
    for index in range(control, control + 8):
        client.send(f"p{index:x}")
        client.send(f"P{index:x}=34120000")
        client.send(f"p{index:x}")
    client.send("G" + values.decode())
    client.send("g")
    client.send("G" + values.decode()[:-2])
    client.send("G" + values.decode() + "00")
    client.send("G")
    client.send("G00zz")
    client.send("g")
    client.send("D")


def access_memory(client):
    client.disable_acks()
    pc, sp = client.get_pc(), client.get_sp()
    for payload in (
        f"m{pc:x},10",
        f"m{pc:x},0",
        f"m{pc:x},8000",
        f"m{pc:x},8001",
        f"m{sp:x},40",
        "m0,1",
        "m0,0",
        "m-1,1",
        f"m{pc:x},-1",
        f"m{pc:x}",
        "m",
        "mx,1",
        "mffffffffffffffff,1",
        "mffffffffffffffffff,1",
        f"m0x{pc:x},0x4",
        f"M{sp:x},4:01020304",
        f"m{sp:x},8",
        f"M{sp:x},4:010203",
        f"M{sp:x},3:01020304",
        f"M{sp:x},2:01 02",
        f"M{sp:x},2:0 102",
        f"M{sp:x},0:",
        "M0,0:",
        "M0,1:00",
        f"M{sp:x},1",
        f"M{pc:x},1:90",
        f"m{pc:x},4",
    ):
        client.send(payload)
    client.send(b"X%x,0:" % sp)
    client.send(b"X0,0:")
    client.send(b"X%x,4:a}\x03}]:" % sp)
    client.send(b"m%x,8" % sp)
    client.send(b"X%x,4:abc" % sp)
    client.send(b"X%x,1:\xff" % pc)
    client.send(b"X0,1:\xff")
    client.send("D")


def step(client):
    client.disable_acks()
    for index in range(40):
        reply = client.send(("s", "vCont;s:1;c", "S05", "vCont;S05:1")[index % 4])
        if not client.is_stopped(reply):
            return
        client.send("g")
        client.send("?")
    client.send("D")


def run_to_end(client):
    client.disable_acks()
    for _ in range(20):
        reply = client.send("c")
        if not client.is_stopped(reply):
            break
        client.send("g")
    client.read_byte()


def get_steps(client, count):
    """Step ``count`` instructions, and get the pc of each."""
    pcs = [client.get_pc()]
    for _ in range(count):
        if not client.is_stopped(client.send("s")):
            break
        pcs.append(client.get_pc())
    return pcs


def use_breakpoints(client):
    client.disable_acks()
    pcs = get_steps(client, 6)
    loop = pcs[-1]
    for payload in (
        f"Z0,{loop:x},1",
        "c",
        "c",
        "s",
        f"z0,{loop:x},1",
        f"Z1,{loop:x},1",
        "c",
        f"z0,{loop:x},1",
        "c",
        f"z1,{loop:x},1",
        f"Z0,{loop:x},0",
        "c",
        f"z0,{loop:x},0",
        f"Z0,{min(pcs):x},{max(pcs) - min(pcs) + 1:x}",
        "c",
        "c",
        "c",
        f"z0,{min(pcs):x},{max(pcs) - min(pcs) + 1:x}",
        f"Z1,{loop:x},1;cond_list",
        f"Z0,{loop:x},1",
        "c",
        f"z1,{loop:x},1",
        f"z0,{loop:x},1",
        f"z0,{loop:x},1",
        "Z5,0,1",
        "Z9,0,1",
        "Z",
        "Z0",
        "Z0,1",
        "Zx,1,1",
        "Z0,x,1",
        "Z0,1,x",
        "Z2,1,0",
        "Z2,1,-1",
        "Z5,1,0",
    ):
        client.send(payload)
        if payload[:1] in "cs":
            client.get_pc()
    client.send("D")
    client.read_byte()


def resume_at_address(client):
    client.disable_acks()
    pcs = get_steps(client, 4)
    client.send(f"Z0,{pcs[3]:x},1")
    client.send(f"c{pcs[1]:x}")
    client.get_pc()
    client.send(f"C05;{pcs[2]:x}")
    client.get_pc()
    client.send(f"s{pcs[0]:x}")
    client.get_pc()
    client.send(f"S05;{pcs[2]:x}")
    client.get_pc()
    client.send("cx")
    client.send("C05;x")
    client.send("sx")
    client.send(f"P{client.pc_index:x}={struct.pack('<Q', pcs[1])[: client.width].hex()}")
    client.send("c")
    client.get_pc()
    client.send("k")
    client.read_byte()


def watch(client):
    """Watch the memory that the program uses: the stack and its data."""
    client.disable_acks()
    get_steps(client, 5)
    sp = client.get_sp()
    for kind in (2, 3, 4):
        for offset, size in ((0, 1), (-client.width, client.width), (-client.width + 1, 2), (0, 0x20)):
            address = sp + offset
            client.send(f"Z{kind},{address:x},{size:x}")
            for _ in range(3):
                if not client.is_stopped(client.send("c")):
                    return
                client.send("g")
            client.send("s")
            client.get_pc()
            client.send(f"z{kind},{address:x},{size:x}")
    client.send("D")
    client.read_byte()


def use_protocol(client):
    """Packets that are not valid, retransmissions, and Ctrl-C while the target is stopped."""
    client.send_raw(b"$qC#00")
    client.read_byte()
    client.send_raw(b"-")
    client.send_raw(b"junk$qC#b4")
    client.read_byte()
    client.read_reply()
    client.send_raw(b"-")
    client.read_reply()
    client.send_raw(b"$qC}#%02x" % (sum(b"qC}") & 0xFF))
    client.read_byte()
    client.send_raw(b"$qC#zz")
    client.read_byte()
    client.send_raw(b"$q")
    client.send_raw(b"C#b")
    client.send_raw(b"4")
    client.read_byte()
    client.read_reply()
    client.send_raw(b"\x03")
    client.read_reply()
    client.send_raw(make_packet(b"qC") * 3)
    # The acks and the replies come from two threads, so their order can change.
    data = b""
    while data.count(b"#") < 3 or data[-3:-2] != b"#":
        data += client.buffer or client.receive()
        client.buffer = b""
    client.record(f"<- {data.count(b'+')} acks, {data.count(b'$QC1#c5')} replies")
    client.disable_acks()
    client.send_raw(b"$qC#00")
    client.send("qC")
    client.send_raw(b"$" + b"q" * PACKET_SIZE + b"#%02x" % (ord("q") * PACKET_SIZE & 0xFF))
    client.read_reply()
    client.send_raw(b"$" + b"q" * (PACKET_SIZE + 100))
    client.read_byte()


def stop_at_modules(client):
    """Continue to the end, and read the modules after each stop."""
    client.disable_acks()
    while client.is_stopped(client.send("c")):
        client.read_xfer("libraries")
        client.get_pc()
    client.read_byte()


def break_at_threads(client):
    """Break at the start of each thread. The first thread starts at the instruction whose fault ends the first run."""
    client.disable_acks()
    fault = client.get_pc() + 2 * 21
    for offset in (0, 5):
        client.send(f"Z0,{fault + offset:x},1")
    run_after_stops(client)


def run_after_stops(client):
    # An API without a handler stops each continue again.
    for _ in range(5):
        if not client.is_stopped(client.send("c")):
            break
        client.send("g")
    client.send("k")
    client.read_byte()


def leave_at_fault(client):
    client.disable_acks()
    client.send("c")
    client.send("D")
    client.read_byte()


def kill_at_fault(client):
    client.disable_acks()
    client.send("c")
    client.send("k")
    client.read_byte()


def resume_with_signal(client):
    client.disable_acks()
    client.send("c")
    client.send("C0b")
    client.send("g")
    client.send("vCont;C0b:1")
    run_after_stops(client)


def redirect_unsupported_call(client):
    """Continue to the API without a handler, and set the pc after its call."""
    client.disable_acks()
    pc = client.get_pc()
    client.send("c")
    client.get_pc()
    client.send(f"P{client.pc_index:x}={struct.pack('<I', pc + 19).hex()}")
    client.send("s")
    run_after_stops(client)


def patch_unsupported_call(client):
    """Continue to the API without a handler, and replace its first instruction with inc eax; ret."""
    client.disable_acks()
    client.send("c")
    client.send(f"M{client.get_pc():x},2:40c3")
    client.send("s")
    client.send("g")
    run_after_stops(client)


def watch_one_address(client):
    """Set a watchpoint for each access and a watchpoint for writes at one address, and remove the first."""
    client.disable_acks()
    get_steps(client, 5)
    address = client.get_sp()
    for payload in ("Z4", "Z2", "c", "z4", "c", "c"):
        client.send(payload if payload == "c" else f"{payload},{address:x},4")
    client.send("k")
    client.read_byte()


def interrupt(client):
    client.disable_acks()
    client.send_raw(make_packet(b"c"))
    time.sleep(0.3)
    client.send_raw(b"\x03")
    client.read_reply()
    client.send("s")
    client.send_raw(make_packet(b"c") + b"\x03")
    client.read_reply()
    client.send_raw(make_packet(b"c"))
    time.sleep(0.3)
    client.socket.close()


def disconnect(client):
    client.disable_acks()
    client.send("s")
    client.socket.close()


def kill_after_stop(client):
    client.disable_acks()
    client.send("s")
    client.send("vKill;1")
    client.read_byte()


# push 0; loop: push eax; mov eax, [esp]; inc eax; mov [esp], eax; add [esp+4], eax; pop eax; cmp eax, 200; jne loop;
# pop eax; ret
LOOP_X86 = bytes.fromhex("6a00 50 8b0424 40 890424 01442404 58 3dc8000000 75ec 58 c3")
# The same loop with 64-bit registers, and code for the x87 FPU and the SSE registers
LOOP_X64 = bytes.fromhex("6a00 50 488b0424 48ffc0 48890424 4801442408 58 483dc8000000 75e8 d9e8 660fefc9 58 c3")
# mov edi, esp; sub edi, 0x40; mov esi, esp; mov ecx, 5; cld; rep movsb; ret
STRING_X86 = bytes.fromhex("89e7 83ef40 89e6 b905000000 fc f3a4 c3")
FAULT_X86 = bytes.fromhex("31c0 40 a100000000 40 c3")
# xor eax, eax; mov [rax], ecx; ret
FAULT_X64 = bytes.fromhex("31c0 8908 c3")
HALT = bytes.fromhex("90 f4 90 c3")
# mov ecx, 5; int 0x29; ret
FAST_FAIL = bytes.fromhex("b905000000 cd29 c3")
# push 0x401; popfd; nop; ret
TRAP_FLAG_X86 = bytes.fromhex("6801010000 9d 90 90 c3")
# push 0xc3; push esp; ret, which goes to the stack
X87_X86 = bytes.fromhex("dd0424 d9e8 dec1 d9ee dd1c24 0f281c24 c3")
X87_X64 = bytes.fromhex("dd0424 d9e8 dec1 d9ee dd1c24 0f280c24 c3")
# mov eax, [0xfeedf000]; ret
RESERVED_X86 = bytes.fromhex("a100f0edfe c3")
STACK_CODE_X86 = bytes.fromhex("68c3c3c3c3 54 c3")


def make_api_calls(base, iat):
    call = b"\xff\x15" + struct.pack("<I", base + iat["kernel32.dll", "GetVersion"])
    return b"\x90" + call + b"\x90" + call + b"\xc3"


def make_exit(base, iat):
    r"""Get code that loads a DLL and then ends the process with the exit code 3."""
    load, exit_process = (base + iat["kernel32.dll", name] for name in ("LoadLibraryA", "ExitProcess"))
    code = b"\x68" + struct.pack("<I", base + 0x2000) + b"\xff\x15" + struct.pack("<I", load)
    return code + b"\x6a\x03\xff\x15" + struct.pack("<I", exit_process) + b"\xc3"


def make_threads(base, iat):
    """Get code that creates a thread at its own fault and a thread at the code after it, and then faults."""
    code = b""
    size = 2 * 21
    for start in (size, size + 5):
        code += b"\x6a\x00" * 3 + b"\x68" + struct.pack("<I", base + 0x1000 + start) + b"\x6a\x00" * 2
        code += b"\xff\x15" + struct.pack("<I", base + iat["kernel32.dll", "CreateThread"])
    # mov eax, [0]; inc eax; ret 4
    return code + b"\xa1\0\0\0\0\x40\xc2\x04\x00"


def make_callback(base, iat):
    """Get code that calls an API with a guest callback, and then an API without a handler."""
    callback = base + 0x1000 + 22
    code = b"\x6a\x07\x68" + struct.pack("<I", callback)
    code += b"\xff\x15" + struct.pack("<I", base + iat["user32.dll", "EnumWindows"])
    code += b"\xff\x15" + struct.pack("<I", base + iat["user32.dll", "NoSuchFunction"])
    # inc eax; nop; ret; mov eax, [esp + 8]; ret 8
    return code + b"\x40\x90\xc3" + b"\x8b\x44\x24\x08\xc2\x08\x00"


def make_programs():
    api = build_pe(text=make_api_calls, imports={"kernel32.dll": ["GetVersion"]})[0]
    programs = {
        "loop_x86.exe": build_pe(text=LOOP_X86)[0],
        "loop_x64.exe": build_pe(64, text=LOOP_X64)[0],
        "string_x86.exe": build_pe(text=STRING_X86)[0],
        "fault_x86.exe": build_pe(text=FAULT_X86)[0],
        "spin_x86.exe": build_pe(text=b"\x90\xeb\xfd")[0],
        "api_x86.exe": api,
        "fault_x64.exe": build_pe(64, text=FAULT_X64)[0],
        "halt_x86.exe": build_pe(text=HALT)[0],
        "halt_x64.exe": build_pe(64, text=HALT)[0],
        "fast_fail_x86.exe": build_pe(text=FAST_FAIL)[0],
        "trap_flag_x86.exe": build_pe(text=TRAP_FLAG_X86)[0],
        "stack_code_x86.exe": build_pe(text=STACK_CODE_X86)[0],
        "exit_x86.exe": build_pe(
            text=make_exit, data=b"winhttp.dll\0", imports={"kernel32.dll": ["LoadLibraryA", "ExitProcess"]}
        )[0],
        "x87_x86.exe": build_pe(text=X87_X86)[0],
        "x87_x64.exe": build_pe(64, text=X87_X64)[0],
        "reserved_x86.exe": build_pe(text=RESERVED_X86)[0],
        "threads_x86.exe": build_pe(text=make_threads, imports={"kernel32.dll": ["CreateThread"]})[0],
        "callback_x86.exe": build_pe(text=make_callback, imports={"user32.dll": ["EnumWindows", "NoSuchFunction"]})[0],
        "shellcode_x86.bin": LOOP_X86,
        "shellcode_x64.bin": LOOP_X64,
    }
    for name in (
        "dll_test_x86.dll",
        "dll_test_x64.dll",
        "wdm_test_x86.sys",
        "wdm_test_x64.sys",
        "seh_test_x86.exe",
        "seh_cases_x64.exe",
        "thread_cases_x86.exe",
        "parent_x86.exe",
    ):
        programs[name] = lzma.decompress((ROOT / "tests/bins" / f"{name}.xz").read_bytes())
    return programs


COMMON = [query, read_memory_map, access_registers, access_memory, step, run_to_end]
SCRIPTS = {
    "loop_x86.exe": [
        *COMMON,
        use_breakpoints,
        resume_at_address,
        watch,
        watch_one_address,
        use_protocol,
        disconnect,
        kill_after_stop,
    ],
    "loop_x64.exe": [*COMMON, use_breakpoints, resume_at_address, watch],
    "string_x86.exe": [step, watch, run_to_end],
    "fault_x86.exe": [step, run_to_end],
    "spin_x86.exe": [interrupt],
    "api_x86.exe": [step, run_to_end, use_breakpoints],
    "fault_x64.exe": [step, run_to_end],
    "halt_x86.exe": [step, run_to_end],
    "halt_x64.exe": [step, run_to_end],
    "fast_fail_x86.exe": [step, run_to_end],
    "trap_flag_x86.exe": [step, run_to_end],
    "stack_code_x86.exe": [step, run_to_end],
    "exit_x86.exe": [query, step, run_to_end, stop_at_modules],
    "x87_x86.exe": [step],
    "x87_x64.exe": [step],
    "reserved_x86.exe": [step, run_to_end],
    "threads_x86.exe": [step, run_to_end, break_at_threads, leave_at_fault, kill_at_fault, resume_with_signal],
    "callback_x86.exe": [step, run_to_end],
    "shellcode_x86.bin": [*COMMON, use_breakpoints],
    "shellcode_x64.bin": [*COMMON, use_breakpoints],
    "seh_test_x86.exe": [run_to_end],
    "seh_cases_x64.exe": [run_to_end],
    "thread_cases_x86.exe": [run_to_end],
    "parent_x86.exe": [run_to_end],
    "dll_test_x86.dll": [query, step, run_to_end, watch],
    "dll_test_x64.dll": [query, step, run_to_end],
    "wdm_test_x86.sys": COMMON,
    "wdm_test_x64.sys": [*COMMON, watch],
}


class Server:
    """A run of the emulator with the GDB server."""

    def __init__(self, program, path, args=()):
        with socket.socket() as listener:
            listener.bind(("127.0.0.1", 0))
            self.port = listener.getsockname()[1]
        if path.suffix == ".bin":
            args = ["--raw", "--arch", "x64" if "x64" in path.name else "x86", *args]
        command = [program, "-t", path.name, "--gdb", "--gdb-port", str(self.port), *args]
        self.process = subprocess.Popen(
            command, cwd=path.parent, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )

    def finish(self):
        """Wait for the end of the emulation. Return the parts of its output that do not change from run to run."""
        try:
            output, error = self.process.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.communicate()
            return ["killed after a timeout"]
        log = [line for line in error.splitlines() if not line.startswith(("  ", "* Active", "Auto-mounted"))]
        log = [re.sub(r"127\.0\.0\.1:\d+", "<address>", line) for line in log]
        runs = re.findall(r'"type": ?"[a-z_]+"', output)
        return [f"exit code {self.process.returncode}", *log, *runs]


def run_script(program, path, script, args):
    server = Server(program, path, args)
    client = None
    try:
        client = Client(server.port, "x64" in path.name)
        script(client)
    except (TimeoutError, OSError, AttributeError) as error:
        if client is None:
            return [f"{type(error).__name__}: {error}", *server.finish()]
        client.record(f"{type(error).__name__}: {error}")
    finally:
        if client is not None:
            client.socket.close()
    return [*client.transcript, *server.finish()]


GDB_COMMANDS = [
    "info registers",
    "x/6i $pc",
    "stepi",
    "info all-registers",
    "stepi",
    "stepi",
    "break *$pc",
    "stepi",
    "continue",
    "info breakpoints",
    "delete",
    "watch *(int*)($sp-4)",
    "continue",
    "info threads",
    "info sharedlibrary",
    "info mem",
    "delete",
    "backtrace 1",
    "set $xmm1.uint128 = 0x1234",
    "print $xmm1",
    "continue",
]


def run_gdb(program, path, gdb):
    server = Server(program, path)
    commands = ["set pagination off", "set confirm off", "set width 0", f"target remote 127.0.0.1:{server.port}"]
    arguments = [part for command in [*commands, *GDB_COMMANDS] for part in ("-ex", command)]
    while True:
        line = server.process.stderr.readline()
        if not line or "waiting for connection" in line:
            break
    process = subprocess.run(
        [gdb, "-nx", "-batch", *arguments], check=False, capture_output=True, text=True, timeout=TIMEOUT
    )
    output = (process.stdout + process.stderr).replace(str(server.port), "<port>")
    return [*output.splitlines(), *server.finish()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rust", type=Path, help="Path of the Rust program.")
    parser.add_argument("--python", type=Path, default=Path(sys.executable).with_name("speakeasy"))
    parser.add_argument("--gdb", help="Path of a GDB program, to run sessions with it also.")
    parser.add_argument("--filter", default="", help="Run only the cases that have this text.")
    parser.add_argument("-v", "--verbose", action="store_true", help="Print the transcripts of all cases.")
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="gdb_diff_") as directory:
        cases = []
        for name, data in make_programs().items():
            path = Path(directory) / name
            path.write_bytes(data)
            for script in SCRIPTS[name]:
                cases.append((f"{name} {script.__name__}", lambda p, path=path, s=script: run_script(p, path, s, [])))
            if args.gdb and name.startswith("loop"):
                cases.append((f"{name} gdb", lambda p, path=path: run_gdb(p, path, args.gdb)))
        limited = Path(directory) / "loop_x86.exe"
        limits = ["--limits-instructions", "50"]
        cases.append(("loop_x86.exe limit", lambda p: run_script(p, limited, run_to_end, limits)))
        cases.append(("loop_x86.exe limit, breakpoints", lambda p: run_script(p, limited, use_breakpoints, limits)))
        unsupported = Path(directory) / "callback_x86.exe"
        for script in (step, redirect_unsupported_call, patch_unsupported_call):
            name = f"callback_x86.exe {script.__name__}, no stubs"
            cases.append((name, lambda p, s=script: run_script(p, unsupported, s, ["--no-apis-stubs"])))

        different = 0
        cases = [(name, run) for name, run in cases if args.filter in name]
        for name, run in cases:
            expected, actual = run(args.python), run(args.rust)
            lines = list(difflib.unified_diff(expected, actual, "python", "rust", lineterm="", n=3))
            different += bool(lines)
            sys.stdout.write(f"{'DIFFERENT' if lines else 'equal'}: {name}\n")
            if args.verbose:
                lines = [*expected, *lines]
            sys.stdout.write("".join(f"  {line[:400]}\n" for line in lines[: None if args.verbose else 60]))
            sys.stdout.flush()
        sys.stdout.write(f"{len(cases) - different} of {len(cases)} cases are equal\n")
    return 1 if different else 0


if __name__ == "__main__":
    sys.exit(main())
