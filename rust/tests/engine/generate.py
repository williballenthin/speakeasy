"""Record what instructions do in Unicorn, for the comparison with the engine.

The script takes one or more examples of each instruction form from the code of PE files. By default, it runs each
example in Unicorn with several register states. With ``--programs``, it runs random sequences of the examples. It
writes one JSON object for each run.
"""

import argparse
import gzip
import io
import itertools
import json
import random
import struct
import sys
from pathlib import Path

import capstone as cs
import capstone.x86 as x86
import pefile
import unicorn as uc
import unicorn.x86_const as u

CODE = 0x10000
DATA = 0x30000
DATA_SIZE = 0x4000
STACK = DATA + 0x3000
TEB = 0x40000
GDT = 0x50000
NEVER = 0x8000000000000000

# The index of a descriptor for the stack with the flags that Windows gives to it.
FLAT_STACK = 19

STRING_COMPARISONS = {"pcmpestri", "pcmpestrm", "pcmpistri", "pcmpistrm"}
# Unicorn 2.1.4 runs these in functions that get wrong flags from some of the instructions before them.
READS_FLAGS = {"cmpxchg8b", "cmpxchg16b", "fcomi", "fcompi", "fucomi", "fucompi", "lar", "lsl", "verr", "verw"}
READS_FLAGS |= {"aaa", "aas", "daa", "das"}

GENERAL = {
    32: ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"],
    64: ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"] + [f"R{i}" for i in range(8, 16)],
}
SEGMENTS = ["ES", "CS", "SS", "DS", "FS", "GS"]
FLAG_BITS = {"CF": 0, "PF": 2, "AF": 4, "ZF": 6, "SF": 7, "OF": 11}
# The manual does not define the adjust flag after these instructions, and processors clear it.
CLEARS_ADJUST_FLAG = {"shl", "sal", "shr", "sar", "and", "or", "xor", "test"}
EDGES = [0, 1, 2, 7, 0x7F, 0x80, 0xFF, 0x7FFF, 0x8000, 0xFFFF, 0x7FFFFFFF, 0x80000000, 0xFFFFFFFF, 0xFFFFFFFE]
FLOATS = [0.0, 1.0, -1.0, 1.5, -2.25, 3.14159, 1e10, -1e-10, 12345.678, 0.5, 2.5, 255.0, 65536.5, -3.7]
SPECIAL_FLOATS = [-0.0, float("inf"), float("-inf"), float("nan"), 1e-310, 1e300, -1e-45, 3e9, -3e9, 1e19, 0.1]
SPECIAL_F80 = [
    (0x7FFF, 1 << 63),
    (0xFFFF, 1 << 63),
    (0x7FFF, 0xC000000000000001),
    (0x7FFF, 0xA000000000000001),
    (0xFFFF, 0xC000000000000000),
    (0, 1),
    (0x8000, 0x7FFFFFFFFFFFFFFF),
    (0, 1 << 63),
    (0x7FFE, 0xFFFFFFFFFFFFFFFF),
    (0x8000, 0),
    (0x3FFF, 0x7FFFFFFFFFFFFFFF),
    (0x7FFF, 0x4000000000000000),
]
# Instructions of the extensions of the processor that PE files rarely have.
EXTENSIONS = """
    660f38f6c1 f30f38f6c1 660fae33 660fae3b f30f1b03 660f1ac8 f30f1ac8 f20f1a03 0f1a0419 0f1b0419 660f1b03 0f3accc100
    0f38ccc1 0f38cdc1 0f01cf 0f01d7 0f37 f30f1efa f30f1efb f30f1ec8 f30faee8 0f18d8 0f1900 0f1c03 0f1d00 0f1f0419
    f30fbdc1 660fbdc1 f30fbd03 f30fbcc1 f30fbc03 660f3a44c100 660f3a44c111 660f3a440310 660f38dcc1 660f38ddc1 660f38dec1
    660f38dfc1 660f38db03 660f3adfc101 660f3adf0310 f20f38f0c1 f20f38f103 f30fb8c1 f30fb803 0f38f003 0f38f103 660f38f003
    660f38f103 0f01ca 0f01cb 0f01d5 0f01d6 f30fc7f8 0faee8 0faef0 0faef8 0f0b 0fb9c1 0fff 0f0ec1 0f0f030d 0fae23 0fae2b
    c4e268f2c1 c4e272f5c1 c4e273f5c1 c4e273f6c1 c4e271f7c1 c4e272f7c1 c4e273f7c1 c4e370f0c105 c4e278f3d1 c4e278f3d9
    c4e278f3c9 660f3a60c80c 660f3a610b44 660f3a62c80c 660f3a630b1a 66480f3a61c908 c4e268f203 c4e272f503 c4e268f501 d6 f1 9b 0f05 0f34 0f35 0f07 0fa7c0
"""
PREFIXES = (b"", b"\x66", b"\xf3", b"\xf2", b"\x64", b"\x67", b"\x64\x67", b"\x66\x64\x67", b"\x65")
OPCODE_MAPS = (b"", b"\x0f", b"\x0f\x38", b"\x0f\x3a")
# The opcodes whose operation depends on the register field of the ModRM byte.
ONE_BYTE_GROUPS = {0x80, 0x81, 0x83, 0x8F, 0xC0, 0xC1, 0xC6, 0xC7, 0xD0, 0xD1, 0xD2, 0xD3, 0xF6, 0xF7, 0xFE, 0xFF}
GROUPS = {0x00, 0x01, 0x18, 0x1C, 0x1E, 0x71, 0x72, 0x73, 0xAE, 0xBA, 0xC7}
STRING_NAMES = ("movs", "stos", "lods", "cmps", "scas", "ins", "outs")


def constant(name):
    return getattr(u, "UC_X86_REG_" + name)


def make_descriptor(base, access):
    entry = 0xF000 | (base & 0xFFFFFF) << 16 | (access | 0x84) << 40 | 0xFF << 48 | 4 << 52 | base >> 24 << 56
    return entry.to_bytes(8, "little")


def get_forms(paths, examples):
    """Yield (bits, instruction) for up to ``examples`` instructions of each form."""
    counts = {}
    for path in paths:
        try:
            pe = pefile.PE(path, fast_load=True)
        except Exception:
            continue
        bits = {0x14C: 32, 0x8664: 64}.get(pe.FILE_HEADER.Machine)
        if bits is None:
            continue
        md = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_32 if bits == 32 else cs.CS_MODE_64)
        md.detail = True
        md.skipdata = True
        for section in pe.sections:
            if not section.Characteristics & 0x20000000:
                continue
            for insn in md.disasm(section.get_data()[:200000], 0x1000):
                if insn.id == 0:
                    continue
                operands = tuple(
                    (o.type, o.size, bool(o.mem.index) if o.type == x86.X86_OP_MEM else 0) for o in insn.operands
                )
                key = (bits, insn.mnemonic, bytes(insn.opcode), tuple(insn.prefix), insn.rex != 0, operands)
                if counts.get(key, 0) < examples:
                    counts[key] = counts.get(key, 0) + 1
                    yield bits, insn


class Machine:
    """A Unicorn instance with the segments that Speakeasy gives to the guest."""

    def __init__(self, bits):
        self.bits = bits
        self.pc = "EIP" if bits == 32 else "RIP"
        self.emu = emu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32 if bits == 32 else uc.UC_MODE_64)
        emu.mem_map(CODE, 0x1000)
        emu.mem_map(DATA, DATA_SIZE)
        emu.mem_map(TEB, 0x1000)
        emu.mem_map(GDT, 0x1000)
        self.pristine = bytes(random.Random(1).randbytes(DATA_SIZE))
        self.log = []
        self.accesses = []
        emu.hook_add(uc.UC_HOOK_MEM_VALID, self.on_access)
        emu.hook_add(uc.UC_HOOK_MEM_INVALID, self.on_invalid)
        emu.hook_add(uc.UC_HOOK_INTR, self.on_interrupt)
        emu.hook_add(uc.UC_HOOK_INSN_INVALID, self.on_undefined)
        emu.hook_add(uc.UC_HOOK_INSN, self.on_in, None, 1, 0, u.UC_X86_INS_IN)
        emu.hook_add(uc.UC_HOOK_INSN, self.on_out, None, 1, 0, u.UC_X86_INS_OUT)
        for name, instruction in (("syscall", u.UC_X86_INS_SYSCALL), ("sysenter", u.UC_X86_INS_SYSENTER)):
            emu.hook_add(uc.UC_HOOK_INSN, lambda e, d, name=name: self.on_syscall(name), None, 1, 0, instruction)
        native = bits == 32
        data, code, teb = (4, 3, 7) if native else (16, 17, 15)
        table = bytearray(31 * 8)
        for index, base, access in ((data, 0, 0x72), (code, 0, 0x7A), (18, 0, 0x12), (teb, TEB, 0x72)):
            table[8 * index : 8 * index + 8] = make_descriptor(base, access)
        table[8 * FLAT_STACK : 8 * FLAT_STACK + 8] = bytes.fromhex("ffff00000093cf00")
        self.descriptors = bytes(table)
        emu.mem_write(GDT, self.descriptors)
        emu.reg_write(u.UC_X86_REG_GDTR, (0, GDT, 31 * 8 - 1, 0))
        selectors = {"DS": data << 3 | 3, "CS": code << 3 | 3, "SS": 18 << 3, "FS" if native else "GS": teb << 3 | 3}
        if native:
            selectors["ES"] = data << 3 | 3
        for name, selector in selectors.items():
            emu.reg_write(constant(name), selector)
        self.selectors = {name: emu.reg_read(constant(name)) for name in SEGMENTS}
        self.context = emu.context_save()

    def on_access(self, emu, access, address, size, _value, _data):
        if any(begin <= address <= end for begin, end, _ in self.regions):
            self.accesses.append([address, int(access == uc.UC_MEM_WRITE)])

    def on_invalid(self, _emu, access, address, size, value, _data):
        names = {19: "read", 20: "write", 21: "exec", 22: "write_prot", 23: "read_prot", 24: "exec_prot"}
        if not self.log or self.log[-1][0] != "memory":
            self.log.append(["memory", names.get(access, access), address, size, value & (2**64 - 1)])
        return False

    def on_interrupt(self, emu, number, _data):
        self.log.append(["interrupt", number])
        emu.emu_stop()

    def on_undefined(self, *_):
        self.log.append(["invalid"])
        return False

    def on_in(self, _emu, port, size, _data):
        self.log.append(["in", port, size])
        return 0x12345678

    def on_out(self, _emu, port, size, value, _data):
        self.log.append(["out", port, size, value & (1 << 8 * size) - 1])

    def on_syscall(self, name):
        self.log.append([name])
        self.emu.emu_stop()

    def run(self, code, count, state, memory, start=CODE):
        emu = self.emu
        emu.context_restore(self.context)
        emu.mem_write(CODE, (code + b"\x90" * 16).ljust(0x1000, b"\0"))
        emu.ctl_remove_cache(CODE, CODE + 0x1000)
        emu.mem_write(DATA, self.pristine)
        emu.mem_write(GDT, self.descriptors)
        emu.mem_write(TEB, bytes(0x1000))
        for address, data in memory:
            emu.mem_write(address, data)
        before = bytes(emu.mem_read(DATA, DATA_SIZE))
        for name, value in state.items():
            if name.startswith("FP") and name[2:].isdigit():
                emu.reg_write(constant(name), (value & (1 << 64) - 1, value >> 64))
            else:
                emu.reg_write(constant(name), value)
        self.log, self.accesses = [], []
        self.regions = list(emu.mem_regions())
        try:
            emu.emu_start(start, NEVER, count=count)
        except uc.UcError as error:
            if not self.log:
                self.log.append(["error", str(error)])
        names = GENERAL[self.bits] + ["EFLAGS", "MXCSR", "FPSW", "FPCW", "FPTAG", self.pc] + SEGMENTS
        after = bytes(emu.mem_read(DATA, DATA_SIZE))
        changes = [[DATA + i, after[i]] for i in range(DATA_SIZE) if after[i] != before[i]] if after != before else []
        x87 = [emu.reg_read(u.UC_X86_REG_FP0 + i) for i in range(8)]
        return {
            "registers": {n: emu.reg_read(constant(n)) for n in names},
            "xmm": [f"{emu.reg_read(u.UC_X86_REG_XMM0 + i):x}" for i in range(8 if self.bits == 32 else 16)],
            "x87": [f"{(se << 64) | m:x}" for m, se in x87],
            "changes": changes,
            "events": self.log,
            # The hook still adds to the list when the next case sets a segment register.
            "accesses": list(self.accesses),
        }


def pick_float(rng):
    return rng.choice(FLOATS) if rng.random() < 0.85 else rng.choice(SPECIAL_FLOATS)


def to_single(value):
    try:
        return struct.pack("<f", value)
    except OverflowError:
        return struct.pack("<f", float("inf"))


def make_f80(rng):
    if rng.random() < 0.15:
        exponent, mantissa = rng.choice(SPECIAL_F80)
        return exponent << 64 | mantissa
    if rng.random() < 0.3:
        return rng.choice([0, 1]) << 79 | (0x3FFF + rng.randrange(-70, 70)) << 64 | 1 << 63 | rng.getrandbits(63)
    bits = struct.unpack("<Q", struct.pack("<d", rng.choice(FLOATS)))[0]
    exponent, mantissa = bits >> 52 & 0x7FF, bits & (1 << 52) - 1
    if exponent == 0:
        return bits >> 63 << 79
    return bits >> 63 << 79 | (exponent - 1023 + 0x3FFF) << 64 | 1 << 63 | mantissa << 11


def make_vector(rng, is_double):
    if is_double:
        return struct.pack("<dd", pick_float(rng), pick_float(rng))
    return b"".join(to_single(pick_float(rng)) for _ in range(4))


def is_float_instruction(insn):
    groups = set(insn.groups)
    opcode = insn.opcode[0]
    return 0xD8 <= opcode <= 0xDF or opcode == 0x0F and bool(groups & {x86.X86_GRP_SSE1, x86.X86_GRP_SSE2})


def is_vex(insn):
    """Tell whether the instruction has a VEX prefix. `get_vex_forms` gives the ones that Unicorn runs correctly."""
    if insn.opcode[0] in (0xC4, 0xC5) and insn.mnemonic.startswith("k"):
        return True
    return insn.mnemonic.startswith("v") and not insn.mnemonic.startswith("ver") and not insn.group(x86.X86_GRP_VM)


def get_register_names(bits):
    names = {n: n for n in GENERAL[bits]}
    for name in GENERAL[bits]:
        letters = name[1:]
        for alias in {f"R{letters}", f"E{letters}", letters, f"{name}D", f"{name}W"}:
            names[alias] = name
    return names


def make_float_state(rng, bits, insn, is_float):
    state = {}
    for i in range(8 if bits == 32 else 16):
        if is_float:
            state[f"XMM{i}"] = int.from_bytes(make_vector(rng, "d" in insn.mnemonic[-2:]), "little")
        else:
            state[f"XMM{i}"] = rng.getrandbits(128)
    state["MXCSR"] = 0x1F80 if rng.random() < 0.8 else 0x1F80 | rng.getrandbits(2) << 13 | rng.getrandbits(1) << 6
    for i in range(8):
        state[f"FP{i}"] = make_f80(rng)
    state["FPSW"] = rng.randrange(8) << 11
    state["FPTAG"] = 0xFFFF if rng.random() < 0.1 else 0
    state["FPCW"] = 0x27F if rng.random() < 0.6 else 0x7F | rng.choice([0, 2, 3]) << 8 | rng.getrandbits(2) << 10
    return state


def make_far_frame(rng, bits, insn):
    """Get the stack of a far return: the target, the flags for ``iret``, and the stack for another privilege level."""
    size = 2 if 0x66 in insn.prefix else 8 if insn.rex & 8 else 4
    level = 3 if rng.random() < 0.3 else 0
    code, data = (3, 4) if bits == 32 else (17, 16)
    selector = code << 3 | level if rng.random() < 0.85 else rng.choice([0, data << 3, 18 << 3, 99 << 3])
    values = [CODE + rng.randrange(0x800), selector]
    if insn.mnemonic.startswith("iret"):
        values.append(rng.getrandbits(12) & ~0x100 | 2)
    stack = rng.choice([FLAT_STACK << 3, data << 3 | 3, data << 3 | 3, 0])
    values += [STACK - 0x100, stack]
    mask = (1 << 8 * size) - 1
    padding = bytes(insn.operands[0].imm & 0xFF) if insn.operands else b""
    parts = [(value & mask).to_bytes(size, "little") for value in values]
    return b"".join(parts[:2]) + padding + b"".join(parts[2:])


def choose_selectors(rng, bits, insn, state, memory):
    """Give selectors of the descriptor table to the instructions that load or examine them."""
    selectors = [0x1B, 0x23, 0x3B, 0x20, 18 << 3] if bits == 32 else [0x7B, 0x83, 0x8B, 0x80, 18 << 3]
    selector = rng.choice(selectors)
    name = insn.mnemonic.split()[-1]
    segments = ("es", "ss", "ds", "fs", "gs")
    if name in ("lds", "les", "lss", "lfs", "lgs"):
        offset = 2 if 0x66 in insn.prefix else 4
        memory.extend([address + offset, selector.to_bytes(2, "little")] for address in find_operands(insn, bits, state))
    elif name == "pop" and insn.op_str in segments:
        memory.append((STACK, selector.to_bytes(8, "little")))
    elif name in ("lar", "lsl", "verr", "verw") or name == "mov" and insn.op_str.split(",")[0] in segments:
        source = insn.operands[-1]
        if source.type == x86.X86_OP_REG and (register := get_register_names(bits).get(insn.reg_name(source.reg).upper())):
            state[register] = state[register] & ~0xFFFF | selector
        memory.extend([address, selector.to_bytes(2, "little")] for address in find_operands(insn, bits, state))


def find_operands(insn, bits, state):
    """Get the addresses of the memory operands that are in the data."""
    names = get_register_names(bits)
    addresses = []
    for operand in insn.operands:
        if operand.type == x86.X86_OP_MEM:
            base = state.get(names.get(insn.reg_name(operand.mem.base).upper()), 0) if operand.mem.base else 0
            index = state.get(names.get(insn.reg_name(operand.mem.index).upper()), 0) if operand.mem.index else 0
            address = base + index * operand.mem.scale + operand.mem.disp & (1 << bits) - 1
            if DATA <= address < DATA + DATA_SIZE - 16:
                addresses.append(address)
    return addresses


def choose_strings(rng, bits, state):
    """Give strings, and lengths for the comparisons that need them.

    Unicorn 2.1.4 crashes if a length is the smallest negative number.
    """
    for i in range(8 if bits == 32 else 16):
        letters = bytes(rng.choices(b"aabz\x80", k=16))
        state[f"XMM{i}"] = int.from_bytes(letters[: rng.randrange(17)], "little")
    for register in (GENERAL[bits][0], GENERAL[bits][2]):
        state[register] = rng.randrange(-20, 20) & (1 << bits) - 1


def make_state(rng, bits, insn, is_float):
    mask = (1 << bits) - 1
    state = {}
    for name in GENERAL[bits]:
        kind = rng.random()
        if kind < 0.4:
            value = rng.choice(EDGES)
        elif kind < 0.6:
            value = -rng.choice(EDGES) & mask
        else:
            value = rng.getrandbits(bits)
        state[name] = value
    state[GENERAL[bits][4]] = STACK
    names = get_register_names(bits)
    memory = []
    for operand in insn.operands:
        if operand.type != x86.X86_OP_MEM:
            continue
        index, base = operand.mem.index, operand.mem.base
        target = DATA + 0x1000 + rng.randrange(0, 64) * rng.choice([1, 16, 16])
        if is_float and rng.random() < 0.8:
            kind = rng.randrange(4)
            data = make_vector(rng, kind == 0) if kind < 2 else make_f80(rng).to_bytes(10, "little")
            memory.append((target if kind else target & ~15, data))
        offset = 0
        if index and (name := names.get(insn.reg_name(index).upper())):
            state[name] = rng.randrange(8)
            offset = state[name] * operand.mem.scale
        if base and (name := names.get(insn.reg_name(base).upper())):
            if index and names.get(insn.reg_name(index).upper()) == name:
                state[name] = target // (1 + operand.mem.scale)
            else:
                state[name] = (target - operand.mem.disp - offset) & mask
    if insn.mnemonic.split()[-1].rstrip("bwdq") in STRING_NAMES or insn.opcode[0] in (0xA5, 0xAB):
        state[GENERAL[bits][6]] = DATA + 0x1200 + rng.randrange(64)
        state[GENERAL[bits][7]] = DATA + 0x1800 + rng.randrange(64)
        state[GENERAL[bits][1]] = rng.randrange(6)
    choose_selectors(rng, bits, insn, state, memory)
    if insn.mnemonic in ("xsave", "xrstor") and rng.random() < 0.8:
        # A valid area with the x87 state and the SSE state, or without one of them.
        state |= {GENERAL[bits][0]: rng.getrandbits(3), GENERAL[bits][3]: DATA + 0x1000}
        memory.append((DATA + 0x1018, struct.pack("<I", 0x1F80)))
        memory.append((DATA + 0x1200, struct.pack("<3Q", rng.getrandbits(2), 0, 0)))
    if insn.mnemonic.split()[-1] in ("retf", "retfq", "iret", "iretd", "iretq"):
        # The other stack segment has a descriptor that Unicorn does not use correctly for a far return.
        state["SS"] = FLAT_STACK << 3
        memory.append((STACK, make_far_frame(rng, bits, insn)))
    state["EFLAGS"] = 2 | sum(rng.getrandbits(1) << b for b in FLAG_BITS.values()) | (rng.random() < 0.2) << 10
    state |= make_float_state(rng, bits, insn, is_float)
    if insn.mnemonic in STRING_COMPARISONS:
        choose_strings(rng, bits, state)
    return state, memory


def move_operands(insn, offset=0):
    """Get the bytes of the instruction, with absolute and RIP-relative addresses in the data."""
    code = bytearray(insn.bytes)
    for operand in insn.operands:
        if operand.type == x86.X86_OP_MEM and not operand.mem.base and insn.disp_size == 4:
            code[insn.disp_offset : insn.disp_offset + 4] = (DATA + 0x1000).to_bytes(4, "little")
        if operand.type == x86.X86_OP_MEM and insn.reg_name(operand.mem.base or 0) in ("rip", "eip"):
            displacement = DATA + 0x1000 - CODE - offset - len(code)
            code[insn.disp_offset : insn.disp_offset + 4] = displacement.to_bytes(4, "little", signed=True)
    return bytes(code)


def get_undefined_flags(insn):
    if insn.group(x86.X86_GRP_FPU) or 0xD8 <= insn.opcode[0] <= 0xDF:
        return 0
    if insn.mnemonic.split()[-1] in CLEARS_ADJUST_FLAG:
        return 0
    # capstone does not know that `imul` leaves the sign flag undefined.
    bits = 1 << FLAG_BITS["SF"] if insn.mnemonic.split()[-1] == "imul" else 0
    for name, bit in FLAG_BITS.items():
        if insn.eflags & getattr(x86, f"X86_EFLAGS_UNDEFINED_{name}", 0):
            bits |= 1 << bit
    return bits


def make_case(bits, text, code, count, undefined, state, memory, result):
    return {
        "bits": bits,
        "text": text,
        "code": code.hex(),
        "count": count,
        "undefined": undefined,
        "state": {n: f"{v:x}" for n, v in state.items()},
        "memory": [[a, d.hex()] for a, d in memory],
        "result": result,
    }


def get_extension_forms():
    """Yield (bits, instruction) for `EXTENSIONS`."""
    for bits, mode in ((32, cs.CS_MODE_32), (64, cs.CS_MODE_64)):
        md = cs.Cs(cs.CS_ARCH_X86, mode)
        md.detail = True
        for code in EXTENSIONS.split():
            yield from ((bits, insn) for insn in md.disasm(bytes.fromhex(code), 0x1000, 1))


def get_opcode_forms():
    """Yield (bits, instruction) for each opcode, with a register operand and with a memory operand."""
    for bits, mode in ((32, cs.CS_MODE_32), (64, cs.CS_MODE_64)):
        md = cs.Cs(cs.CS_ARCH_X86, mode)
        md.detail = True
        for prefix, opcode_map, opcode in itertools.product(PREFIXES, OPCODE_MAPS, range(256)):
            has_group = opcode_map == b"\x0f" and opcode in GROUPS or not opcode_map and 0xD8 <= opcode <= 0xDF
            absolute = 6 if bits == 32 and 0x67 in prefix else 5
            operands = [3 | field << 3 for field in range(8)] + list(range(0xC0, 0x100)) if has_group else (0x0B, 0xC9)
            if not opcode_map and opcode in ONE_BYTE_GROUPS:
                operands = [rm | field << 3 for field in range(8) for rm in (3, absolute, 0xC1)]
            for modrm in operands:
                code = prefix + opcode_map + bytes([opcode, modrm, 5, 0, 0, 0, 0, 0])
                yield from ((bits, insn) for insn in md.disasm(code, 0x1000, 1))


def get_vex_forms():
    """Yield (bits, instruction) for each opcode with a VEX prefix.

    Unicorn 2.1.4 runs the instructions as their SSE forms, which have one source less. The two are the same if the
    first source is the destination.
    """
    for bits, mode in ((32, cs.CS_MODE_32), (64, cs.CS_MODE_64)):
        md = cs.Cs(cs.CS_ARCH_X86, mode)
        md.detail = True
        choices = itertools.product((1, 2, 3), range(256), range(4), (0, 1), (0, 1) if bits == 64 else (0,))
        for opcode_map, opcode, prefix, is_256bit, is_wide in choices:
            is_shift = opcode_map == 1 and 0x71 <= opcode <= 0x73
            is_store = opcode_map == 1 and opcode == 0x11
            for modrm in [0xC1 | field << 3 for field in range(8)] if is_shift else (0x0B, 0xCA):
                # A field of ones tells that there is no first source.
                for source in (modrm & 7 if is_shift or is_store else modrm >> 3 & 7, 0):
                    fields = is_wide << 7 | (~source & 15) << 3 | is_256bit << 2 | prefix
                    code = bytes([0xC4, 0xE0 | opcode_map, fields, opcode, modrm, 5, 0, 0, 0, 0])
                    insn = next(md.disasm(code, 0x1000, 1), None)
                    if insn is not None:
                        yield bits, insn
                        break


def record_instructions(forms, machines, rng, states, log):
    """Yield a case for each register state of each instruction."""
    for bits, insn in forms:
        code = move_operands(insn)
        print(bits, insn.mnemonic, insn.op_str, code.hex(), file=log, flush=True)
        for _ in range(states):
            state, memory = make_state(rng, bits, insn, is_float_instruction(insn))
            result = machines[bits].run(code, 1, state, memory)
            text = f"{insn.mnemonic} {insn.op_str}"
            yield make_case(bits, text, code, 1, get_undefined_flags(insn), state, memory, result)


def has_known_difference(bits, insn):
    """Tell whether the engine gives another result than Unicorn on purpose, see ``explain`` in ``examples/replay.rs``."""
    name = insn.mnemonic.split()[-1]
    is_memory = any(o.type == x86.X86_OP_MEM for o in insn.operands)
    return (
        name in READS_FLAGS
        or name in STRING_COMPARISONS
        or name in ("fisttp", "fprem", "fprem1", "fbld", "fbstp", "fscale", "fsqrt", "fxtract", "f2xm1", "fyl2x", "fyl2xp1")
        or name in ("emms", "ldmxcsr", "fxrstor", "fxrstor64", "pause")
        or name in ("cvtps2pd", "cvtps2pi", "cvttps2pi") and is_memory
        or insn.mnemonic == "lock neg"
        # In 64-bit code, Unicorn saves the selector of a segment override that has no effect.
        or bits == 64 and insn.prefix[1] in (0x26, 0x2E, 0x36, 0x3E) and 0xD8 <= insn.opcode[0] <= 0xDF
        or insn.mnemonic.startswith("lock ") and insn.operands[0].type != x86.X86_OP_MEM
        or insn.opcode[0] in (0xF6, 0xF7) and insn.modrm >> 3 & 7 == 1
    )


def can_join_program(bits, insn):
    if has_known_difference(bits, insn):
        return False
    groups = set(insn.groups)
    control = {x86.X86_GRP_JUMP, x86.X86_GRP_CALL, x86.X86_GRP_RET, x86.X86_GRP_INT, x86.X86_GRP_IRET}
    if groups & (control | {x86.X86_GRP_PRIVILEGE, x86.X86_GRP_BRANCH_RELATIVE}):
        return False
    name = insn.mnemonic.split()[-1]
    if get_undefined_flags(insn) or name.startswith(("f", "rdtsc", "cpuid", "hlt", "ins", "out", "syscall", "sys", "x")):
        return name in ("xor", "xchg", "xadd", "xorps", "xorpd") or 0xD8 <= insn.opcode[0] <= 0xDF
    return not any(o.type == x86.X86_OP_REG and insn.reg_name(o.reg) in ("ss", "cs", "ds", "es") for o in insn.operands)


def record_programs(forms, machines, rng, count, log):
    """Yield a case for each of ``count`` random sequences of instructions."""
    pools = {32: {}, 64: {}}
    for bits, insn in forms:
        if can_join_program(bits, insn):
            pools[bits].setdefault(insn.mnemonic, []).append(insn)
    pools = {bits: list(pool.values()) for bits, pool in pools.items()}
    for _ in range(count):
        bits = rng.choice([32, 64])
        names = get_register_names(bits)
        chosen = [rng.choice(rng.choice(pools[bits])) for _ in range(rng.randrange(5, 60))]
        code = b""
        loop = None
        texts = []
        for number, insn in enumerate(chosen):
            if loop is None and rng.random() < 0.1 and number + 3 < len(chosen):
                counter = rng.randrange(2, 40)
                code += b"\xc7\x05" if bits == 32 else b"\xc7\x04\x25"
                code += (DATA + 0x10).to_bytes(4, "little") + counter.to_bytes(4, "little")
                loop = (len(code), number + rng.randrange(1, 8))
            for operand in insn.operands:
                if operand.type != x86.X86_OP_MEM or rng.random() < 0.01:
                    continue
                target = DATA + 0x1000 + rng.randrange(0x400) - operand.mem.disp
                if operand.mem.index and operand.mem.index == operand.mem.base:
                    target //= 1 + operand.mem.scale
                for register, value in ((operand.mem.index, rng.randrange(8)), (operand.mem.base, target)):
                    if register and (name := names.get(insn.reg_name(register).upper())):
                        number_in_code = GENERAL[bits].index(name)
                        value &= (1 << bits) - 1
                        if bits == 64:
                            code += bytes([0x48 | number_in_code >> 3, 0xB8 | number_in_code & 7])
                        else:
                            code += bytes([0xB8 | number_in_code])
                        code += value.to_bytes(bits // 8, "little")
            code += move_operands(insn, len(code))
            texts.append(f"{insn.mnemonic} {insn.op_str}")
            if loop is not None and (number >= loop[1] or number + 1 == len(chosen)):
                code += b"\xff\x0d" if bits == 32 else b"\xff\x0c\x25"
                code += (DATA + 0x10).to_bytes(4, "little")
                code += b"\x0f\x85" + (loop[0] - len(code) - 6).to_bytes(4, "little", signed=True)
                loop = None
        if len(code) > 0xF00:
            continue
        state, memory = make_state(rng, bits, chosen[0], rng.random() < 0.3)
        limit = rng.choice([rng.randrange(1, 100), 1000, 1000])
        # `lahf`, `seto al` and `hlt`, because Unicorn does not always report the flags correctly after it stops.
        code += b"\x9f\x0f\x90\xc0\xf4"
        print(bits, code.hex(), file=log, flush=True)
        result = machines[bits].run(code, limit, state, memory)
        yield make_case(bits, "; ".join(texts), code, limit, 0, state, memory, result)


def open_output(path):
    """Open a text file for the cases. It is compressed if its name ends with ``.gz``."""
    if path.suffix == ".gz":
        return io.TextIOWrapper(gzip.GzipFile(path, "wb", mtime=0))
    return path.open("w")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("corpus", type=Path, help="directory with PE files")
    parser.add_argument("output", type=Path, help="the file for the cases, compressed if the name ends with .gz")
    parser.add_argument("--examples", type=int, default=1, help="examples of each instruction form")
    parser.add_argument("--states", type=int, default=3, help="register states for each example")
    parser.add_argument("--files", type=int, default=150, help="number of PE files to read")
    parser.add_argument("--programs", type=int, default=0, help="record this many random programs instead")
    parser.add_argument("--sample", type=int, help="write only this number of cases for each mnemonic")
    parser.add_argument("--seed", type=int, default=2)
    args = parser.parse_args()
    paths = sorted(p for p in args.corpus.iterdir() if p.is_file() and p.stat().st_size < 3_000_000)[: args.files]
    rng = random.Random(args.seed)
    machines = {32: Machine(32), 64: Machine(64)}
    total = 0
    forms = get_forms(paths, args.examples)
    if not args.programs:
        forms = itertools.chain(get_extension_forms(), get_opcode_forms(), forms)
    forms = ((b, i) for b, i in forms if not is_vex(i))
    if not args.programs and not args.sample:
        # The VEX forms are too many for a small file. `tests/vm.rs` compares them with their SSE forms.
        forms = itertools.chain(forms, get_vex_forms())
    header = {"memory": machines[32].pristine.hex()}
    header |= {"selectors": {bits: machine.selectors for bits, machine in machines.items()}}
    with open_output(args.output) as out, Path(f"{args.output}.log").open("w") as log:
        out.write(json.dumps(header) + "\n")
        if args.programs:
            cases = record_programs(forms, machines, rng, args.programs, log)
        else:
            cases = record_instructions(forms, machines, rng, args.states, log)
        if args.sample:
            groups = {}
            for case in cases:
                groups.setdefault((case["bits"], case["text"].split()[0]), []).append(case)
            cases = [case for group in groups.values() for case in rng.sample(group, min(args.sample, len(group)))]
        for case in cases:
            out.write(json.dumps(case) + "\n")
            total += 1
    print(total, file=sys.stderr)


if __name__ == "__main__":
    main()
