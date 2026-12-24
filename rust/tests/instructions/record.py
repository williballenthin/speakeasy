"""Record what instructions do on the processor of this machine, for `tests/instructions.rs`.

The script reads cases from stdin, one JSON object on each line, and writes them to stdout with the state of the
processor after the instructions. It leaves out the cases that raise a signal. It needs Linux on an x86-64 processor
with AVX2. `cases.jsonl.gz` is the compressed output, from an Intel processor. This records the cases again:

    zcat cases.jsonl.gz | tail -n +2 | python3 record.py | gzip -9n > new.jsonl.gz

Each case has the fields of `CASE`. The registers at the end of `general` and `ymm` that are not in the lists are zero.
The result has only the registers that changed. The memory at DATA is the same for each case, and comes from the seed.
The first line of the output has it.
"""

import ctypes
import json
import os
import random
import struct
import sys

CODE = 0x10000
HARNESS = 0x20000
DATA = 0x30000
DATA_SIZE = 0x4000
SCRATCH = 0x50000
SCRATCH_SIZE = 0x4000
SEED = 1
CASE = {"text", "bits", "code", "general", "flags", "ymm", "mxcsr", "fcw", "fsw", "ftw", "x87"}

INPUT, OUTPUT, HOST_STACK, STACK_TOP = SCRATCH, SCRATCH + 0x1000, SCRATCH + 0x2000, SCRATCH + 0x3F00
GENERAL, FLAGS, YMM, X87, MXCSR = 0, 0x80, 0x100, 0x300, 0x380
CODE_32, CODE_64, DATA_SELECTOR = 0x23, 0x33, 0x2B

libc = ctypes.CDLL(None, use_errno=True)
libc.mmap.restype = ctypes.c_void_p
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]


def map_shared(address, size):
    flags = 0x100001 | 0x20  # MAP_FIXED_NOREPLACE | MAP_SHARED | MAP_ANONYMOUS
    if libc.mmap(address, size, 7, flags, -1, 0) != address:
        raise OSError(ctypes.get_errno(), f"mmap {address:#x}")


def reg_mem(opcode, register, base, offset, prefix=b""):
    """`opcode register, [base + offset]` with a base register from 0 to 7, and a REX.W prefix."""
    rex = 0x48 | (register >> 3) << 2
    return prefix + bytes([rex]) + opcode + bytes([0x80 | (register & 7) << 3 | base]) + struct.pack("<i", offset)


def vmovdqu(opcode, register, offset):
    """`vmovdqu` between a YMM register and [rax + offset]."""
    vex = 0x7E | (0 if register >> 3 else 0x80)
    return bytes([0xC5, vex, opcode, 0x80 | (register & 7) << 3]) + struct.pack("<i", offset)


def assemble(code, bits, stack_pointer):
    """Get the machine code for HARNESS, which loads INPUT and stores OUTPUT, and the machine code for CODE."""
    saved = [3, 5, 12, 13, 14, 15]
    out = b"".join(bytes([0x41, 0x50 | r & 7]) if r > 7 else bytes([0x50 | r]) for r in saved)
    out += b"\x48\xb8" + struct.pack("<Q", HOST_STACK) + b"\x48\x89\x20"  # mov [HOST_STACK], rsp
    out += b"\x48\xb8" + struct.pack("<Q", INPUT)
    out += b"".join(vmovdqu(0x6F, i, YMM + 32 * i) for i in range(16))
    out += b"\x0f\xae\x90" + struct.pack("<i", MXCSR)  # ldmxcsr
    out += b"\xdd\xa0" + struct.pack("<i", X87)  # frstor
    out += b"\x48\xbc" + struct.pack("<Q", STACK_TOP)
    out += b"\xff\xb0" + struct.pack("<i", FLAGS) + b"\x9d"  # popfq
    if bits == 32:
        out += b"\xb9" + struct.pack("<I", DATA_SELECTOR) + b"\x8e\xd9\x8e\xc1"  # mov ds, ecx; mov es, ecx
        out += b"".join(reg_mem(b"\x8b", i, 0, 8 * i) for i in range(1, 8) if i != 4)
        start = HARNESS + len(out) + 19
        out += b"\x68" + struct.pack("<I", CODE_32) + b"\x68" + struct.pack("<I", start)
        out += reg_mem(b"\x8b", 0, 0, 0) + b"\x48\xcb"  # retfq
        out += b"\xbc" + struct.pack("<I", stack_pointer) + b"\xe9" + struct.pack("<i", CODE - HARNESS - len(out) - 10)
    else:
        out += b"".join(reg_mem(b"\x8b", i, 0, 8 * i) for i in range(1, 16))
        out += reg_mem(b"\x8b", 0, 0, 0)
        out += b"\xe9" + struct.pack("<i", CODE - HARNESS - len(out) - 5)
    back = HARNESS + len(out)
    if bits == 32:
        code += b"\xea" + struct.pack("<IH", back, CODE_64)
    else:
        code += b"\xe9" + struct.pack("<i", back - CODE - len(code) - 5)
    out += b"\x48\xa3" + struct.pack("<Q", OUTPUT) + b"\x48\xb8" + struct.pack("<Q", OUTPUT)
    out += b"".join(reg_mem(b"\x89", i, 0, 8 * i) for i in range(1, 16))
    out += b"\x48\xbc" + struct.pack("<Q", STACK_TOP) + b"\x9c\x8f\x80" + struct.pack("<i", FLAGS)
    out += b"".join(vmovdqu(0x7F, i, YMM + 32 * i) for i in range(16))
    out += b"\x0f\xae\x98" + struct.pack("<i", MXCSR) + b"\xdd\xb0" + struct.pack("<i", X87)  # stmxcsr, fnsave
    out += b"\xfc\x48\xb8" + struct.pack("<Q", HOST_STACK) + b"\x48\x8b\x20"
    out += b"".join(bytes([0x41, 0x58 | r & 7]) if r > 7 else bytes([0x58 | r]) for r in reversed(saved))
    return out + b"\xc3", code


def select_changes(before, after, default):
    """Get the registers that changed, by their numbers. The registers that `before` does not have are `default`."""
    before = before + [default] * (len(after) - len(before))
    return {i: value for i, value in enumerate(after) if value != before[i]}


def run(case, data):
    """Run a case in a child process. Return the state after it, or `None` if it raises a signal."""
    harness, code = assemble(bytes.fromhex(case["code"]), case["bits"], case["general"][4] & 0xFFFFFFFF)
    ctypes.memset(CODE, 0xCC, 0x1000)
    ctypes.memmove(CODE, code, len(code))
    ctypes.memmove(HARNESS, harness, len(harness))
    ctypes.memmove(DATA, data, len(data))
    ctypes.memset(SCRATCH, 0, SCRATCH_SIZE)
    top = case["fsw"] >> 11 & 7
    registers = [bytes.fromhex(value)[::-1] for value in case["x87"]]
    x87 = struct.pack("<7I", case["fcw"], case["fsw"], case["ftw"], 0, 0, 0, 0)
    x87 += b"".join(registers[(top + i) & 7] for i in range(8))
    ymm = b"".join(bytes.fromhex(value)[::-1] for value in case["ymm"])
    ctypes.memmove(INPUT + GENERAL, struct.pack(f"<{len(case['general'])}Q", *case["general"]), 8 * len(case["general"]))
    ctypes.memmove(INPUT + FLAGS, struct.pack("<Q", case["flags"]), 8)
    ctypes.memset(INPUT + YMM, 0, 16 * 32)
    ctypes.memmove(INPUT + YMM, ymm, len(ymm))
    ctypes.memmove(INPUT + X87, x87, len(x87))
    ctypes.memmove(INPUT + MXCSR, struct.pack("<I", case["mxcsr"]), 4)

    child = os.fork()
    if child == 0:
        libc.alarm(2)
        ctypes.CFUNCTYPE(None)(HARNESS)()
        os._exit(0)
    if os.waitpid(child, 0)[1] != 0:
        return None

    output = ctypes.string_at(OUTPUT, 0x1000)
    count = 16 if case["bits"] == 64 else 8
    fcw, fsw, ftw = struct.unpack_from("<I I I", output, X87)
    top = fsw >> 11 & 7
    stack = [output[X87 + 28 + 10 * i :][:10][::-1].hex() for i in range(8)]
    mask = (1 << case["bits"]) - 1
    after = ctypes.string_at(DATA, DATA_SIZE)
    changes = [i for i in range(DATA_SIZE) if after[i] != data[i]]
    return {
        "general": select_changes(case["general"], [v & mask for v in struct.unpack_from(f"<{count}Q", output, GENERAL)], 0),
        "flags": struct.unpack_from("<Q", output, FLAGS)[0] & 0xCD5,
        "ymm": select_changes(case["ymm"], [output[YMM + 32 * i :][:32][::-1].hex() for i in range(count)], "0" * 64),
        "mxcsr": struct.unpack_from("<I", output, MXCSR)[0],
        "fcw": fcw & 0xFFFF,
        "fsw": fsw & 0xFFFF,
        "ftw": ftw & 0xFFFF,
        "x87": select_changes(case["x87"], [stack[(i - top) & 7] for i in range(8)], None),
        "memory": [[DATA + i, after[i]] for i in changes],
    }


def main():
    for address, size in [(CODE, 0x1000), (HARNESS, 0x1000), (DATA, DATA_SIZE), (SCRATCH, SCRATCH_SIZE)]:
        map_shared(address, size)
    data = random.Random(SEED).randbytes(DATA_SIZE)
    print(json.dumps({"data": data.hex()}))
    for line in sys.stdin:
        case = {key: value for key, value in json.loads(line).items() if key in CASE}
        if result := run(case, data):
            print(json.dumps({**case, "result": result}))


if __name__ == "__main__":
    main()
