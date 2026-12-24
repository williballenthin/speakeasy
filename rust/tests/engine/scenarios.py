"""Record what Unicorn does in scenarios with more than one instruction, for the behaviour tests of the engine.

A scenario is a list of steps: changes of the memory and of the registers by the owner of the engine, and runs. The
script adds the result to each run, and writes the scenarios as JSON.
"""

import argparse
import gzip
import json
import struct
from pathlib import Path

import unicorn as uc
import unicorn.x86_const as u

CODE = 0x10000
DATA = 0x30000
STACK = 0x5F000
UNMAPPED = 0x90000
GDT = 0x70000
READ, WRITE, EXEC = 1, 2, 4
ALL = READ | WRITE | EXEC
TRAP = 0x102

GENERAL = {
    32: ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI", "EIP"],
    64: ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "RIP"],
}
CONTROL = ["FPCW", "FPSW", "FPTAG", "MXCSR"]
# Unicorn does not always report the carry, adjust and overflow flags correctly after it stops.
REPORTED_FLAGS = 0x7C4
KINDS = {19: "read", 20: "write", 21: "exec", 22: "write_prot", 23: "read_prot", 24: "exec_prot"}


class Scenario:
    """Runs steps in Unicorn, and records them with their results."""

    def __init__(self, name, bits, code, **registers):
        self.name, self.bits, self.steps = name, bits, []
        self.emu = emu = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_32 if bits == 32 else uc.UC_MODE_64)
        emu.hook_add(uc.UC_HOOK_CODE, self.on_code)
        emu.hook_add(uc.UC_HOOK_MEM_VALID, self.on_access)
        emu.hook_add(uc.UC_HOOK_MEM_INVALID, self.on_invalid)
        emu.hook_add(uc.UC_HOOK_INTR, self.on_interrupt)
        emu.hook_add(uc.UC_HOOK_INSN_INVALID, self.on_undefined)
        self.count, self.accesses, self.events, self.repairs = 0, [], [], []
        self.map(CODE, 0x1000, ALL)
        self.map(DATA, 0x2000, READ | WRITE)
        self.map(STACK - 0xF000, 0x10000, READ | WRITE)
        self.write(CODE, bytes.fromhex(code))
        self.set("ESP" if bits == 32 else "RSP", STACK)
        for register, value in registers.items():
            self.set(register, value)

    def on_code(self, *_):
        self.count += 1

    def on_access(self, _emu, access, address, _size, _value, _data):
        self.accesses.append([address, int(access == uc.UC_MEM_WRITE)])

    def on_invalid(self, _emu, access, address, size, value, _data):
        if self.has_failed:
            # Unicorn tries the other bytes of an access over the end of a page.
            return False
        self.events.append(["memory", KINDS[access], address, size, value & (1 << 64) - 1])
        for repair in self.repairs:
            base, size, permissions = repair
            if base <= address < base + size:
                self.repairs.remove(repair)
                self.emu.mem_map(base, size, permissions)
                return True
        self.has_failed = True
        return False

    def on_interrupt(self, emu, number, _data):
        self.events.append(["interrupt", number])
        emu.emu_stop()

    def on_undefined(self, *_):
        self.events.append(["invalid"])
        return False

    def map(self, base, size, permissions):
        self.emu.mem_map(base, size, permissions)
        self.steps.append({"map": [base, size, permissions]})

    def unmap(self, base, size):
        self.emu.mem_unmap(base, size)
        self.emu.ctl_flush_tb()
        self.steps.append({"unmap": [base, size]})

    def protect(self, base, size, permissions):
        self.emu.mem_protect(base, size, permissions)
        self.emu.ctl_flush_tb()
        self.steps.append({"protect": [base, size, permissions]})

    def write(self, address, data):
        self.emu.mem_write(address, data)
        self.emu.ctl_flush_tb()
        self.steps.append({"write": [address, data.hex()]})

    def set(self, register, value):
        self.emu.reg_write(getattr(u, "UC_X86_REG_" + register), value)
        self.steps.append({"set": [register, value]})

    def set_descriptor_table(self, base, limit):
        self.emu.reg_write(u.UC_X86_REG_GDTR, (0, base, limit, 0))
        self.steps.append({"descriptors": [base, limit]})

    def repair(self, base, size, permissions):
        """Map a range when an access to it fails, and continue."""
        self.repairs.append((base, size, permissions))
        self.steps.append({"repair": [base, size, permissions]})

    def run(self, count=0, start=CODE):
        """Run, and record the result."""
        self.count, self.accesses, self.events, self.has_failed = 0, [], [], False
        try:
            self.emu.emu_start(start, 1 << 63, count=count)
        except uc.UcError:
            assert self.events, self.name
        registers = {n: self.emu.reg_read(getattr(u, "UC_X86_REG_" + n)) for n in GENERAL[self.bits] + CONTROL}
        result = {"events": self.events, "registers": registers}
        result["flags"] = self.emu.reg_read(u.UC_X86_REG_EFLAGS) & REPORTED_FLAGS
        # Unicorn also calls the hook for a write to memory that is not mapped.
        regions = list(self.emu.mem_regions())
        accesses = [a for a in self.accesses if any(begin <= a[0] <= end for begin, end, _ in regions)]
        result |= {"count": self.count, "accesses": accesses}
        result["data"] = [[a, bytes(self.emu.mem_read(a, 0x40)).hex()] for a in (DATA, DATA + 0x1000, STACK - 0x20)]
        self.steps.append({"start": [start, count], "result": result})


def make_scenarios():
    def add(name, code, bits=32, **registers):
        scenario = Scenario(name, bits, code, **registers)
        scenarios.append(scenario)
        return scenario

    scenarios = []

    # mov ecx, 50; 1: add eax, ecx; dec ecx; jnz 1b; hlt
    for count in (1, 2, 3, 4, 5, 57, 149, 150, 151, 152, 0):
        add(f"count_{count}", "b93200000001c84975fbf4").run(count)
    # The second run continues where the first one stopped.
    scenario = add("count_twice", "b93200000001c84975fbf4")
    scenario.run(20)
    scenario.run(21, start=CODE + 7)

    for name, code in (("movsb", "f3a4"), ("stosd", "f3ab"), ("lodsb", "f3ac"), ("cmpsb", "f3a6"), ("scasb", "f2ae")):
        for iterations in (0, 1, 5, 900):
            for count in (0, 1, 3, iterations + 1, iterations + 2):
                scenario = add(f"{name}_{iterations}_{count}", code + "40f4", ECX=iterations, ESI=DATA, EDI=DATA + 0x1000)
                scenario.write(DATA, bytes(i & 0xFF | 1 for i in range(900)))
                if name == "cmpsb":
                    scenario.write(DATA + 0x1000, bytes(i & 0xFF | 1 for i in range(700)))
                scenario.run(count)

    faults = {
        # inc eax; mov [ebx], eax; inc eax; hlt
        "store": ("408903 40f4", {"EBX": UNMAPPED}),
        "load": ("408b0340f4", {"EBX": UNMAPPED}),
        # inc eax; push eax; inc eax; hlt
        "push": ("405040f4", {"ESP": UNMAPPED + 4}),
        "pop": ("405840f4", {"ESP": UNMAPPED}),
        # pop [ebx]
        "pop_memory": ("408f0340f4", {"EBX": UNMAPPED}),
        # push [ebx]
        "push_memory": ("40ff3340f4", {"EBX": UNMAPPED}),
        "call": ("40e80100000090f4", {"ESP": UNMAPPED + 4}),
        "ret": ("40c3", {"ESP": UNMAPPED}),
        "leave": ("40c940f4", {"EBP": UNMAPPED}),
        "pusha": ("406040f4", {"ESP": UNMAPPED + 0x1010}),
        "popa": ("406140f4", {"ESP": UNMAPPED - 0x10}),
        "xchg": ("40870340f4", {"EBX": UNMAPPED}),
        "add": ("40010340f4", {"EBX": UNMAPPED}),
        # a store and a load that cross into the page
        "crossing_store": ("408943fe40f4", {"EBX": UNMAPPED}),
        "crossing_load": ("408b43fe40f4", {"EBX": UNMAPPED}),
        "movdqu_store": ("400f1143f840f4", {"EBX": UNMAPPED}),
        "movdqu_load": ("400f1043f840f4", {"EBX": UNMAPPED}),
        "movs": ("40a540f4", {"ESI": DATA, "EDI": UNMAPPED}),
        "rep_movs": ("40f3a440f4", {"ESI": DATA, "EDI": UNMAPPED - 0x10, "ECX": 0x20}),
        "rep_stos": ("40f3ab40f4", {"EDI": UNMAPPED - 0x10, "ECX": 0x20}),
        "rep_lods": ("40f3ac40f4", {"ESI": UNMAPPED - 0x10, "ECX": 0x20}),
    }
    for name, (code, registers) in faults.items():
        for permissions in (None, 0, READ, EXEC):
            if name == "crossing_load" and permissions in (0, EXEC):
                # Unicorn does not check the protection of the second page.
                continue
            # Unicorn cannot change the protection of a page during an access.
            for is_repaired in (False, True) if permissions is None else (False,):
                scenario = add(f"fault_{name}_{permissions}_{is_repaired}", code, EAX=0x11223344, **registers)
                scenario.map(UNMAPPED - 0x1000, 0x1000, READ | WRITE)
                if permissions is not None:
                    scenario.map(UNMAPPED, 0x1000, permissions)
                if is_repaired:
                    scenario.repair(UNMAPPED, 0x1000, READ | WRITE)
                scenario.run()
                if not is_repaired:
                    # The owner continues at another place, and then runs the instruction again.
                    scenario.run(start=CODE + len(bytes.fromhex(code)) - 2)
                    if permissions is None:
                        scenario.map(UNMAPPED, 0x1000, READ | WRITE)
                    else:
                        scenario.protect(UNMAPPED, 0x1000, READ | WRITE)
                    scenario.run()

    # A loop that writes to more pages: 1: mov [edi], ecx; add edi, 0x100; dec ecx; jnz 1b; hlt
    scenario = add("fault_in_loop", "890f81c70001000049 75f5f4", EDI=UNMAPPED - 0x1000, ECX=30)
    scenario.map(UNMAPPED - 0x1000, 0x1000, READ | WRITE)
    scenario.repair(UNMAPPED, 0x1000, READ | WRITE)
    scenario.run()

    # mov byte [next + 1], 0x42; next: mov al, 0x11; hlt
    code = "c6050800010042b011f4"
    add("change_next_instruction", code).run()
    # The same with a jump between the instructions.
    add("change_next_block", "c6050a00010042eb00b011f4").run()
    # 1: mov al, 0x11; add ebx, eax; inc byte [1b + 1]; dec ecx; jnz 1b; hlt
    add("change_own_loop", "b01101c3fe0501000100 4975f3f4", ECX=300).run()
    # A write to another mapping can look like a change of the block that runs, see `ram_layout.rs`. Each page of the
    # second mapping gets a write to the offset of the code.
    # 1: movups [edi], xmm0; rep movsb; add edi, 0xfef; mov cl, 2; dec edx; jnz 1b; hlt
    for name in ("two_mappings", "data_mapping", "removed_mapping", "changed_mapping"):
        scenario = add(f"write_to_{name}", "f4", EDI=0x80100, ESI=DATA, ECX=2, EDX=24)
        scenario.map(0x70000, 0x8000, READ | WRITE | EXEC)
        if name == "removed_mapping":
            scenario.map(0x40000, 0x3000, READ | WRITE)
            scenario.unmap(0x41000, 0x1000)
        scenario.map(0x80000, 0x20000, READ | WRITE | (EXEC if name != "data_mapping" else 0))
        if name == "changed_mapping":
            scenario.protect(0x84000, 0x2000, READ | WRITE)
            scenario.protect(0x84000, 0x2000, READ | WRITE | EXEC)
        code = "0f1107 f3a4 81c7fe0f0000 b102 4a 75f0 f4"
        scenario.write(0x73100, bytes.fromhex(code))
        scenario.run(start=0x73100)
    # Unicorn does not report memory accesses from the second start of an instruction whose write is not aligned, until
    # the next start of the emulation. All writes store the bytes of `nop` over `nop` instructions.
    writes = {
        "aligned": "890d20000100",
        "byte": "880d21000100",
        "word": "66890d21000100",
        "word_in_dword": "66890d22000100",
        "dword": "890d21000100",
        "add": "8325 21000100 ff",
        "mmx": "0f6f0e 0f7f0d24000100",
        "sse": "0f100e 0f110d20000100",
        "sse_unaligned": "0f100e 0f110d21000100",
        "x87": "db2e db3d21000100",
        "movsd": "a5",
        "rep_movsd": "f3a5",
        "push": "87fc 51 87fc",
    }
    ends = {"plain": "8b06f4", "undefined": "0f0b", "interrupt": "cc", "fault": "8b2d00000500"}
    for name, write in writes.items():
        for end, code in ends.items():
            # <write>; mov eax, [esi]; push eax; <nops>; pop ebx; <end>
            code = bytes.fromhex(write + "8b0650").ljust(0x30, b"\x90") + bytes.fromhex("5b" + code)
            registers = {"EDI": CODE + (0x25 if name == "push" else 0x21), "ECX": 2 if name == "rep_movsd" else 0x90909090}
            scenario = add(f"quiet_{name}_{end}", code.hex(), ESI=DATA, **registers)
            scenario.write(DATA, b"\x90" * 0x20)
            scenario.run()
            # The second start shows the accesses again.
            scenario.run(start=CODE + 8)
    # The number of instructions ends before the second start of the instruction that changes its own block.
    # inc eax; <write>; <nops>
    for name, write in {"store": "890f", "push": "51", "movsd": "a5", "xchg": "870f", "rep_stosd": "f3ab"}.items():
        for count in range(1, 7):
            code = bytes.fromhex("40" + write).ljust(0x30, b"\x90")
            ecx = 3 if name == "rep_stosd" else 0x41424344
            scenario = add(f"limit_{name}_{count}", code.hex(), EDI=CODE + 0x20, ESI=DATA, ECX=ecx)
            if name == "push":
                scenario.set("ESP", CODE + 0x24)
            scenario.run(count)
    # A loop that writes data next to its code.
    add("write_next_to_loop", "880f474975faf4", EDI=CODE + 0x800, ECX=300).run()
    # 1: xor byte [esi], 0x55; inc esi; dec ecx; jnz 1b; jmp decoded
    encoded = bytes(b ^ 0x55 for b in bytes.fromhex("b8785634124040f4"))
    scenario = add("decrypt", "803655464975f9eb37", ESI=CODE + 0x40, ECX=len(encoded))
    scenario.write(CODE + 0x40, encoded)
    scenario.run()
    # The same, with the loop directly before the code that it decodes, two times.
    scenario = add("decrypt_adjacent", "803655464975f9" + encoded.hex(), ESI=CODE + 7, ECX=len(encoded))
    scenario.run()
    scenario.write(CODE + 7, encoded)
    scenario.set("ESI", CODE + 7)
    scenario.set("ECX", len(encoded))
    scenario.run()
    # A decoder that calls the code after each change: 1: inc byte [f + 1]; call f; dec ecx; jnz 1b; hlt; f: mov al, 0; ret
    code = "fe0510000100e8040000004975f2f4b000 01c3c3"
    add("change_called_code", code, ECX=300).run()
    # rep movsb over the code after it: rep movsb; hlt; ...
    scenario = add("rep_movs_over_next", "f3a4eb00 9090909090", ESI=DATA, EDI=CODE + 4, ECX=4)
    scenario.write(DATA, bytes.fromhex("404040f4"))
    scenario.run()

    # pushf; or dword [esp], 0x100; popf; inc eax; inc eax; inc eax; hlt
    scenario = add("trap_popf", "9c810c24000100009d404040f4")
    scenario.run()
    for _ in range(3):
        scenario.run(start=CODE + 10 + scenario.steps[-1]["result"]["registers"]["EAX"] - 1)
    for name, code in {
        "inc": "4040f4",
        "load": "8b0b40f4",
        "jump": "eb0190 40f4",
        "call": "e80000000040f4",
        "rep": "f3aa40f4",
        "fault": "8b0d0000090040f4",
        "interrupt": "cd2e40f4",
        "int3": "cc40f4",
        "cpuid_like": "0f014424e040f4",
    }.items():
        scenario = add(f"trap_{name}", code, EBX=DATA, EDI=DATA, ECX=3, EFLAGS=TRAP)
        scenario.run()
        next_address = scenario.steps[-1]["result"]["registers"]["EIP"]
        scenario.run(start=next_address)
        # Without the flag, the code runs to its end.
        scenario.set("EFLAGS", 2)
        scenario.run()

    for name, code, registers in (
        ("int3", "40cc40f4", {}),
        ("int", "40cd2e40f4", {}),
        ("int3_long", "40cd0340f4", {}),
        ("into", "40b0800404b07f0401ce40f4", {}),
        ("into_not_taken", "3100ce40f4", {"EAX": DATA}),
        ("int1", "40f140f4", {}),
        ("div_zero", "40f7f340f4", {}),
        ("div_overflow", "40f7f340f4", {"EDX": 5, "EBX": 5}),
        ("div_byte_overflow", "40f6f340f4", {"EAX": 0x1234, "EBX": 1}),
        ("idiv_overflow", "f7fb40f4", {"EAX": 0x80000000, "EDX": 0xFFFFFFFF, "EBX": 0xFFFFFFFF}),
        ("idiv", "f7fb40f4", {"EAX": 0xFFFFFF00, "EDX": 0xFFFFFFFF, "EBX": 7}),
        ("aam_zero", "40d40040f4", {}),
        ("bound", "40620340f4", {"EBX": DATA, "EAX": 5}),
        ("undefined", "400f0b40f4", {}),
        ("lock_undefined", "40f001c040f4", {}),
        ("halt", "40f440f4", {}),
        ("privileged", "400f22d840f4", {}),
    ):
        if name == "privileged":
            continue
        scenario = add(f"exit_{name}", code, **registers)
        scenario.run()

    # 14 prefixes and `inc eax` are 15 bytes, the largest size of an instruction.
    add("length_15", "3e" * 14 + "40f4").run()
    add("length_16", "3e" * 15 + "40f4").run()

    # Code that ran before the owner changes its page.
    loop = "4149 4a75fbf4"
    scenario = add("unmap_code", loop, EDX=300)
    scenario.run()
    scenario.unmap(CODE, 0x1000)
    scenario.run()
    scenario.map(CODE, 0x1000, ALL)
    scenario.write(CODE, bytes.fromhex("404040f4"))
    scenario.run()
    scenario = add("protect_code", loop, EDX=300)
    scenario.run()
    scenario.protect(CODE, 0x1000, READ | WRITE)
    scenario.run()
    scenario.protect(CODE, 0x1000, READ | EXEC)
    scenario.set("EDX", 300)
    scenario.run()
    scenario = add("write_code", loop, EDX=300)
    scenario.run()
    scenario.write(CODE, bytes.fromhex("404040f4"))
    scenario.run()
    # The guest cannot write to its code page: mov [0x10800], al; hlt
    scenario = add("write_to_protected_code", "40a20008010040f4")
    scenario.protect(CODE, 0x1000, READ | EXEC)
    scenario.run()

    # inc eax; inc eax; mov ebx, imm (over the end of the page); inc eax; hlt
    crossing = bytes.fromhex("4040bb7856341240f4")
    scenario = add("cross_page", "f4")
    scenario.map(CODE + 0x1000, 0x1000, ALL)
    scenario.write(CODE + 0xFFB, crossing)
    scenario.run(start=CODE + 0xFFB)
    scenario.write(CODE + 0x1001, bytes.fromhex("ff"))
    scenario.run(start=CODE + 0xFFB)
    for count in (1, 2):
        # A jump to memory that is not mapped, at the end of the count.
        add(f"jump_unmapped_{count}", "e9fbff0700f4").run(count)
    add("jump_not_executable", "e9fbff0100f4").run()

    # mov fs, ax; mov ecx, fs:[8]; hlt, with the segments of a thread at two addresses.
    scenario = add("load_fs", "8ee0648b0d0800000040f4", EAX=0x18)
    scenario.map(GDT, 0x1000, READ | WRITE)
    for index, base in ((3, DATA), (4, DATA + 0x1000)):
        descriptor = 0xF000 | (base & 0xFFFFFF) << 16 | 0xF2 << 40 | 0xFF << 48 | 4 << 52
        scenario.write(GDT + 8 * index, descriptor.to_bytes(8, "little"))
    scenario.set_descriptor_table(GDT, 0xFF)
    scenario.write(DATA, bytes(range(32)))
    scenario.write(DATA + 0x1000, bytes(range(64, 96)))
    scenario.run()
    scenario.set("EAX", 0x20)
    scenario.run()

    # 64-bit code: a loop, a call through memory, and a fault that keeps the registers.
    # 1: add rax, rcx; dec rcx; jnz 1b; push rax; call [rip]...; pop rbx; hlt
    add("loop_64", "4801c848ffc975f8505bf4", bits=64, RCX=300).run()
    add("count_64", "4801c848ffc975f8505bf4", bits=64, RCX=300).run(500)
    scenario = add("fault_64", "48ffc048890348ffc0f4", bits=64, RBX=UNMAPPED)
    scenario.repair(UNMAPPED, 0x1000, READ | WRITE)
    scenario.run()
    add("high_address_64", "488b03f4", bits=64, RBX=0xFFFF800000001000).run()
    add("rip_relative_64", "488b05f90f0200 f4", bits=64).run()

    # The state of the x87 unit and of MXCSR at the start, and computations with it. The last instruction of a division
    # stores 1 / 3 with 80 bits.
    division = "d9e8 df4320 def9 db3b"
    for bits in (32, 64):
        for name, code in {
            "none": "90",
            "fnstcw": "d93b",
            "fnstenv": "d933",
            "fxsave": "0fae03",
            "stmxcsr": "0fae1b",
            "divide": division,
            "divide_by_zero": "d9e8 d9ee def9 db3b 9b d9e8",
            "fninit": "dbe3" + division,
            "fldcw": "d96b30" + division,
            "fnstenv_fldenv": "d97340 d96340" + division,
            "fnsave": "dd7340" + division,
            "fnsave_frstor": "dd7340 dd6340" + division,
            "fxsave_fxrstor": "0fae4340 0fae4b40" + division,
            "free": "ddc0 d9c0 d93b",
            "emms": "0f77 0fefc0",
            "divss": "f30f104310 f30f5e4314 f30f1103",
            "divss_by_zero": "f30f104310 f30f5e4318 f30f1103",
            "divss_denormal": "f30f10431c f30f5e4314 f30f1103",
            "ldmxcsr": "0fae5324 f30f104310 f30f5e4314 f30f1103",
            "round": "f30f2d4328 f30f104328 660f3a0ac004 f30f1103",
        }.items():
            scenario = add(f"initial_{name}_{bits}", code + "f4", bits, **{GENERAL[bits][3]: DATA})
            scenario.write(DATA + 0x10, struct.pack("<ffff", 1, 3, 0, 1e-40))
            scenario.write(DATA + 0x20, struct.pack("<IIff", 3, 0x7FC0, 2.5, -2.5))
            scenario.run()
        # `wait` is an instruction of its own before the other instructions of the unit.
        for name, code in {
            "fnstcw": "9b d93b",
            "fnstenv": "9b d933",
            "fnstenv_16": "9b 66 d933",
            "fnsave": "9b dd33",
            "fnstsw": "9b dd3b",
            "fnstsw_ax": "9b dfe0",
            "fninit": "9b dbe3",
            "fnclex": "9b dbe2",
            "fneni": "9b dbe0",
            "fndisi": "9b dbe1",
        }.items():
            add(f"wait_{name}_{bits}", code + "90f4", bits, **{GENERAL[bits][3]: DATA}).run()
        for value in (0, 0x27F, 0x37F):
            scenario = add(f"control_word_{value:x}_{bits}", division + "f4", bits, **{GENERAL[bits][3]: DATA})
            scenario.set("FPCW", value)
            scenario.write(DATA + 0x20, struct.pack("<I", 3))
            scenario.run()
    return scenarios


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    scenarios = [{"name": s.name, "bits": s.bits, "steps": s.steps} for s in make_scenarios() if s.steps[-1].get("result")]
    data = json.dumps(scenarios, separators=(",", ":")).encode()
    args.output.write_bytes(gzip.compress(data, mtime=0))


if __name__ == "__main__":
    main()
