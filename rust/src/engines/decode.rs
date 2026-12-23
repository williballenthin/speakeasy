//! A decoder for the few x86 instructions that the engine runs itself.
//!
//! SLEIGH describes these instructions with user operations or approximations, for example an `int3` as a call
//! through the interrupt descriptor table. The engine replaces their p-code with an exit, and runs them in Rust.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemInstruction {
    /// `int n` and `int3`: the interrupt number.
    Interrupt(u8),
    Into,
    Halt,
    /// `in`: the port, or `None` for DX, and the size in bytes.
    In(Option<u8>, u8),
    Out(Option<u8>, u8),
    Syscall,
    Sysenter,
    Cpuid,
    Undefined,
    Rdtsc,
    Rdtscp,
    ReadMsr,
    WriteMsr,
    /// `mov sreg, r/m16`: the segment register number.
    MoveToSegment(u8),
    PopSegment(u8),
    /// `lds`, `les`, `lss`, `lfs` and `lgs`.
    LoadFarPointer(u8),
    StoreGdt,
    StoreIdt,
    LoadGdt,
    LoadIdt,
    StoreLdt,
    StoreTask,
    StoreMachineStatus,
}

/// Instructions that can set the trap flag, or that divide.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchedInstruction {
    System(SystemInstruction),
    /// `popf` and `iret`.
    LoadsFlags,
    /// `div` and `idiv`: whether the division is signed, and the size of the operand in bytes.
    Divide { signed: bool, size: u8 },
}

/// The prefixes, the opcode and the operands of an instruction.
#[derive(Clone, Copy, Debug, Default)]
pub struct Decoded {
    pub is_64bit: bool,
    pub operand_size: u8,
    pub address_size: u8,
    pub rex: u8,
    /// The segment override: 0 to 5 for ES, CS, SS, DS, FS and GS.
    pub segment: Option<u8>,
    pub repeat: Option<u8>,
    /// The offset of the ModRM byte, if there is one.
    pub modrm_offset: usize,
    pub modrm: u8,
    /// Whether the instruction is `ins` or `outs`.
    pub is_string: bool,
}

/// The base registers, the index register, the scale and the displacement of a memory operand.
#[derive(Clone, Copy, Debug, Default)]
pub struct MemoryOperand {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub displacement: i64,
    pub rip_relative: bool,
}

impl Decoded {
    pub fn is_memory(&self) -> bool {
        self.modrm >> 6 != 3
    }

    pub fn reg(&self) -> u8 {
        self.modrm >> 3 & 7
    }

    pub fn rm(&self) -> u8 {
        self.modrm & 7 | (self.rex & 1) << 3
    }

    /// Get the memory operand of the ModRM byte. `bytes` is the instruction.
    pub fn memory_operand(&self, bytes: &[u8]) -> MemoryOperand {
        let (mode, rm) = (self.modrm >> 6, self.modrm & 7);
        let mut at = self.modrm_offset + 1;
        let mut operand = MemoryOperand { scale: 1, ..Default::default() };
        let byte = |i: usize| bytes.get(i).copied().unwrap_or(0);
        let dword = |i: usize| i32::from_le_bytes(std::array::from_fn(|k| byte(i + k))) as i64;
        if self.address_size == 2 {
            const PAIRS: [(Option<u8>, Option<u8>); 8] = [
                (Some(3), Some(6)),
                (Some(3), Some(7)),
                (Some(5), Some(6)),
                (Some(5), Some(7)),
                (Some(6), None),
                (Some(7), None),
                (Some(5), None),
                (Some(3), None),
            ];
            (operand.base, operand.index) = PAIRS[rm as usize];
            let word = |i: usize| i16::from_le_bytes([byte(i), byte(i + 1)]) as i64;
            match mode {
                0 if rm == 6 => (operand.base, operand.displacement) = (None, word(at)),
                1 => operand.displacement = byte(at) as i8 as i64,
                2 => operand.displacement = word(at),
                _ => {}
            }
            return operand;
        }
        operand.base = Some(self.rm());
        if rm == 4 {
            let sib = byte(at);
            at += 1;
            operand.scale = 1 << (sib >> 6);
            let index = sib >> 3 & 7 | (self.rex & 2) << 2;
            operand.index = (index != 4).then_some(index);
            operand.base = Some(sib & 7 | (self.rex & 1) << 3);
            if sib & 7 == 5 && mode == 0 {
                operand.base = None;
                operand.displacement = dword(at);
            }
        } else if rm == 5 && mode == 0 {
            operand.base = None;
            operand.rip_relative = self.is_64bit;
            operand.displacement = dword(at);
        }
        match mode {
            1 => operand.displacement = byte(at) as i8 as i64,
            2 => operand.displacement = dword(at),
            _ => {}
        }
        operand
    }
}

/// Decode the instruction at the start of `bytes`, if the engine must patch or run it.
pub fn decode(bytes: &[u8], is_64bit: bool) -> Option<(PatchedInstruction, Decoded)> {
    use PatchedInstruction::*;
    use SystemInstruction::*;

    let mut decoded = Decoded {
        is_64bit,
        operand_size: 4,
        address_size: if is_64bit { 8 } else { 4 },
        ..Default::default()
    };
    let mut at = 0;
    loop {
        match *bytes.get(at)? {
            0x66 => decoded.operand_size = 2,
            0x67 => decoded.address_size = if is_64bit { 4 } else { 2 },
            0x26 => decoded.segment = Some(0),
            0x2e => decoded.segment = Some(1),
            0x36 => decoded.segment = Some(2),
            0x3e => decoded.segment = Some(3),
            0x64 => decoded.segment = Some(4),
            0x65 => decoded.segment = Some(5),
            0xf0 => {}
            prefix @ (0xf2 | 0xf3) => decoded.repeat = Some(prefix),
            _ => break,
        }
        at += 1;
    }
    if is_64bit && bytes.get(at)? & 0xf0 == 0x40 {
        decoded.rex = bytes[at];
        if decoded.rex & 8 != 0 {
            decoded.operand_size = 8;
        }
        at += 1;
    }
    let opcode = *bytes.get(at)?;
    at += 1;
    let next = bytes.get(at).copied();
    let with_modrm = |decoded: &mut Decoded, at: usize| -> Option<()> {
        decoded.modrm_offset = at;
        decoded.modrm = *bytes.get(at)?;
        Some(())
    };
    let io_size = |opcode: u8, decoded: &Decoded| if opcode & 1 == 0 { 1 } else { decoded.operand_size.min(4) };
    let instruction = match opcode {
        0xcc => System(Interrupt(3)),
        0xcd => System(Interrupt(next?)),
        0xf1 => System(Undefined),
        0xce if !is_64bit => System(Into),
        0xf4 => System(Halt),
        0xe4 | 0xe5 => System(In(Some(next?), io_size(opcode, &decoded))),
        0xe6 | 0xe7 => System(Out(Some(next?), io_size(opcode, &decoded))),
        0xec | 0xed => System(In(None, io_size(opcode, &decoded))),
        0xee | 0xef => System(Out(None, io_size(opcode, &decoded))),
        0x6c | 0x6d => {
            decoded.is_string = true;
            System(In(None, io_size(opcode, &decoded)))
        }
        0x6e | 0x6f => {
            decoded.is_string = true;
            System(Out(None, io_size(opcode, &decoded)))
        }
        0x9d | 0xcf => LoadsFlags,
        0x07 if !is_64bit => System(PopSegment(0)),
        0x17 if !is_64bit => System(PopSegment(2)),
        0x1f if !is_64bit => System(PopSegment(3)),
        0x8e => {
            with_modrm(&mut decoded, at)?;
            System(MoveToSegment(decoded.reg()))
        }
        0xc4 | 0xc5 if !is_64bit && next? >> 6 != 3 => {
            with_modrm(&mut decoded, at)?;
            System(LoadFarPointer(if opcode == 0xc4 { 0 } else { 3 }))
        }
        0xf6 | 0xf7 => {
            with_modrm(&mut decoded, at)?;
            let size = if opcode == 0xf6 { 1 } else { decoded.operand_size };
            match decoded.reg() {
                6 => Divide { signed: false, size },
                7 => Divide { signed: true, size },
                _ => return None,
            }
        }
        0x0f => {
            let opcode = next?;
            at += 1;
            match opcode {
                0x05 => System(Syscall),
                0x34 => System(Sysenter),
                0xa2 => System(Cpuid),
                0x0b => System(Undefined),
                0x31 => System(Rdtsc),
                0x33 => System(Undefined),
                0x32 => System(ReadMsr),
                0x30 => System(WriteMsr),
                0xa1 => System(PopSegment(4)),
                0xa9 => System(PopSegment(5)),
                0xb2 | 0xb4 | 0xb5 => {
                    with_modrm(&mut decoded, at)?;
                    System(LoadFarPointer(match opcode {
                        0xb2 => 2,
                        0xb4 => 4,
                        _ => 5,
                    }))
                }
                0x00 => {
                    with_modrm(&mut decoded, at)?;
                    match decoded.reg() {
                        0 => System(StoreLdt),
                        1 => System(StoreTask),
                        _ => return None,
                    }
                }
                0x01 => {
                    with_modrm(&mut decoded, at)?;
                    match (decoded.reg(), decoded.is_memory()) {
                        _ if decoded.modrm == 0xf9 => System(Rdtscp),
                        (0, true) => System(StoreGdt),
                        (1, true) => System(StoreIdt),
                        (2, true) => System(LoadGdt),
                        (3, true) => System(LoadIdt),
                        (4, _) => System(StoreMachineStatus),
                        _ => return None,
                    }
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    Some((instruction, decoded))
}

/// Whether the instruction at the start of `bytes` is a string instruction with a repeat prefix. The value tells
/// whether it has an address size prefix.
pub fn is_repeated_string_instruction(bytes: &[u8], is_64bit: bool) -> Option<bool> {
    let mut is_repeated = false;
    let mut has_address_prefix = false;
    for byte in bytes {
        match byte {
            0x26 | 0x2e | 0x36 | 0x3e | 0x64 | 0x65 | 0x66 | 0xf0 => {}
            0x67 => has_address_prefix = true,
            0xf2 | 0xf3 => is_repeated = true,
            0x40..=0x4f if is_64bit => {}
            0xa4..=0xa7 | 0xaa..=0xaf => return is_repeated.then_some(has_address_prefix),
            _ => return None,
        }
    }
    None
}
