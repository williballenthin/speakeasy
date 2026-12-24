//! A decoder for the prefixes, the opcode and the operands of x86 instructions.
//!
//! The SLEIGH specification decodes the instructions for the lifter. The engine needs this decoder for the instructions
//! that it runs itself or whose p-code it replaces, and for the length of an instruction that is not in memory
//! completely.

/// The largest number of bytes of an instruction.
pub const MAX_LENGTH: usize = 15;

/// Why bytes are not an instruction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeError {
    /// The instruction needs more bytes than there are.
    Truncated,
    /// The instruction has more than `MAX_LENGTH` bytes.
    TooLong,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum OpcodeMap {
    #[default]
    OneByte,
    /// The opcodes after 0x0F.
    TwoByte,
    /// The opcodes after 0x0F 0x38.
    Map38,
    /// The opcodes after 0x0F 0x3A.
    Map3A,
}

/// A memory operand.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemoryOperand {
    pub base: Option<u8>,
    pub index: Option<u8>,
    pub scale: u8,
    pub displacement: i64,
    pub rip_relative: bool,
}

/// The numbers of the segment registers.
pub const ES: u8 = 0;
pub const CS: u8 = 1;
pub const SS: u8 = 2;
pub const DS: u8 = 3;
pub const FS: u8 = 4;
pub const GS: u8 = 5;

/// The fields of a VEX prefix that are not in `Decoded` already.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Vex {
    pub register: u8,
    pub is_256bit: bool,
}

/// The parts of an instruction.
#[derive(Clone, Copy, Debug, Default)]
pub struct Decoded {
    pub is_64bit: bool,
    pub length: usize,
    /// The number of bytes before the opcode, with the REX prefix.
    pub prefix_count: usize,
    pub map: OpcodeMap,
    pub opcode: u8,
    pub operand_size: u8,
    pub address_size: u8,
    pub rex: u8,
    pub vex: Option<Vex>,
    /// The segment override.
    pub segment: Option<u8>,
    /// The last repeat prefix, 0xF2 or 0xF3.
    pub repeat: Option<u8>,
    pub has_operand_prefix: bool,
    pub has_lock: bool,
    pub modrm: Option<u8>,
    pub memory: Option<MemoryOperand>,
    /// The position of the SIB byte.
    pub sib_at: Option<usize>,
    pub immediate: i64,
    /// The selector of a far pointer, or the nesting level of `enter`.
    pub second_immediate: u16,
}

struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Reader<'_> {
    fn byte(&mut self) -> Result<u8, DecodeError> {
        if self.at >= MAX_LENGTH {
            return Err(DecodeError::TooLong);
        }
        let byte = *self.bytes.get(self.at).ok_or(DecodeError::Truncated)?;
        self.at += 1;
        Ok(byte)
    }

    /// Read a little-endian value of `size` bytes, and extend its sign.
    fn signed(&mut self, size: u8) -> Result<i64, DecodeError> {
        let mut value = 0;
        for i in 0..size {
            value |= (self.byte()? as u64) << (8 * i);
        }
        let shift = 64 - 8 * size as u32;
        Ok(if size == 0 { 0 } else { ((value << shift) as i64) >> shift })
    }
}

fn has_modrm(map: OpcodeMap, opcode: u8, is_64bit: bool) -> bool {
    match map {
        OpcodeMap::OneByte => match opcode {
            0x00..=0x3f => opcode & 7 < 4,
            0x62
            | 0x63
            | 0x69
            | 0x6b
            | 0x80..=0x8f
            | 0xc0
            | 0xc1
            | 0xc6
            | 0xc7
            | 0xd0..=0xd3
            | 0xd8..=0xdf => true,
            0xc4 | 0xc5 => !is_64bit,
            0xf6 | 0xf7 | 0xfe | 0xff => true,
            _ => false,
        },
        OpcodeMap::TwoByte => !matches!(
            opcode,
            0x04..=0x0c | 0x0e | 0x30..=0x37 | 0x77 | 0x80..=0x8f | 0xa0..=0xa2 | 0xa8..=0xaa | 0xc8..=0xcf
        ),
        OpcodeMap::Map38 | OpcodeMap::Map3A => true,
    }
}

impl Decoded {
    pub fn is_memory(&self) -> bool {
        self.memory.is_some()
    }

    /// The segment of the memory operand: the override, or the segment that belongs to the base register.
    pub fn data_segment(&self) -> u8 {
        let default = match self.memory {
            Some(MemoryOperand { base: Some(4 | 5), .. }) => SS,
            _ => DS,
        };
        self.segment.unwrap_or(default)
    }

    /// The register field of the ModRM byte, without the REX prefix.
    pub fn reg(&self) -> u8 {
        self.modrm.unwrap_or(0) >> 3 & 7
    }

    /// The register operand of the ModRM byte.
    pub fn reg_index(&self) -> u8 {
        self.reg() | (self.rex & 4) << 1
    }

    /// The register that the ModRM byte selects in place of a memory operand.
    pub fn rm(&self) -> u8 {
        self.modrm.unwrap_or(0) & 7 | (self.rex & 1) << 3
    }

    /// The register in the low bits of the opcode.
    pub fn opcode_register(&self) -> u8 {
        self.opcode & 7 | (self.rex & 1) << 3
    }

    /// Whether the instruction is a branch with a distance.
    pub fn is_relative_branch(&self) -> bool {
        match self.map {
            OpcodeMap::OneByte => {
                matches!(self.opcode, 0x70..=0x7f | 0xe0..=0xe3 | 0xe8 | 0xe9 | 0xeb)
            }
            OpcodeMap::TwoByte => matches!(self.opcode, 0x80..=0x8f),
            _ => false,
        }
    }

    /// Whether the instruction is a branch that keeps the code segment.
    fn is_near_branch(&self) -> bool {
        self.is_relative_branch()
            || self.map == OpcodeMap::OneByte
                && (matches!(self.opcode, 0xc2 | 0xc3) || self.opcode == 0xff && matches!(self.reg(), 2 | 4))
    }

    /// Whether a LOCK prefix is allowed: the instruction must change a memory operand.
    pub fn can_have_lock(&self) -> bool {
        let reg = self.reg();
        self.is_memory()
            && match self.map {
                OpcodeMap::OneByte => match self.opcode {
                    0x00..=0x37 => self.opcode & 7 < 2,
                    0x80..=0x83 => reg != 7,
                    0x86 | 0x87 => true,
                    0xf6 | 0xf7 => matches!(reg, 2 | 3),
                    0xfe | 0xff => reg < 2,
                    _ => false,
                },
                OpcodeMap::TwoByte => match self.opcode {
                    0xab | 0xb3 | 0xbb | 0xb0 | 0xb1 | 0xc0 | 0xc1 => true,
                    0xba => reg > 4,
                    0xc7 => reg == 1,
                    _ => false,
                },
                _ => false,
            }
    }

    /// Whether the instruction reads and writes its memory operand. The processor reports a fault as a write.
    pub fn is_read_modify_write(&self) -> bool {
        let is_shift = match self.map {
            OpcodeMap::OneByte => matches!(self.opcode, 0xc0 | 0xc1 | 0xd0..=0xd3),
            OpcodeMap::TwoByte => matches!(self.opcode, 0xa4 | 0xa5 | 0xac | 0xad),
            _ => false,
        };
        self.can_have_lock() || is_shift && self.vex.is_none() && self.is_memory()
    }

    /// Whether the instruction is `ins` or `outs`.
    pub fn is_port_string(&self) -> bool {
        self.map == OpcodeMap::OneByte && matches!(self.opcode, 0x6c..=0x6f)
    }

    /// Whether the instruction is a string instruction with a repeat prefix.
    pub fn is_repeated_string(&self) -> bool {
        self.repeat.is_some()
            && self.map == OpcodeMap::OneByte
            && matches!(self.opcode, 0x6c..=0x6f | 0xa4..=0xa7 | 0xaa..=0xaf)
    }

    /// The size of a stack operand. In 64-bit code, it is 8 bytes unless there is an operand size prefix.
    pub fn stack_size(&self) -> u8 {
        match (self.is_64bit, self.operand_size) {
            (_, 2) => 2,
            (true, _) => 8,
            (false, _) => 4,
        }
    }

    fn immediate_sizes(&self) -> (u8, u8) {
        let word_or_dword = self.operand_size.min(4);
        match self.map {
            OpcodeMap::OneByte => match self.opcode {
                0x00..=0x3f => match self.opcode & 7 {
                    4 => (1, 0),
                    5 => (word_or_dword, 0),
                    _ => (0, 0),
                },
                0x68 | 0x69 | 0x81 | 0xa9 | 0xc7 | 0xe8 | 0xe9 => (word_or_dword, 0),
                0x6a | 0x6b | 0x70..=0x7f | 0x80 | 0x82 | 0x83 | 0xa8 | 0xb0..=0xb7 | 0xc0 | 0xc1 | 0xc6 => {
                    (1, 0)
                }
                0xcd | 0xd4 | 0xd5 | 0xe0..=0xe7 | 0xeb => (1, 0),
                0x9a | 0xea => (word_or_dword, 2),
                0xa0..=0xa3 => (self.address_size, 0),
                0xb8..=0xbf => (self.operand_size, 0),
                0xc2 | 0xca => (2, 0),
                0xc8 => (2, 1),
                0xf6 if self.reg() < 2 => (1, 0),
                0xf7 if self.reg() < 2 => (word_or_dword, 0),
                _ => (0, 0),
            },
            OpcodeMap::TwoByte => match self.opcode {
                0x0f | 0x70..=0x73 | 0xa4 | 0xac | 0xba | 0xc2 | 0xc4..=0xc6 => (1, 0),
                0x80..=0x8f => (word_or_dword, 0),
                _ => (0, 0),
            },
            OpcodeMap::Map38 => (0, 0),
            OpcodeMap::Map3A => (1, 0),
        }
    }

    fn read_memory_operand(&mut self, reader: &mut Reader, modrm: u8) -> Result<(), DecodeError> {
        let (mode, rm) = (modrm >> 6, modrm & 7);
        if mode == 3 {
            return Ok(());
        }
        let mut operand = MemoryOperand { scale: 1, ..Default::default() };
        let displacement_size = if self.address_size == 2 {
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
            match mode {
                0 if rm == 6 => {
                    operand.base = None;
                    2
                }
                mode => mode,
            }
        } else {
            operand.base = Some(rm | (self.rex & 1) << 3);
            let mut low = rm;
            if rm == 4 {
                self.sib_at = Some(reader.at);
                let sib = reader.byte()?;
                operand.scale = 1 << (sib >> 6);
                let index = sib >> 3 & 7 | (self.rex & 2) << 2;
                operand.index = (index != 4).then_some(index);
                operand.base = Some(sib & 7 | (self.rex & 1) << 3);
                low = sib & 7;
            }
            match mode {
                0 if low == 5 => {
                    operand.base = None;
                    operand.rip_relative = self.is_64bit && rm == 5;
                    4
                }
                1 => 1,
                2 => 4,
                _ => 0,
            }
        };
        operand.displacement = reader.signed(displacement_size)?;
        self.memory = Some(operand);
        Ok(())
    }

    fn read_vex(&mut self, reader: &mut Reader, first: u8) -> Result<(), DecodeError> {
        let mut byte = reader.byte()?;
        let mut rex = 0x40 | if byte & 0x80 == 0 { 4 } else { 0 };
        self.map = OpcodeMap::TwoByte;
        if first == 0xc4 {
            rex |= if byte & 0x40 == 0 { 2 } else { 0 } | if byte & 0x20 == 0 { 1 } else { 0 };
            self.map = match byte & 0x1f {
                2 => OpcodeMap::Map38,
                3 => OpcodeMap::Map3A,
                _ => OpcodeMap::TwoByte,
            };
            byte = reader.byte()?;
            if byte & 0x80 != 0 {
                rex |= 8;
            }
        }
        self.rex = if self.is_64bit { rex } else { 0x40 | rex & 8 };
        self.operand_size = if rex & 8 != 0 && self.is_64bit { 8 } else { 4 };
        match byte & 3 {
            1 => self.has_operand_prefix = true,
            2 => self.repeat = Some(0xf3),
            3 => self.repeat = Some(0xf2),
            _ => {}
        }
        let register = !byte >> 3 & if self.is_64bit { 15 } else { 7 };
        self.vex = Some(Vex { register, is_256bit: byte & 4 != 0 });
        self.opcode = reader.byte()?;
        Ok(())
    }
}

/// Decode the instruction at the start of `bytes`. This does not check if the processor knows the opcode.
pub fn decode(bytes: &[u8], is_64bit: bool) -> Result<Decoded, DecodeError> {
    let mut decoded = Decoded {
        is_64bit,
        operand_size: 4,
        address_size: if is_64bit { 8 } else { 4 },
        ..Default::default()
    };
    let mut reader = Reader { bytes, at: 0 };
    let mut opcode = loop {
        let byte = reader.byte()?;
        match byte {
            0x66 => decoded.has_operand_prefix = true,
            0x67 => decoded.address_size = if is_64bit { 4 } else { 2 },
            0x26 | 0x2e | 0x36 | 0x3e if is_64bit => {}
            0x26 => decoded.segment = Some(ES),
            0x2e => decoded.segment = Some(CS),
            0x36 => decoded.segment = Some(SS),
            0x3e => decoded.segment = Some(DS),
            0x64 => decoded.segment = Some(FS),
            0x65 => decoded.segment = Some(GS),
            0xf0 => decoded.has_lock = true,
            0xf2 | 0xf3 => decoded.repeat = Some(byte),
            0x40..=0x4f if is_64bit => {
                decoded.rex = byte;
                continue;
            }
            _ => break byte,
        }
        // A REX prefix counts only directly before the opcode.
        decoded.rex = 0;
    };
    decoded.prefix_count = reader.at - 1;
    decoded.operand_size = match (decoded.rex & 8 != 0, decoded.has_operand_prefix) {
        (true, _) => 8,
        (false, true) => 2,
        (false, false) => 4,
    };
    let is_vex = matches!(opcode, 0xc4 | 0xc5)
        && (is_64bit || bytes.get(reader.at).is_some_and(|modrm| modrm >> 6 == 3));
    if is_vex {
        decoded.read_vex(&mut reader, opcode)?;
        opcode = decoded.opcode;
    } else if opcode == 0x0f {
        opcode = reader.byte()?;
        decoded.map = match opcode {
            0x38 => OpcodeMap::Map38,
            0x3a => OpcodeMap::Map3A,
            _ => OpcodeMap::TwoByte,
        };
        if decoded.map != OpcodeMap::TwoByte {
            opcode = reader.byte()?;
        }
    }
    decoded.opcode = opcode;
    if has_modrm(decoded.map, opcode, is_64bit) {
        let modrm = reader.byte()?;
        decoded.modrm = Some(modrm);
        // Moves from and to control registers and debug registers have only register operands.
        if !(decoded.map == OpcodeMap::TwoByte && matches!(opcode, 0x20..=0x23)) {
            decoded.read_memory_operand(&mut reader, modrm)?;
        }
    }
    if decoded.is_64bit && decoded.is_near_branch() {
        // The processor ignores the operand size prefix.
        decoded.has_operand_prefix = false;
        decoded.operand_size = decoded.operand_size.max(4);
    }
    let (first, second) = decoded.immediate_sizes();
    decoded.immediate = reader.signed(first)?;
    if decoded.map == OpcodeMap::TwoByte && opcode == 0xc2 {
        // The processor ignores the other bits of the predicate of a comparison.
        decoded.immediate &= if decoded.vex.is_some() { 0x1f } else { 7 };
    }
    decoded.second_immediate = reader.signed(second)? as u16;
    decoded.length = reader.at;
    Ok(decoded)
}
