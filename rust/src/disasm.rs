//! The disassembler for x86 code.
use capstone::{
    Capstone, Insn, RegId,
    arch::{self, BuildsCapstone, DetailsArchInsn, x86::X86OperandType},
};

use crate::{
    errors::{EmuError, Result},
    winenv::arch::ARCH_AMD64,
};

const MAX_INSTRUCTION_SIZE: usize = 15;

/// A register of an operand, with the number that Capstone gives it. The number of no register is 0.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct Reg(pub u16);

impl Reg {
    pub fn is_none(self) -> bool {
        self.0 == 0
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Operand {
    Reg(Reg),
    Imm(i64),
    Mem { segment: Reg, base: Reg, index: Reg, scale: i32, disp: i64 },
}

/// An instruction with its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub address: u64,
    pub size: usize,
    pub mnemonic: String,
    pub op_str: String,
}

/// The parts of an instruction that its text does not have.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InstructionDetail {
    pub operands: Vec<Operand>,
    pub opcode: [u8; 4],
    /// The REX prefix, or 0.
    pub rex: u8,
}

/// A Capstone engine for one architecture.
///
/// Capstone 5.0.6 does not decode `movsxd` without REX.W, so `disasm_one` and `disasm_all` decode it on their own.
/// `disasm_detail` does not decode it.
pub struct Disassembler {
    arch: u32,
    engine: Capstone,
    detail_engine: Capstone,
}

impl Disassembler {
    pub fn new(arch: u32) -> Result<Self> {
        let build = |has_detail| {
            let mode =
                if arch == ARCH_AMD64 { arch::x86::ArchMode::Mode64 } else { arch::x86::ArchMode::Mode32 };
            let engine = Capstone::new().x86().mode(mode).detail(has_detail).build();
            engine.map_err(|error| EmuError::Cpu(error.to_string()))
        };
        Ok(Self { arch, engine: build(false)?, detail_engine: build(true)? })
    }

    /// Decode the instructions at the start of `data`, up to the first bytes that are not an instruction.
    pub fn disasm_all(&self, mut data: &[u8], mut address: u64) -> Vec<Instruction> {
        let mut instructions = Vec::new();
        while let Some(instruction) = self.disasm_one(data, address) {
            data = &data[instruction.size..];
            address = address.wrapping_add(instruction.size as u64);
            instructions.push(instruction);
        }
        instructions
    }

    /// Decode the instruction at the start of `data`.
    pub fn disasm_one(&self, data: &[u8], address: u64) -> Option<Instruction> {
        let instructions = self.engine.disasm_count(data, address, 1).ok()?;
        instructions.first().map(make_instruction).or_else(|| self.disasm_short_movsxd(data, address))
    }

    /// Decode a `movsxd` without REX.W, which has a 32-bit or 16-bit destination.
    ///
    /// The method decodes the same instruction with REX.W, and changes the name of the destination.
    fn disasm_short_movsxd(&self, data: &[u8], address: u64) -> Option<Instruction> {
        if self.arch != ARCH_AMD64 {
            return None;
        }
        let opcode = data.iter().take(MAX_INSTRUCTION_SIZE).position(|byte| *byte == 0x63)?;
        let prefixes = &data[..opcode];
        let is_known = |byte: &u8| matches!(byte, 0x26 | 0x2E | 0x36 | 0x3E | 0x40..=0x4F | 0x64..=0x66 | 0xF0 | 0xF2 | 0xF3);
        let rex = prefixes.last().copied().filter(|byte| (0x40..=0x4F).contains(byte)).unwrap_or(0x40);
        // The last of these prefixes has an effect, and `movsxd` does not accept LOCK.
        let has_lock = prefixes.iter().rfind(|byte| matches!(byte, 0xF0 | 0xF2 | 0xF3)) == Some(&0xF0);
        if !prefixes.iter().all(is_known) || has_lock || rex & 8 != 0 {
            return None;
        }
        let segment = prefixes.iter().rfind(|byte| matches!(byte, 0x26 | 0x2E | 0x36 | 0x3E | 0x64 | 0x65));
        let mut code: Vec<u8> = segment.copied().into_iter().chain([rex | 8]).collect();
        let prefix_size = code.len();
        code.extend(&data[opcode..data.len().min(opcode + MAX_INSTRUCTION_SIZE - prefix_size)]);

        let mut instruction = make_instruction(self.engine.disasm_count(&code, address, 1).ok()?.first()?);
        instruction.size = instruction.size - prefix_size + opcode;
        if instruction.size > MAX_INSTRUCTION_SIZE {
            return None;
        }
        let (destination, source) = instruction.op_str.split_once(',')?;
        let name = destination.strip_prefix('r')?;
        let destination = match (name.starts_with(|c: char| c.is_ascii_digit()), prefixes.contains(&0x66)) {
            (true, true) => format!("r{name}w"),
            (true, false) => format!("r{name}d"),
            (false, true) => name.to_owned(),
            (false, false) => format!("e{name}"),
        };
        instruction.op_str = format!("{destination},{source}");
        Some(instruction)
    }

    /// Decode the instruction at the start of `data`, with its operands and prefixes.
    pub fn disasm_detail(&self, data: &[u8], address: u64) -> Option<(Instruction, InstructionDetail)> {
        let instructions = self.detail_engine.disasm_count(data, address, 1).ok()?;
        let instruction = instructions.first()?;
        let detail = self.detail_engine.insn_detail(instruction).ok()?;
        let detail = detail.arch_detail();
        let detail = detail.x86()?;
        let operands = detail.operands().map(|operand| match operand.op_type {
            X86OperandType::Reg(reg) => Operand::Reg(Reg(reg.0)),
            X86OperandType::Imm(value) => Operand::Imm(value),
            X86OperandType::Mem(memory) => Operand::Mem {
                segment: Reg(memory.segment().0),
                base: Reg(memory.base().0),
                index: Reg(memory.index().0),
                scale: memory.scale(),
                disp: memory.disp(),
            },
            X86OperandType::Invalid => Operand::Reg(Reg::default()),
        });
        let detail =
            InstructionDetail { operands: operands.collect(), opcode: *detail.opcode(), rex: detail.rex() };
        Some((make_instruction(instruction), detail))
    }

    /// Get the name of a register, for example `eax`.
    pub fn get_reg_name(&self, reg: Reg) -> Option<String> {
        self.engine.reg_name(RegId(reg.0))
    }
}

fn make_instruction(instruction: &Insn) -> Instruction {
    Instruction {
        address: instruction.address(),
        size: instruction.len(),
        mnemonic: instruction.mnemonic().unwrap_or_default().to_owned(),
        op_str: instruction.op_str().unwrap_or_default().to_owned(),
    }
}
