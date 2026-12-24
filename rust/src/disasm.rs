//! The disassembler for x86 code.
use zydis::{
    BranchType, Decoder, Formatter, InstructionAttributes, InstructionCategory, InstructionEncoding, MachineMode, Mnemonic,
    OutputBuffer, Register, VisibleOperands,
    ffi::{DecodedOperand, DecodedOperandKind},
};

use crate::{errors::Result, winenv::arch::ARCH_AMD64};

const TEXT_SIZE: usize = 256;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operand {
    Reg(Register),
    /// A value, or the target of a relative branch.
    Imm(u64),
    /// The displacement of an address without a register is the address.
    Mem {
        segment: Register,
        base: Register,
        index: Register,
        scale: u8,
        disp: i64,
    },
    /// The segment and the offset of a far branch.
    Far(u16, u32),
}

/// An instruction with its text.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instruction {
    pub address: u64,
    pub size: usize,
    /// The name of the instruction, with its prefixes.
    pub mnemonic: String,
    pub op_str: String,
}

/// An instruction without its text.
#[derive(Clone, Debug)]
pub struct DecodedInstruction {
    pub address: u64,
    pub size: usize,
    instruction: zydis::Instruction<VisibleOperands>,
}

impl DecodedInstruction {
    pub fn get_operands(&self) -> Vec<Operand> {
        self.instruction.operands().iter().filter_map(|operand| self.get_operand(operand)).collect()
    }

    fn get_operand(&self, operand: &DecodedOperand) -> Option<Operand> {
        match &operand.kind {
            DecodedOperandKind::Unused => None,
            DecodedOperandKind::Reg(register) => Some(Operand::Reg(*register)),
            DecodedOperandKind::Mem(memory) => Some(Operand::Mem {
                segment: memory.segment,
                base: memory.base,
                index: memory.index,
                scale: memory.scale,
                disp: memory.disp.displacement,
            }),
            DecodedOperandKind::Ptr(pointer) => Some(Operand::Far(pointer.segment, pointer.offset)),
            DecodedOperandKind::Imm(immediate) if immediate.is_relative => {
                let target = self.address.wrapping_add(self.size as u64).wrapping_add(immediate.value);
                let is_64bit = self.instruction.machine_mode == MachineMode::LONG_64;
                Some(Operand::Imm(if is_64bit { target } else { target & u64::from(u32::MAX) }))
            }
            DecodedOperandKind::Imm(immediate) => Some(Operand::Imm(immediate.value)),
        }
    }

    pub fn is_near_call(&self) -> bool {
        self.instruction.mnemonic == Mnemonic::CALL && !self.is_far()
    }

    pub fn is_near_jmp(&self) -> bool {
        self.instruction.mnemonic == Mnemonic::JMP && !self.is_far()
    }

    fn is_far(&self) -> bool {
        self.instruction.meta.branch_type == BranchType::FAR
    }

    pub fn is_nop(&self) -> bool {
        self.instruction.mnemonic == Mnemonic::NOP
    }

    pub fn has_rex(&self) -> bool {
        self.instruction.attributes.contains(InstructionAttributes::HAS_REX)
    }

    /// Get whether AVX, AVX-512 or another extension with their encodings adds the instruction.
    pub fn is_vex(&self) -> bool {
        matches!(self.instruction.encoding, InstructionEncoding::VEX | InstructionEncoding::EVEX)
    }

    /// Get whether the instruction ends a basic block.
    pub fn ends_block(&self) -> bool {
        self.instruction.mnemonic == Mnemonic::HLT
            || matches!(
                self.instruction.meta.category,
                InstructionCategory::CALL
                    | InstructionCategory::COND_BR
                    | InstructionCategory::INTERRUPT
                    | InstructionCategory::RET
                    | InstructionCategory::SYSCALL
                    | InstructionCategory::UNCOND_BR
            )
    }
}

/// A Zydis decoder and formatter for one architecture.
pub struct Disassembler {
    decoder: Decoder,
    formatter: Formatter,
}

impl Disassembler {
    pub fn new(arch: u32) -> Self {
        let decoder = if arch == ARCH_AMD64 { Decoder::new64() } else { Decoder::new32() };
        Self { decoder, formatter: Formatter::intel() }
    }

    /// Decode the instruction at the start of `data`.
    pub fn decode(&self, data: &[u8], address: u64) -> Option<DecodedInstruction> {
        let instruction: zydis::Instruction<VisibleOperands> = self.decoder.decode_first(data).ok()??;
        Some(DecodedInstruction { address, size: instruction.length.into(), instruction })
    }

    /// Disassemble the instruction at the start of `data`.
    pub fn disasm_one(&self, data: &[u8], address: u64) -> Option<Instruction> {
        self.format(&self.decode(data, address)?).ok()
    }

    /// Disassemble the instructions at the start of `data`, up to the first bytes that are not an instruction.
    pub fn disasm_all(&self, mut data: &[u8], mut address: u64) -> Vec<Instruction> {
        let mut instructions = Vec::new();
        while let Some(instruction) = self.disasm_one(data, address) {
            data = &data[instruction.size..];
            address = address.wrapping_add(instruction.size as u64);
            instructions.push(instruction);
        }
        instructions
    }

    fn format(&self, decoded: &DecodedInstruction) -> Result<Instruction> {
        let mut buffer = [0; TEXT_SIZE];
        let mut output = OutputBuffer::new(&mut buffer);
        let instruction = &decoded.instruction;
        self.formatter
            .format_ex(Some(decoded.address), instruction, &mut output, None)
            .map_err(|error| crate::errors::EmuError::Cpu(error.to_string()))?;
        let text = output.as_str().unwrap_or_default();
        let name = instruction.mnemonic.static_string().unwrap_or_default();
        let end = text.find(name).map_or(text.len(), |start| start + name.len());
        let (mnemonic, operands) = text.split_at(end);
        Ok(Instruction {
            address: decoded.address,
            size: decoded.size,
            mnemonic: mnemonic.to_owned(),
            op_str: operands.trim_start().to_owned(),
        })
    }
}
