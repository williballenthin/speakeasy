//! Changes to the p-code that the SLEIGH specification gives for an instruction.
//!
//! The lifter calls `Patcher::patch` for each instruction. The specification is exact for most instructions. The
//! patcher replaces the p-code of the others: it writes p-code that computes the operands, and does the operation with
//! p-code, with a helper of `x86`, or with the x87 unit. The instructions that need the operating environment become
//! exits, see `system`.
use std::{cell::Cell, rc::Rc};

use anyhow::Result;
use icicle_cpu::{Cpu, ExceptionCode, ValueSource};
use pcode::{Block, HookId, Op, PcodeOpId, RAM_SPACE, Value, VarNode};

use super::{
    decode::{self, CS, DecodeError, Decoded, OpcodeMap},
    emit::{Emitter, Operand, RAX, RCX, RDX, Registers},
    integer::{self, IntegerInstruction},
    string_compare::{
        HAS_LENGTHS, HAS_WIDE_LENGTHS, SELECTS_FLAGS, SELECTS_MASK, StringCompare, compute_string_compare,
        decode_string_compare,
    },
    system::{self, SystemInstruction},
    vector::{self, FloatCompare, Inputs, Place, VectorInstruction},
    x87::{self, MemoryKind, MemoryUse, X87},
};

/// The exception code of the exit for an instruction that the engine runs.
pub const SYSTEM_INSTRUCTION: u32 = ExceptionCode::Environment as u32;

const NOP: u8 = 0x90;
/// A prefix that changes nothing. In 32-bit code, a segment override after it replaces it.
const IGNORED_PREFIX: u8 = 0x2E;

/// Who gives the p-code of an instruction.
#[derive(Clone, Copy, Debug)]
enum Source {
    /// The SLEIGH specification, and `Patcher::patch` completes it.
    Specification,
    /// The engine runs the instruction, see `system`.
    System,
    /// The instruction changes nothing.
    Nothing,
    X87,
    Integer(IntegerInstruction),
    Vector(VectorInstruction),
    FloatCompare(FloatCompare),
    VectorTest,
    StringCompare(StringCompare),
    /// A move or a bitwise operation with a VEX prefix.
    VexMove,
}

impl Source {
    fn from_decoded(decoded: &Decoded) -> Self {
        if SystemInstruction::from_decoded(decoded).is_some() {
            Self::System
        } else if system::is_ignored(decoded) {
            Self::Nothing
        } else if decoded.map == OpcodeMap::OneByte && matches!(decoded.opcode, 0xD8..=0xDF) {
            Self::X87
        } else if let Some(instruction) = IntegerInstruction::from_decoded(decoded) {
            Self::Integer(instruction)
        } else if let Some(instruction) = vector::decode_vector(decoded) {
            Self::Vector(instruction)
        } else if let Some(instruction) = vector::decode_compare(decoded) {
            Self::FloatCompare(instruction)
        } else if vector::is_test(decoded) {
            Self::VectorTest
        } else if let Some(instruction) = decode_string_compare(decoded) {
            Self::StringCompare(instruction)
        } else if decoded.vex.is_some() && decoded.map == OpcodeMap::TwoByte {
            Self::VexMove
        } else {
            Self::Specification
        }
    }
}

/// The bytes of the instruction that the lifter works on.
pub struct Instruction {
    decoded: Result<Decoded, DecodeError>,
    source: Source,
}

impl Default for Instruction {
    fn default() -> Self {
        Self { decoded: Err(DecodeError::Truncated), source: Source::System }
    }
}

impl Instruction {
    pub fn new(bytes: &[u8], is_64bit: bool) -> Self {
        let decoded = decode::decode(bytes, is_64bit);
        let source = decoded.as_ref().map_or(Source::System, Source::from_decoded);
        Self { decoded, source }
    }

    /// Change the bytes to an instruction of the same length that the SLEIGH specification decodes. The
    /// specification does not know all combinations of prefixes that the processor allows. It has no part in the
    /// p-code of the other instructions, so that it gets a `nop` for them. An instruction that is too long also becomes
    /// a `nop`, and the exit that `Patcher::patch` adds stops at its first byte. It also does not get the bytes of the next
    /// instruction, because it decodes some pairs, for example `wait` and `fnstcw`, as one instruction.
    pub fn normalize(&self, bytes: &mut [u8]) {
        let decoded = match &self.decoded {
            Ok(decoded) => decoded,
            Err(DecodeError::TooLong) => {
                bytes.fill(NOP);
                return;
            }
            Err(DecodeError::Truncated) => return,
        };
        bytes[decoded.length..].fill(NOP);
        if !matches!(self.source, Source::Specification) {
            bytes[..decoded.length - 1].fill(IGNORED_PREFIX);
            bytes[decoded.length - 1] = NOP;
            return;
        }
        let uses_address_size = decoded.is_memory()
            || decoded.map == OpcodeMap::OneByte && matches!(decoded.opcode, 0xA0..=0xA3 | 0xE0..=0xE3);
        let default_address_size = if decoded.is_64bit { 8 } else { 4 };
        let mut prefixes = Vec::new();
        if let Some(segment) = decoded.segment {
            prefixes.push([0x26, IGNORED_PREFIX, 0x36, 0x3E, 0x64, 0x65][segment as usize]);
        }
        if uses_address_size && decoded.address_size != default_address_size {
            prefixes.push(0x67);
        }
        if decoded.vex.is_none() {
            if decoded.has_operand_prefix {
                prefixes.push(0x66);
            }
            if let Some(repeat) = decoded.repeat
                && decoded.map != OpcodeMap::OneByte
            {
                prefixes.push(repeat);
            }
            if decoded.rex != 0 {
                prefixes.push(decoded.rex);
            }
        }
        let count = decoded.prefix_count - prefixes.len();
        bytes[..count].fill(IGNORED_PREFIX);
        bytes[count..decoded.prefix_count].copy_from_slice(&prefixes);
        if integer::is_short_pointer_branch(decoded) && decoded.immediate == 0 {
            // The specification has no branch for a distance of zero, but this one goes to another address.
            bytes[decoded.length - 1] = 1;
        }
        if let Some(sib_at) = decoded.sib_at
            && integer::has_only_r12d(decoded)
        {
            // The specification ignores this register. `Emitter::complete_address` replaces R13D, which it gets here.
            bytes[sib_at] |= 1 << 3;
        }
    }
}

pub struct Patcher {
    /// The instruction that the lifter decoded last.
    instruction: Rc<Cell<Instruction>>,
    registers: Registers,
    x87: X87,
    x87_hook: HookId,
    vector_helper: PcodeOpId,
    compare_helper: PcodeOpId,
    decimal_helper: PcodeOpId,
    bit_helper: PcodeOpId,
    string_helper: PcodeOpId,
    /// The operation that adds the base of a segment to a 16-bit offset.
    segment_operation: Option<PcodeOpId>,
}

/// Compute a vector instruction. The first argument has the instruction, see `VectorInstruction::pack`, the second has
/// MXCSR, and the third has XMM0.
fn run_vector(cpu: &mut Cpu, output: VarNode, [destination, source]: [Value; 2]) {
    let packed = cpu.args[0] as u64;
    let instruction = VectorInstruction::unpack(packed).expect("the lifter decoded the instruction");
    let inputs = Inputs {
        destination: cpu.read(destination),
        source: cpu.read(source),
        immediate: vector::unpack_immediate(packed),
        mxcsr: cpu.args[1] as u32,
        mask: cpu.args[2],
    };
    cpu.write_var::<u128>(output, instruction.run(&inputs));
}

/// Compute the flags of `comiss` and the similar instructions, at their places in EFLAGS.
fn run_float_compare(cpu: &mut Cpu, output: VarNode, [a, b]: [Value; 2]) {
    let is_double = cpu.args[0] != 0;
    let flags = vector::compare_flags(cpu.args[1] as u32, is_double, cpu.read(a), cpu.read(b));
    cpu.write_var::<u8>(output, flags);
}

impl Patcher {
    pub fn new(cpu: &mut Cpu, x87: X87, is_64bit: bool, instruction: Rc<Cell<Instruction>>) -> Result<Self> {
        let registers = Registers::new(cpu, is_64bit)?;
        let x87_hook = cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
            let [modrm, opcode, ..] = cpu.args[0].to_le_bytes();
            x87.run(cpu, opcode, modrm);
        });
        let first = cpu.arch.sleigh.user_ops.len() as PcodeOpId;
        let [vector_helper, compare_helper, decimal_helper, bit_helper, string_helper] =
            [0, 1, 2, 3, 4].map(|i| first + i);
        cpu.set_helper(vector_helper, run_vector);
        cpu.set_helper(compare_helper, run_float_compare);
        cpu.set_helper(decimal_helper, integer::adjust_decimal);
        cpu.set_helper(bit_helper, integer::compute_bits);
        cpu.set_helper(string_helper, compute_string_compare);
        Ok(Self {
            instruction,
            registers,
            x87,
            x87_hook,
            vector_helper,
            compare_helper,
            decimal_helper,
            bit_helper,
            string_helper,
            segment_operation: cpu.arch.sleigh.get_userop("segment"),
        })
    }

    /// Change the p-code of an instruction.
    pub fn patch(&mut self, block: &mut Block) {
        let Some(marker) = block.instructions.first().copied() else { return };
        let Instruction { decoded, source } = self.instruction.take();
        if !matches!(source, Source::Specification) {
            block.clear();
            block.push(marker);
        }
        let Ok(decoded) = decoded else {
            block.push((Op::Exception, (SYSTEM_INSTRUCTION, 0_u64)));
            return;
        };
        let mut emitter =
            Emitter { block, registers: &self.registers, decoded, address: marker.inputs.first().as_u64() };
        match source {
            Source::Specification => {
                remove_repeated_loads(emitter.block);
                self.replace_segment_operation(&mut emitter);
                emitter.complete_address();
                emitter.complete_short_branch();
                emitter.complete_flags();
            }
            Source::System => emitter.block.push((Op::Exception, (SYSTEM_INSTRUCTION, 0_u64))),
            Source::Nothing => {}
            Source::X87 => self.emit_x87(&mut emitter),
            Source::Integer(_) if decoded.opcode == 0xD4 && decoded.immediate == 0 => {
                emitter.block.push((Op::Exception, (ExceptionCode::DivisionException as u32, 0_u64)));
            }
            Source::Integer(IntegerInstruction::Bits(operation)) => {
                emitter.emit_bits(operation, self.bit_helper)
            }
            Source::Integer(instruction) => emitter.emit_integer(instruction, self.decimal_helper),
            Source::Vector(instruction) => self.emit_vector(&mut emitter, &instruction),
            Source::FloatCompare(instruction) => self.emit_float_compare(&mut emitter, instruction),
            Source::VectorTest => emit_vector_test(&mut emitter),
            Source::StringCompare(instruction) => self.emit_string_compare(&mut emitter, instruction),
            Source::VexMove => self.emit_vex_move(&mut emitter),
        }
        if uses_mmx(&decoded) {
            let tags = if decoded.opcode == 0x77 { 0xFFFF } else { 0 };
            emitter.copy(self.x87.tags, Value::Const(tags, 2));
            let status =
                emitter.compute(2, Op::IntAnd, self.x87.status, Value::Const(!x87::TOP_MASK as u64, 2));
            emitter.copy(self.x87.status, status);
            self.fill_exponents(emitter.block);
        }
    }

    /// Set the sign and the exponent of the x87 registers whose low 64 bits an MMX instruction writes.
    fn fill_exponents(&self, block: &mut Block) {
        for register in &self.x87.registers {
            if block.instructions.iter().any(|op| op.output.id == register.id) {
                block.push((register.slice(8, 2), Op::Copy, Value::Const(0xFFFF, 2)));
            }
        }
    }

    /// Give the p-code of the address of an operand with a 16-bit offset.
    fn replace_segment_operation(&self, emitter: &mut Emitter) {
        let is_segment =
            |op: &pcode::Instruction| matches!(op.op, Op::PcodeOp(id) if Some(id) == self.segment_operation);
        if !emitter.block.instructions.iter().any(is_segment) {
            return;
        }
        for op in std::mem::take(&mut emitter.block.instructions) {
            if is_segment(&op) {
                let address = emitter.linear_address(op.inputs.second());
                emitter.zero_extend(op.output, address);
            } else {
                emitter.block.push(op);
            }
        }
    }

    fn emit_vector(&self, emitter: &mut Emitter, instruction: &VectorInstruction) {
        let decoded = emitter.decoded;
        let (destination, source) = if instruction.is_reversed {
            (decoded.rm(), decoded.reg_index())
        } else {
            (decoded.reg_index(), decoded.rm())
        };
        let get = |place: Place, index: u8, size: u8| match place {
            Place::Mmx => self.x87.registers[index as usize & 7].truncate(size),
            Place::Xmm => self.registers.xmm[index as usize].truncate(size),
            Place::General => self.registers.general[index as usize].truncate(size),
        };
        let is_store = instruction.is_reversed && decoded.is_memory();
        let source = if decoded.is_memory() && !is_store {
            let address = emitter.operand_address();
            emitter.read(Operand::Memory(address), instruction.source_size)
        } else {
            get(instruction.source, source, instruction.source_size)
        };
        let source = emitter.extend(source, 16);
        let (first, destination) = match decoded.vex {
            Some(vex) if instruction.is_immediate => (destination, vex.register),
            Some(vex) if vector::has_first_source(&decoded) => (vex.register, destination),
            _ => (destination, destination),
        };
        let old = if is_store || instruction.destination == Place::General {
            Value::Const(0, 16)
        } else {
            let old = get(
                instruction.destination,
                first,
                if instruction.destination == Place::Mmx { 8 } else { 16 },
            );
            emitter.extend(old, 16).into()
        };
        emitter.block.push((Op::Arg(0), Value::Const(VectorInstruction::pack(&decoded), 8)));
        emitter.block.push((Op::Arg(1), self.registers.mxcsr));
        emitter.block.push((Op::Arg(2), self.registers.xmm[0]));
        let result = emitter.block.alloc_tmp(16);
        emitter.block.push((result, Op::PcodeOp(self.vector_helper), (old, source)));
        let result = result.truncate(instruction.size);
        if is_store {
            let address = emitter.operand_address();
            emitter.store(address, result);
        } else if instruction.destination == Place::General {
            emitter.set_register(destination, result);
        } else {
            if first != destination && instruction.size < 16 {
                emitter.copy(get(instruction.destination, destination, 16), old);
            }
            emitter.copy(get(instruction.destination, destination, instruction.size), result);
        }
    }

    fn emit_vex_move(&self, emitter: &mut Emitter) {
        let decoded = emitter.decoded;
        let xmm = |index: u8| self.registers.xmm[index as usize];
        let (register, is_memory) = (xmm(decoded.reg_index()), decoded.is_memory());
        let first = xmm(decoded.vex.map_or(0, |vex| vex.register));
        let scalar_size = match decoded.repeat {
            Some(0xF3) => 4,
            Some(_) => 8,
            None => 16,
        };
        let is_movq = decoded.opcode == 0x7E && decoded.repeat.is_some();
        match decoded.opcode {
            // `vzeroall`, and `vzeroupper`, which changes only the parts of the registers that the engine does not have
            0x77 => {
                if decoded.vex.is_some_and(|vex| vex.is_256bit) {
                    for register in &self.registers.xmm {
                        emitter.copy(*register, Value::Const(0, 16));
                    }
                }
            }
            0x54..=0x57 | 0xDB | 0xDF | 0xEB | 0xEF => {
                let operation = match decoded.opcode {
                    0x54 | 0x55 | 0xDB | 0xDF => Op::IntAnd,
                    0x56 | 0xEB => Op::IntOr,
                    _ => Op::IntXor,
                };
                let source = self.read_vector(emitter, 16);
                let halves = [0, 8].map(|offset| {
                    let mut half = first.slice(offset, 8);
                    if matches!(decoded.opcode, 0x55 | 0xDF) {
                        half = emitter.convert(8, Op::IntNot, half);
                    }
                    emitter.compute(8, operation, half, source.slice(offset, 8))
                });
                emitter.copy(register.slice(0, 8), halves[0]);
                emitter.copy(register.slice(8, 8), halves[1]);
            }
            0x10 | 0x11 if !is_memory && scalar_size < 16 => {
                let (destination, source) = if decoded.opcode == 0x10 {
                    (register, xmm(decoded.rm()))
                } else {
                    (xmm(decoded.rm()), register)
                };
                self.merge(emitter, destination, first, source.truncate(scalar_size), 0);
            }
            0x12 | 0x16 if scalar_size < 16 => {
                // `vmovddup`, `vmovsldup` and `vmovshdup`
                let (size, chosen) = match (scalar_size, decoded.opcode) {
                    (8, _) => (8, [0, 0, 0, 0]),
                    (_, 0x12) => (16, [0, 0, 8, 8]),
                    _ => (16, [4, 4, 12, 12]),
                };
                let part = if size == 8 { 8 } else { 4 };
                let source = self.read_vector(emitter, size);
                let result = emitter.block.alloc_tmp(16);
                for (i, offset) in chosen.into_iter().take(16 / part).enumerate() {
                    emitter
                        .copy(result.slice((i * part) as u8, part as u8), source.slice(offset, part as u8));
                }
                emitter.copy(register, result);
            }
            0x12 | 0x16 => {
                let is_high = decoded.opcode == 0x16;
                let half = if is_memory {
                    self.read_vector(emitter, 8)
                } else {
                    xmm(decoded.rm()).slice(if is_high { 0 } else { 8 }, 8)
                };
                self.merge(emitter, register, first, half, if is_high { 8 } else { 0 });
            }
            0x6E => {
                let operand = emitter.operand();
                let value = emitter.read(operand, decoded.operand_size);
                emitter.zero_extend(register, value);
            }
            0x7E if !is_movq => {
                let operand = emitter.operand();
                emitter.write(operand, register.truncate(decoded.operand_size));
            }
            0x10 | 0x28 | 0x6F | 0x7E => {
                let size = match decoded.opcode {
                    0x10 => scalar_size,
                    0x7E => 8,
                    _ => 16,
                };
                let value = self.read_vector(emitter, size);
                emitter.zero_extend(register, value);
            }
            _ => {
                let value = match decoded.opcode {
                    0x11 => register.truncate(scalar_size),
                    0x17 => register.slice(8, 8),
                    0x13 | 0xD6 => register.truncate(8),
                    _ => register,
                };
                if is_memory {
                    let address = emitter.operand_address();
                    emitter.store(address, value);
                } else {
                    emitter.zero_extend(xmm(decoded.rm()), value);
                }
            }
        }
    }

    /// Read the operand of the ModRM byte: a vector register or memory.
    fn read_vector(&self, emitter: &mut Emitter, size: u8) -> VarNode {
        if emitter.decoded.is_memory() {
            let address = emitter.operand_address();
            emitter.read(Operand::Memory(address), size)
        } else {
            self.registers.xmm[emitter.decoded.rm() as usize].truncate(size)
        }
    }

    /// Give `destination` the value of `first`, with `part` at an offset.
    fn merge(&self, emitter: &mut Emitter, destination: VarNode, first: VarNode, part: VarNode, offset: u8) {
        let result = emitter.block.alloc_tmp(16);
        emitter.copy(result, first);
        emitter.copy(result.slice(offset, part.size), part);
        emitter.copy(destination, result);
    }

    fn emit_float_compare(&self, emitter: &mut Emitter, instruction: FloatCompare) {
        let size = if instruction.is_double { 8 } else { 4 };
        let first = self.registers.xmm[emitter.decoded.reg_index() as usize].truncate(size);
        let second = if emitter.decoded.is_memory() {
            let address = emitter.operand_address();
            emitter.read(Operand::Memory(address), size)
        } else {
            self.registers.xmm[emitter.decoded.rm() as usize].truncate(size)
        };
        let (first, second) = (emitter.extend(first, 8), emitter.extend(second, 8));
        emitter.block.push((Op::Arg(0), Value::Const(instruction.is_double as u64, 1)));
        emitter.block.push((Op::Arg(1), self.registers.mxcsr));
        let result = emitter.block.alloc_tmp(1);
        emitter.block.push((result, Op::PcodeOp(self.compare_helper), (first, second)));
        let flags = self.registers.flags;
        for (flag, bit) in [(flags.carry, 0_u8), (flags.parity, 2), (flags.zero, 6)] {
            let shifted = emitter.compute(1, Op::IntRight, result, bit);
            emitter.block.push((flag, Op::IntAnd, shifted, 1_u8));
        }
        for flag in [flags.adjust, flags.sign, flags.overflow] {
            emitter.copy(flag, 0_u8);
        }
    }

    fn emit_string_compare(&self, emitter: &mut Emitter, instruction: StringCompare) {
        let decoded = emitter.decoded;
        let first = self.registers.xmm[decoded.reg_index() as usize];
        let second = if decoded.is_memory() {
            let address = emitter.operand_address();
            emitter.read(Operand::Memory(address), 16)
        } else {
            self.registers.xmm[decoded.rm() as usize]
        };
        let mut selection = decoded.immediate as u8 as u16;
        if instruction.has_lengths {
            selection |= HAS_LENGTHS;
            if decoded.operand_size == 8 {
                selection |= HAS_WIDE_LENGTHS;
            }
            emitter.block.push((Op::Arg(1), self.registers.general[RAX as usize]));
            emitter.block.push((Op::Arg(2), self.registers.general[RDX as usize]));
        }
        let run = |emitter: &mut Emitter, selection: u16| {
            emitter.block.push((Op::Arg(0), Value::Const(selection as u64, 2)));
            let output = emitter.block.alloc_tmp(16);
            emitter.block.push((output, Op::PcodeOp(self.string_helper), (first, second)));
            output
        };
        let selected_mask = if instruction.returns_mask { SELECTS_MASK } else { 0 };
        let result = run(emitter, selection | selected_mask);
        let flags = run(emitter, selection | SELECTS_FLAGS);
        if instruction.returns_mask {
            emitter.copy(self.registers.xmm[0], result);
        } else {
            emitter.set_register(RCX, result.truncate(4));
        }
        let registers = self.registers.flags;
        for (at, flag) in
            [registers.carry, registers.zero, registers.sign, registers.overflow].into_iter().enumerate()
        {
            emitter.copy(flag, flags.slice(at as u8, 1));
        }
        for flag in [registers.adjust, registers.parity] {
            emitter.copy(flag, 0_u8);
        }
    }

    fn emit_x87(&self, emitter: &mut Emitter) {
        let decoded = emitter.decoded;
        let modrm = decoded.modrm.expect("x87 instructions have a ModRM byte");
        let run = |emitter: &mut Emitter| {
            let instruction = Value::Const((decoded.opcode as u64) << 8 | modrm as u64, 2);
            emitter.block.push((Op::Arg(0), instruction));
            emitter.block.push(Op::Hook(self.x87_hook));
        };
        let mut data_pointer = None;
        if decoded.is_memory() {
            let offset = emitter.operand_offset();
            data_pointer = Some(offset);
            let address = emitter.linear_address(offset);
            match x87::get_memory_use(decoded.opcode, decoded.reg()) {
                Some(MemoryUse::Load(kind)) => {
                    emitter.copy(self.x87.operand, Value::Const(0, 16));
                    for (offset, size) in get_accesses(kind) {
                        let at = emitter.offset(address, offset as u64);
                        let value = emitter.block.alloc_tmp(size);
                        emitter.load(value, at);
                        emitter.copy(self.x87.operand.slice(offset, size), value);
                    }
                    run(emitter);
                }
                Some(MemoryUse::Store(kind)) => {
                    run(emitter);
                    for (offset, size) in get_accesses(kind) {
                        let at = emitter.offset(address, offset as u64);
                        emitter.store(at, self.x87.result.slice(offset, size));
                    }
                    emitter.copy(self.x87.status, self.x87.next_status);
                    emitter.copy(self.x87.tags, self.x87.next_tags);
                }
                _ => unreachable!("the engine runs the instruction"),
            }
        } else {
            run(emitter);
        }
        if !x87::is_control_instruction(decoded.opcode, modrm) {
            let segments = emitter.registers.segments;
            emitter.copy(self.x87.code_selector, segments[CS as usize]);
            if decoded.is_memory() {
                emitter.copy(self.x87.data_selector, segments[decoded.data_segment() as usize]);
            }
            for (register, value) in [
                (self.x87.instruction_pointer, Some(emitter.address.into())),
                (self.x87.data_pointer, data_pointer),
            ] {
                let Some(value) = value else { continue };
                match value {
                    Value::Const(value, _) => emitter.copy(register, Value::Const(value, register.size)),
                    Value::Var(value) if value.size < register.size => {
                        emitter.block.push((register, Op::ZeroExtend, value));
                    }
                    Value::Var(value) => emitter.copy(register, value.truncate(register.size)),
                }
            }
        }
    }
}

/// Remove the loads of a value that the instruction loaded or stored already. The specification loads an operand each
/// time that it uses it.
fn remove_repeated_loads(block: &mut Block) {
    /// The address, the size and the value of each part of the memory that the instruction accessed.
    type Known = Vec<(Value, u8, Value)>;

    fn overlaps(value: Value, register: VarNode) -> bool {
        matches!(value, Value::Var(v) if v.id == register.id
            && v.offset < register.offset + register.size && register.offset < v.offset + v.size)
    }

    fn forget_overwritten(known: &mut Known, register: VarNode) {
        known.retain(|(address, _, value)| !overlaps(*address, register) && !overlaps(*value, register));
    }

    let mut known = Known::new();
    for op in &mut block.instructions {
        match op.op {
            Op::Load(RAM_SPACE) => {
                let (address, output) = (op.inputs.first(), op.output);
                let value = known.iter().find(|(a, size, _)| *a == address && *size == output.size);
                let is_new = value.is_none();
                if let Some((.., value)) = value {
                    *op = (output, Op::Copy, *value).into();
                }
                forget_overwritten(&mut known, output);
                if is_new && !overlaps(address, output) {
                    known.push((address, output.size, output.into()));
                }
            }
            Op::Store(RAM_SPACE) => {
                let [address, value] = op.inputs.get();
                known.clear();
                known.push((address, value.size(), value));
            }
            Op::PcodeLabel(_) => known.clear(),
            _ if op.output != VarNode::NONE => forget_overwritten(&mut known, op.output),
            _ => {}
        }
    }
}

/// `ptest`: the zero flag tells if `destination & source` is zero, and the carry flag if `!destination & source` is.
fn emit_vector_test(emitter: &mut Emitter) {
    let first = emitter.registers.xmm[emitter.decoded.reg_index() as usize];
    let second = if emitter.decoded.is_memory() {
        let address = emitter.operand_address();
        emitter.read(Operand::Memory(address), 16)
    } else {
        emitter.registers.xmm[emitter.decoded.rm() as usize]
    };
    let flags = emitter.registers.flags;
    let check = |emitter: &mut Emitter, flag: VarNode, is_inverted: bool| {
        let [low, high] = [0, 8].map(|at| {
            let mut a = first.slice(at, 8);
            if is_inverted {
                a = emitter.convert(8, Op::IntNot, a);
            }
            emitter.compute(8, Op::IntAnd, a, second.slice(at, 8))
        });
        let both = emitter.compute(8, Op::IntOr, low, high);
        let is_zero = emitter.is_zero(both);
        emitter.copy(flag, is_zero);
    };
    check(emitter, flags.zero, false);
    check(emitter, flags.carry, true);
    for flag in [flags.adjust, flags.sign, flags.overflow, flags.parity] {
        emitter.copy(flag, 0_u8);
    }
}

/// Get the offset and the size of each memory access of an x87 instruction, in their order.
fn get_accesses(kind: MemoryKind) -> Vec<(u8, u8)> {
    match kind {
        MemoryKind::F80 | MemoryKind::Bcd => vec![(0, 8), (8, 2)],
        kind => vec![(0, kind.size())],
    }
}

/// Whether the instruction changes the x87 unit to its MMX state, or back.
fn uses_mmx(decoded: &Decoded) -> bool {
    if decoded.vex.is_some() {
        return false;
    }
    let has_prefix = decoded.has_operand_prefix || decoded.repeat.is_some();
    match decoded.map {
        OpcodeMap::OneByte => false,
        OpcodeMap::TwoByte => match decoded.opcode {
            0x0F => true,
            0x2A if decoded.is_memory() => false,
            0x2A | 0x2C | 0x2D => decoded.repeat.is_none(),
            0xD6 => decoded.repeat.is_some(),
            0x60..=0x77 | 0x7E | 0x7F | 0xC4 | 0xC5 | 0xD1..=0xFE => !has_prefix,
            _ => false,
        },
        OpcodeMap::Map38 => !has_prefix && matches!(decoded.opcode, 0x00..=0x0B | 0x1C..=0x1E),
        OpcodeMap::Map3A => !has_prefix && decoded.opcode == 0x0F,
    }
}
