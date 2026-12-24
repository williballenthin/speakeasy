//! The x87 floating-point unit.
//!
//! The specification has no exact model of the unit, so `Patcher` gives each x87 instruction p-code that reads the
//! memory operand, calls `X87::run`, and writes the result. The registers have their physical numbers, and the top of
//! the stack is in the status word. The MMX registers are the low 64 bits of the physical registers.
//!
//! The arithmetic is exact. The transcendental functions and the logarithms have the precision of `f64`, and set only the
//! exception flags of an invalid operand and of an inexact result. An exception that the control word does not mask sets
//! the error summary, but does not stop the guest.
use std::cmp::Ordering;

use anyhow::{Result, anyhow};
use icicle_cpu::{Cpu, ValueSource};
use pcode::VarNode;

use super::softfloat::{Class, Control, DEFAULT_NAN, F32, F64, F80, Format, Rounding, Value};

const C0: u16 = 1 << 8;
const C1: u16 = 1 << 9;
const C2: u16 = 1 << 10;
const C3: u16 = 1 << 14;
const CONDITIONS: u16 = C0 | C1 | C2 | C3;
pub const TOP_MASK: u16 = 7 << 11;
const INVALID: u16 = 1 << 0;
const DENORMAL: u16 = 1 << 1;
const ZERO_DIVIDE: u16 = 1 << 2;
const OVERFLOW: u16 = 1 << 3;
const UNDERFLOW: u16 = 1 << 4;
const INEXACT: u16 = 1 << 5;
const STACK_FAULT: u16 = 1 << 6;
const ERROR_SUMMARY: u16 = 1 << 7;
const BUSY: u16 = 1 << 15;
const EXCEPTIONS: u16 = 0x3F;

const INITIAL_CONTROL: u16 = 0x37F;
/// The bits of the control word that a program can change, and the reserved bit that is always 1.
const CONTROL_MASK: u16 = 0x1F3F;
const CONTROL_ALWAYS_SET: u16 = 0x40;
/// The number of bits of the significand of an 80-bit number.
const FULL_PRECISION: u32 = 64;
/// The largest exponent of an 80-bit number.
const MAX_EXPONENT: i32 = 0x3FFF;
/// The limit for the rounding to an integer, which has no overflow and no underflow.
const NO_LIMIT: i32 = i32::MAX;
const EMPTY: u16 = 3;
const ALL_EMPTY: u16 = 0xFFFF;

/// The bit of an 80-bit NaN that tells that it does not signal.
const QUIET_BIT: u128 = 1 << 62;

/// The BCD code of an undefined value.
const BCD_INDEFINITE: u128 = 0xFFFF_C000_0000_0000_0000;

/// The limit of the operand of the trigonometric functions.
const TRIGONOMETRIC_LIMIT: f64 = (1_u64 << 63) as f64;

/// The registers of the unit, and those that connect it with the p-code.
#[derive(Clone, Copy)]
pub struct X87 {
    pub registers: [VarNode; 8],
    pub status: VarNode,
    pub control: VarNode,
    /// Two bits for each register: 3 for an empty register, and 0 for the others.
    pub tags: VarNode,
    pub instruction_pointer: VarNode,
    pub data_pointer: VarNode,
    /// The selectors that belong to `instruction_pointer` and `data_pointer`.
    pub code_selector: VarNode,
    pub data_selector: VarNode,
    /// The memory operand of an instruction.
    pub operand: VarNode,
    /// The value that an instruction stores.
    pub result: VarNode,
    /// The status word and the tags after the store.
    pub next_status: VarNode,
    pub next_tags: VarNode,
    carry: VarNode,
    parity: VarNode,
    zero: VarNode,
    /// The overflow, sign and adjust flags, which a comparison clears.
    cleared_flags: [VarNode; 3],
    general: VarNode,
}

/// The type of a memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryKind {
    F32,
    F64,
    F80,
    I16,
    I32,
    I64,
    Bcd,
    Word,
}

impl MemoryKind {
    pub fn size(self) -> u8 {
        match self {
            Self::I16 | Self::Word => 2,
            Self::F32 | Self::I32 => 4,
            Self::F64 | Self::I64 => 8,
            Self::F80 | Self::Bcd => 10,
        }
    }
}

/// How an instruction uses its memory operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemoryUse {
    Load(MemoryKind),
    Store(MemoryKind),
    /// `fldenv`, `fnstenv`, `frstor` and `fnsave`.
    Environment,
}

/// Get how an x87 instruction uses memory. Return `None` if the instruction does not exist.
pub fn get_memory_use(opcode: u8, reg: u8) -> Option<MemoryUse> {
    use MemoryKind::*;
    use MemoryUse::*;
    Some(match (opcode, reg) {
        (0xD8, _) | (0xD9, 0) => Load(F32),
        (0xDC, _) | (0xDD, 0) => Load(F64),
        (0xDA, _) | (0xDB, 0) => Load(I32),
        (0xDE, _) | (0xDF, 0) => Load(I16),
        (0xDB, 5) => Load(F80),
        (0xDF, 5) => Load(I64),
        (0xDF, 4) => Load(Bcd),
        (0xD9, 5) => Load(Word),
        (0xD9, 2 | 3) => Store(F32),
        (0xDD, 2 | 3) => Store(F64),
        (0xDB, 1..=3) => Store(I32),
        (0xDF, 1..=3) => Store(I16),
        (0xDB, 7) => Store(F80),
        (0xDD, 1) | (0xDF, 7) => Store(I64),
        (0xDF, 6) => Store(Bcd),
        (0xD9, 7) | (0xDD, 7) => Store(Word),
        (0xD9, 4 | 6) | (0xDD, 4 | 6) => Environment,
        _ => return None,
    })
}

/// Whether an x87 instruction with register operands exists.
pub fn has_register_form(opcode: u8, modrm: u8) -> bool {
    match (opcode, modrm) {
        (0xD8 | 0xDC | 0xDD | 0xDE, _) => {
            !(opcode == 0xDD && modrm >= 0xF0 || opcode == 0xDE && matches!(modrm, 0xD8 | 0xDA..=0xDF))
        }
        (0xD9, _) => !matches!(modrm, 0xD1..=0xD7 | 0xE2 | 0xE3 | 0xE6 | 0xE7 | 0xEF),
        (0xDA, _) => modrm < 0xE0 || modrm == 0xE9,
        (0xDB, _) => modrm < 0xE5 || (0xE8..0xF8).contains(&modrm),
        (0xDF, _) => modrm <= 0xE0 || (0xE8..0xF8).contains(&modrm),
        _ => false,
    }
}

/// Whether an instruction leaves the instruction pointer and the data pointer of the unit as they are.
pub fn is_control_instruction(opcode: u8, modrm: u8) -> bool {
    match (opcode, modrm) {
        (0xD9, 0xD0) | (0xDB, 0xE2 | 0xE3) => true,
        (0xD9 | 0xDD, 0..0xC0) => modrm >> 3 & 7 >= 4 && !(opcode == 0xDD && modrm >> 3 & 7 == 5),
        _ => false,
    }
}

/// Whether an instruction leaves C1 as it is, if its operands are not empty.
fn keeps_condition(opcode: u8, modrm: u8) -> bool {
    match (opcode, modrm) {
        (0xDA | 0xDB, 0xC0..=0xDF) | (0xDB, 0xE0 | 0xE1 | 0xE4) | (0xDF, 0xE0) => true,
        (0xDB | 0xDF, 0xE8..=0xF7) => true,
        _ => is_control_instruction(opcode, modrm),
    }
}

fn read_integer(bits: u128, kind: MemoryKind) -> i64 {
    match kind {
        MemoryKind::I16 => bits as i16 as i64,
        MemoryKind::I32 => bits as i32 as i64,
        _ => bits as i64,
    }
}

fn read_bcd(bits: u128) -> F80 {
    let digits = (0..9).rev().map(|i| (bits >> (8 * i)) as u8);
    let magnitude = digits.fold(0_i64, |value, byte| {
        value.wrapping_mul(100).wrapping_add(((byte >> 4) * 10 + (byte & 15)) as i64)
    });
    let value = Value::from_i64(magnitude);
    F80::from_value(if bits >> 79 & 1 != 0 { value.negated() } else { value })
}

/// Get 18 decimal digits and the sign. A value with more digits gives the code of an undefined value.
fn to_bcd(value: Value, rounding: Rounding) -> u128 {
    const LIMIT: u64 = 1_000_000_000_000_000_000;

    let Some(integer) = value.to_integer(64, rounding).filter(|integer| integer.unsigned_abs() < LIMIT)
    else {
        return BCD_INDEFINITE;
    };
    let mut rest = integer.unsigned_abs();
    let mut bits = if value.sign { 0x80 << 72 } else { 0 };
    for i in 0..9 {
        let pair = rest % 100;
        rest /= 100;
        bits |= ((((pair / 10) << 4) | (pair % 10)) as u128) << (8 * i);
    }
    bits
}

impl X87 {
    pub fn new(cpu: &mut Cpu) -> Result<Self> {
        let get = |name: &str| cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"));
        let mut registers = [VarNode::NONE; 8];
        for (i, register) in registers.iter_mut().enumerate() {
            *register = get(&format!("ST{i}"))?;
        }
        let (status, control, tags) = (get("FPUStatusWord")?, get("FPUControlWord")?, get("FPUTagWord")?);
        let (instruction_pointer, data_pointer) = (get("FPUInstructionPointer")?, get("FPUDataPointer")?);
        let (code_selector, data_selector) = (get("FPUPointerSelector")?, get("FPUDataSelector")?);
        let (carry, parity, zero, general) = (get("CF")?, get("PF")?, get("ZF")?, get("AX")?);
        let cleared_flags = [get("OF")?, get("SF")?, get("AF")?];
        let mut add = |name: &str, size| {
            cpu.arch.sleigh.add_custom_reg(name, size).ok_or_else(|| anyhow!("add the register {name}"))
        };
        Ok(Self {
            registers,
            status,
            control,
            tags,
            instruction_pointer,
            data_pointer,
            code_selector,
            data_selector,
            operand: add("x87_operand", 16)?,
            result: add("x87_result", 16)?,
            next_status: add("x87_next_status", 2)?,
            next_tags: add("x87_next_tags", 2)?,
            carry,
            parity,
            zero,
            cleared_flags,
            general,
        })
    }

    fn read16(&self, cpu: &Cpu, register: VarNode) -> u16 {
        cpu.read_var(register)
    }

    pub fn read_register(&self, cpu: &Cpu, index: usize) -> F80 {
        let bits: u128 = cpu.read_dynamic(self.registers[index & 7].into()).zxt();
        F80(bits)
    }

    pub fn write_register(&self, cpu: &mut Cpu, index: usize, value: F80) {
        cpu.write_trunc(self.registers[index & 7], value.0);
    }

    /// Set the state that `fninit` gives.
    pub fn reset(&self, cpu: &mut Cpu) {
        cpu.write_var(self.status, 0_u16);
        cpu.write_var(self.control, INITIAL_CONTROL);
        cpu.write_var(self.tags, ALL_EMPTY);
        cpu.write_trunc(self.instruction_pointer, 0_u64);
        cpu.write_trunc(self.data_pointer, 0_u64);
        cpu.write_var(self.code_selector, 0_u16);
        cpu.write_var(self.data_selector, 0_u16);
    }

    /// Get the tag word as the processor stores it: valid, zero, special or empty for each register.
    pub fn compute_tags(&self, cpu: &Cpu) -> u16 {
        let empty = self.read16(cpu, self.tags);
        (0..8).fold(0, |tags, i| {
            let value = self.read_register(cpu, i);
            let tag = match (value.exponent(), value.significand()) {
                _ if empty >> (2 * i) & 3 == EMPTY => EMPTY,
                (0, 0) => 1,
                (0 | 0x7FFF, _) => 2,
                (_, significand) if significand >> 63 == 0 => 2,
                _ => 0,
            };
            tags | tag << (2 * i)
        })
    }

    /// Write the tag word. Only the empty registers matter, because the values give the other tags.
    pub fn write_tags(&self, cpu: &mut Cpu, tags: u16) {
        let empty =
            (0..8).filter(|i| tags >> (2 * i) & 3 == EMPTY).fold(0, |empty, i| empty | EMPTY << (2 * i));
        cpu.write_var(self.tags, empty);
    }

    /// Mask all exceptions, as `fnstenv` does after the store.
    pub fn mask_exceptions(&self, cpu: &mut Cpu) {
        let control = self.read16(cpu, self.control) | EXCEPTIONS;
        cpu.write_var(self.control, control);
        cpu.write_var(self.status, summarize_errors(self.read16(cpu, self.status), control));
    }

    /// Write the control word as an instruction writes it.
    pub fn write_control(&self, cpu: &mut Cpu, control: u16) {
        cpu.write_var(self.control, control & CONTROL_MASK | CONTROL_ALWAYS_SET);
    }

    /// Run the instruction with this opcode and ModRM byte, from `X87::operand` to `X87::result`.
    pub fn run(&self, cpu: &mut Cpu, opcode: u8, modrm: u8) {
        let control = get_control(self.read16(cpu, self.control));
        let status = self.read16(cpu, self.status);
        let mut unit = Unit {
            status: if keeps_condition(opcode, modrm) { status } else { status & !C1 },
            tags: self.read16(cpu, self.tags),
            control,
            has_empty_operand: false,
            has_denormal_load: false,
            x87: self,
            cpu,
        };
        let is_store = if modrm < 0xC0 {
            let operand = unit.cpu.read_var::<u128>(self.operand);
            unit.run_memory_instruction(opcode, modrm >> 3 & 7, operand)
        } else {
            unit.run_register_instruction(opcode, modrm);
            false
        };
        let (status, tags) = (unit.status, unit.tags);
        cpu.write_var(if is_store { self.next_status } else { self.status }, status);
        cpu.write_var(if is_store { self.next_tags } else { self.tags }, tags);
    }
}

/// Set or clear the error summary and the busy flag. They tell whether there is an exception that the control word does
/// not mask.
pub fn summarize_errors(status: u16, control: u16) -> u16 {
    let has_error = status & !control & EXCEPTIONS != 0;
    status & !(ERROR_SUMMARY | BUSY) | if has_error { ERROR_SUMMARY | BUSY } else { 0 }
}

fn get_control(word: u16) -> Control {
    let precision = match word >> 8 & 3 {
        0 => 24,
        2 => 53,
        _ => FULL_PRECISION,
    };
    Control { rounding: Rounding::from_bits(word as u32 >> 10), precision }
}

/// The state of the unit during an instruction.
struct Unit<'a> {
    x87: &'a X87,
    cpu: &'a mut Cpu,
    status: u16,
    tags: u16,
    control: Control,
    /// Whether the instruction read an empty register. Its result is then the default NaN.
    has_empty_operand: bool,
    /// Whether the instruction loaded a denormal number of 32 or 64 bits.
    has_denormal_load: bool,
}

impl Unit<'_> {
    fn physical(&self, index: usize) -> usize {
        ((self.status >> 11) as usize + index) & 7
    }

    fn is_empty(&self, index: usize) -> bool {
        self.tags >> (2 * self.physical(index)) & EMPTY == EMPTY
    }

    /// Read an operand. An empty register gives the default NaN.
    fn st(&mut self, index: usize) -> F80 {
        if self.is_empty(index) {
            self.report(INVALID | STACK_FAULT);
            self.status &= !C1;
            self.has_empty_operand = true;
            return F80::DEFAULT_NAN;
        }
        self.x87.read_register(self.cpu, self.physical(index))
    }

    fn set_st(&mut self, index: usize, value: F80) {
        let value = if self.has_empty_operand { F80::DEFAULT_NAN } else { value };
        self.x87.write_register(self.cpu, self.physical(index), value);
        self.set_tag(index, false);
    }

    fn set_tag(&mut self, index: usize, is_empty: bool) {
        let shift = 2 * self.physical(index);
        self.tags = self.tags & !(EMPTY << shift) | if is_empty { EMPTY << shift } else { 0 };
    }

    fn move_top(&mut self, delta: u16) {
        self.status = self.status & !TOP_MASK | self.status.wrapping_add(delta << 11) & TOP_MASK;
    }

    fn push(&mut self, value: F80) {
        self.move_top(7);
        let is_full = !self.is_empty(0);
        if is_full && !self.has_empty_operand {
            self.report(INVALID | STACK_FAULT);
            self.status |= C1;
        }
        self.set_st(0, if is_full { F80::DEFAULT_NAN } else { value });
    }

    /// Give the results of an instruction that replaces the top of the stack and pushes a value, if the stack is full
    /// or the operand is empty. Return whether that is so.
    fn check_stack_fault(&mut self) -> bool {
        let is_full = !self.is_empty(7);
        if is_full && !self.has_empty_operand {
            self.report(INVALID | STACK_FAULT);
            self.status |= C1;
        }
        if is_full || self.has_empty_operand {
            self.set_st(0, F80::DEFAULT_NAN);
            self.move_top(7);
            self.set_st(0, F80::DEFAULT_NAN);
        }
        is_full || self.has_empty_operand
    }

    fn pop(&mut self) {
        self.set_tag(0, true);
        self.move_top(1);
    }

    fn set_conditions(&mut self, bits: u16) {
        self.status = self.status & !CONDITIONS | bits;
    }

    /// Set exception flags, and the error summary.
    fn report(&mut self, flags: u16) {
        let masks = self.x87.read16(self.cpu, self.x87.control);
        self.status = summarize_errors(self.status | flags, masks);
    }

    /// Report the operands that signal or are denormal.
    fn check_operands(&mut self, operands: &[F80]) {
        if operands.iter().any(|value| value.is_signaling()) {
            self.report(INVALID);
        } else if !operands.iter().any(|value| value.is_nan())
            && (self.has_denormal_load || operands.iter().any(|value| value.is_denormal()))
        {
            self.report(DENORMAL);
        }
    }

    /// Report how `stored` differs from the exact value. `limit` is the largest exponent of the format.
    fn check_result(&mut self, exact: Value, stored: Value, limit: i32) {
        let Class::Finite { exponent, significand } = exact.class else { return };
        if exact == stored {
            return;
        }
        let is_larger = match stored.class {
            Class::Finite { exponent: e, significand: s } => (e, s) > (exponent, significand),
            class => class == Class::Infinity,
        };
        self.status |= if is_larger { C1 } else { 0 };
        let has_overflow = exponent > limit || stored.class == Class::Infinity;
        let has_underflow = exponent < 1 - limit;
        self.report(match () {
            _ if has_overflow => INEXACT | OVERFLOW,
            _ if has_underflow => INEXACT | UNDERFLOW,
            _ => INEXACT,
        });
    }

    fn pack(&mut self, value: Value) -> F80 {
        let result = F80::pack(value, self.control);
        self.check_result(value, result.unpack(), MAX_EXPONENT);
        result
    }

    /// Compute `a op b` for the operations with the numbers 0 to 7 of the ModRM byte, without the comparisons.
    fn compute(&mut self, operation: u8, a: F80, b: F80) -> F80 {
        let rounding = self.control.rounding;
        let (dividend, divisor) = if operation == 6 { (a, b) } else { (b, a) };
        let divides_by_zero = operation >= 6
            && divisor.unpack().is_zero()
            && dividend.unpack().is_finite()
            && !dividend.unpack().is_zero();
        if divides_by_zero {
            self.report(ZERO_DIVIDE);
        } else {
            self.check_operands(&[a, b]);
        }
        if a.is_unsupported() || b.is_unsupported() {
            return F80::DEFAULT_NAN;
        }
        let (a, b) = (a.unpack(), b.unpack());
        let value = match operation {
            0 => a.add(b, rounding),
            1 => a.mul(b),
            4 => a.sub(b, rounding),
            5 => b.sub(a, rounding),
            6 => a.div(b),
            _ => b.div(a),
        };
        if value.is_nan() && !a.is_nan() && !b.is_nan() {
            self.report(INVALID);
        }
        self.pack(value)
    }

    /// Order the top of the stack and a value. `is_quiet` tells whether a quiet NaN is a valid operand.
    fn order(&mut self, other: F80, is_quiet: bool) -> Option<Ordering> {
        let top = self.st(0);
        self.check_operands(&[top, other]);
        if !is_quiet && (top.is_nan() || other.is_nan()) {
            self.report(INVALID);
        }
        top.unpack().compare(other.unpack())
    }

    fn compare(&mut self, other: F80, is_quiet: bool) {
        let bits = match self.order(other, is_quiet) {
            Some(Ordering::Less) => C0,
            Some(Ordering::Equal) => C3,
            Some(Ordering::Greater) => 0,
            None => C0 | C2 | C3,
        };
        self.status = self.status & !(C0 | C2 | C3) | bits;
    }

    fn compare_to_flags(&mut self, other: F80, is_quiet: bool) {
        let (zero, parity, carry) = match self.order(other, is_quiet) {
            Some(Ordering::Less) => (0, 0, 1),
            Some(Ordering::Equal) => (1, 0, 0),
            Some(Ordering::Greater) => (0, 0, 0),
            None => (1, 1, 1),
        };
        self.cpu.write_var::<u8>(self.x87.zero, zero);
        self.cpu.write_var::<u8>(self.x87.parity, parity);
        self.cpu.write_var::<u8>(self.x87.carry, carry);
        for flag in self.x87.cleared_flags {
            self.cpu.write_var::<u8>(flag, 0);
        }
    }

    /// Convert a memory operand. A signaling NaN stays one.
    fn load(&mut self, format: Format, bits: u64) -> F80 {
        self.has_denormal_load = format.is_denormal(bits);
        let F80(value) = F80::from_value(format.unpack(bits));
        F80(if format.is_signaling(bits) { value & !QUIET_BIT } else { value })
    }

    /// Push a converted memory operand.
    fn push_load(&mut self, value: F80) {
        if self.is_empty(7) {
            self.check_operands(&[value]);
        }
        self.push(if value.is_nan() { F80(value.0 | QUIET_BIT) } else { value });
    }

    fn store(&mut self, format: Format, value: Value, limit: i32) -> u128 {
        let bits = format.pack(value, self.control.rounding, false);
        self.check_result(value, format.unpack(bits), limit);
        bits as u128
    }

    /// Convert to an integer of `bits` bits. A value that does not fit gives the smallest integer.
    fn store_integer(&mut self, value: Value, bits: u32, rounding: Rounding) -> u128 {
        let Some(integer) = value.to_integer(bits, rounding) else {
            self.report(INVALID);
            return (i64::MIN >> (64 - bits)) as u128;
        };
        self.check_result(value, Value::from_i64(integer), NO_LIMIT);
        integer as u128
    }

    /// Run an instruction with a memory operand. Return whether it stores to memory.
    fn run_memory_instruction(&mut self, opcode: u8, reg: u8, operand: u128) -> bool {
        match get_memory_use(opcode, reg) {
            Some(MemoryUse::Load(MemoryKind::Word)) => {
                self.x87.write_control(self.cpu, operand as u16);
                self.status = summarize_errors(self.status, operand as u16);
                false
            }
            Some(MemoryUse::Load(kind)) => {
                let value = match kind {
                    MemoryKind::F32 => self.load(F32, operand as u32 as u64),
                    MemoryKind::F64 => self.load(F64, operand as u64),
                    MemoryKind::F80 => F80(operand & ((1 << 80) - 1)),
                    MemoryKind::Bcd => read_bcd(operand),
                    _ => F80::from_value(Value::from_i64(read_integer(operand, kind))),
                };
                match kind {
                    _ if opcode & 1 == 0 => self.run_arithmetic(reg, value),
                    MemoryKind::F32 | MemoryKind::F64 => self.push_load(value),
                    _ => self.push(value),
                }
                false
            }
            Some(MemoryUse::Store(MemoryKind::Word)) => {
                let word = if opcode == 0xD9 { self.x87.control } else { self.x87.status };
                let value = self.x87.read16(self.cpu, word) as u128;
                self.cpu.write_var(self.x87.result, value);
                true
            }
            Some(MemoryUse::Store(kind)) => {
                let truncates = reg == 1;
                let rounding = if truncates { Rounding::Zero } else { self.control.rounding };
                let top = self.st(0);
                let value = top.unpack();
                if matches!(kind, MemoryKind::F32 | MemoryKind::F64) && top.is_signaling() {
                    self.report(INVALID);
                }
                let result = match kind {
                    MemoryKind::F32 => self.store(F32, value, 0x7F),
                    MemoryKind::F64 => self.store(F64, value, 0x3FF),
                    MemoryKind::Bcd => {
                        let result = to_bcd(value, rounding);
                        match result {
                            BCD_INDEFINITE => self.report(INVALID),
                            _ => self.check_result(value, value.round(rounding), NO_LIMIT),
                        }
                        result
                    }
                    MemoryKind::I16 | MemoryKind::I32 | MemoryKind::I64 => {
                        self.store_integer(value, 8 * kind.size() as u32, rounding)
                    }
                    _ => top.0,
                };
                self.cpu.write_var(self.x87.result, result);
                if reg != 2 {
                    self.pop();
                }
                true
            }
            Some(MemoryUse::Environment) | None => false,
        }
    }

    /// Run `st0 = st0 op value`, or a comparison.
    fn run_arithmetic(&mut self, operation: u8, value: F80) {
        match operation {
            2 => self.compare(value, false),
            3 => {
                self.compare(value, false);
                self.pop();
            }
            _ => {
                let top = self.st(0);
                let result = self.compute(operation, top, value);
                self.set_st(0, result);
            }
        }
    }

    fn run_register_instruction(&mut self, opcode: u8, modrm: u8) {
        let (reg, index) = (modrm >> 3 & 7, (modrm & 7) as usize);
        match (opcode, reg) {
            (0xD8, _) => {
                let value = self.st(index);
                self.run_arithmetic(reg, value);
            }
            (0xDC | 0xDE, 2 | 3) => {
                let value = self.st(if modrm == 0xD9 && opcode == 0xDE { 1 } else { index });
                self.compare(value, false);
                if reg == 3 || opcode == 0xDE {
                    self.pop();
                }
                if reg == 3 && opcode == 0xDE {
                    self.pop();
                }
            }
            (0xDC | 0xDE, _) => {
                let (a, b) = (self.st(0), self.st(index));
                let result = self.compute(reg, a, b);
                self.set_st(index, result);
                if opcode == 0xDE {
                    self.pop();
                }
            }
            (0xD9, 0) => {
                let value = self.st(index);
                self.push(value);
            }
            (0xD9 | 0xDD | 0xDF, 1) => {
                let (a, b) = (self.st(0), self.st(index));
                self.has_empty_operand = false;
                self.set_st(0, b);
                self.set_st(index, a);
            }
            (0xD9, 3) if self.is_empty(0) => self.pop(),
            (0xD9, 3) | (0xDD | 0xDF, 2 | 3) => {
                let value = self.st(0);
                self.set_st(index, value);
                if reg == 3 || opcode == 0xDF {
                    self.pop();
                }
            }
            (0xD9, 4..) => self.run_function(modrm),
            (0xDA | 0xDB, 0..=3) => {
                let flags = [self.x87.carry, self.x87.zero, self.x87.carry, self.x87.parity];
                let flag = |unit: &Self, register: VarNode| unit.cpu.read_var::<u8>(register) != 0;
                let holds = flag(self, flags[reg as usize]) || reg == 2 && flag(self, self.x87.zero);
                let (_, new) = (self.st(0), self.st(index));
                if holds == (opcode == 0xDA) || self.has_empty_operand {
                    self.set_st(0, new);
                }
            }
            (0xDA, _) => {
                let value = self.st(1);
                self.compare(value, true);
                self.pop();
                self.pop();
            }
            (0xDB, 4) => match modrm {
                0xE2 => self.status &= !(EXCEPTIONS | 1 << 6 | ERROR_SUMMARY | BUSY),
                0xE3 => {
                    self.x87.reset(self.cpu);
                    (self.status, self.tags) = (0, ALL_EMPTY);
                }
                _ => {}
            },
            (0xDB | 0xDF, 5 | 6) => {
                let value = self.st(index);
                self.compare_to_flags(value, reg == 5);
                if opcode == 0xDF {
                    self.pop();
                }
            }
            (0xDD | 0xDF, 0) => {
                self.set_tag(index, true);
                if opcode == 0xDF {
                    self.pop();
                }
            }
            (0xDD, 4 | 5) => {
                let value = self.st(index);
                self.compare(value, true);
                if reg == 5 {
                    self.pop();
                }
            }
            (0xDF, 4) => self.cpu.write_var(self.x87.general, self.status),
            _ => {}
        }
    }

    /// Run an instruction with the opcode 0xD9 and a ModRM byte from 0xE0.
    fn run_function(&mut self, modrm: u8) {
        /// The constants, rounded to zero. The second number has the next bit, and whether a bit after it is set.
        const CONSTANTS: [(F80, u8); 7] = [
            (F80::ONE, 0),
            (F80::new(0x4000, 0xD49A_784B_CD1B_8AFE), 1),
            (F80::new(0x3FFF, 0xB8AA_3B29_5C17_F0BB), 3),
            (F80::new(0x4000, 0xC90F_DAA2_2168_C234), 3),
            (F80::new(0x3FFD, 0x9A20_9A84_FBCF_F798), 3),
            (F80::new(0x3FFE, 0xB172_17F7_D1CF_79AB), 3),
            (F80::ZERO, 0),
        ];
        match modrm {
            0xE4 => return self.compare(F80::ZERO, false),
            0xE5 => return self.examine(),
            0xE8..=0xEE => {
                let (F80(value), next) = CONSTANTS[(modrm - 0xE8) as usize];
                let rounds_up =
                    self.control.rounding.rounds_up(false, value & 1 != 0, next & 2 != 0, next & 1 != 0);
                return self.push(F80(value + rounds_up as u128));
            }
            0xF6 | 0xF7 => return self.move_top(if modrm == 0xF6 { 7 } else { 1 }),
            _ => {}
        }
        let st0 = self.st(0);
        match modrm {
            0xE0 => self.set_st(0, F80(st0.0 ^ 1 << 79)),
            0xE1 => self.set_st(0, F80(st0.0 & !(1 << 79))),
            0xF0 if st0.unpack().is_finite() && self.to_f64(st0).abs() > 1.0 => self.report(INEXACT),
            0xF0 => {
                let result = (self.to_f64(st0) * 2_f64.ln()).exp_m1();
                self.set_approximation(0, result, &[st0]);
            }
            0xF1 | 0xF3 | 0xF9 => {
                let st1 = self.st(1);
                let (x, y) = (self.to_f64(st0), self.to_f64(st1));
                let result = match modrm {
                    0xF1 => x.log2() * y,
                    0xF3 => y.atan2(x),
                    _ => x.ln_1p() / 2_f64.ln() * y,
                };
                if modrm == 0xF1 && x == 0.0 && y.is_finite() && y != 0.0 {
                    self.report(ZERO_DIVIDE);
                }
                self.set_approximation(1, result, &[st0, st1]);
                self.pop();
            }
            0xF2 | 0xFB | 0xFE | 0xFF => self.run_trigonometric_function(modrm, st0),
            0xF4 => self.extract(st0),
            0xF5 | 0xF8 => self.compute_remainder(modrm == 0xF5, st0),
            0xFA => {
                self.check_operands(&[st0]);
                let root = st0.unpack().sqrt();
                if root.is_nan() && !st0.is_nan() {
                    self.report(INVALID);
                }
                let result = self.pack(root);
                self.set_st(0, result);
            }
            0xFC => {
                self.check_operands(&[st0]);
                let result = st0.unpack().round(self.control.rounding);
                self.check_result(st0.unpack(), result, NO_LIMIT);
                self.set_st(0, F80::from_value(result));
            }
            0xFD => self.scale(st0),
            _ => {}
        }
    }

    fn to_f64(&self, value: F80) -> f64 {
        value.to_f64(self.control.rounding)
    }

    /// Write the result of a function that is computed with the precision of `f64`.
    fn set_approximation(&mut self, index: usize, result: f64, operands: &[F80]) {
        self.check_operands(operands);
        let is_invalid = result.is_nan() && !operands.iter().any(|value| value.is_nan());
        if is_invalid {
            self.report(INVALID);
        } else if result.is_finite() && result != 0.0 {
            self.report(INEXACT);
        }
        self.set_st(index, if is_invalid { F80::DEFAULT_NAN } else { F80::from_f64(result) });
    }

    fn examine(&mut self) {
        let value = self.x87.read_register(self.cpu, self.physical(0));
        let class = match (value.exponent(), value.significand()) {
            _ if self.is_empty(0) => C0 | C3,
            _ if value.is_unsupported() => 0,
            (0x7FFF, significand) if significand << 1 == 0 && significand != 0 => C0 | C2,
            (0x7FFF, _) => C0,
            (0, 0) => C3,
            (0, _) => C2 | C3,
            _ => C2,
        };
        self.set_conditions(class | if value.sign() { C1 } else { 0 });
    }

    fn run_trigonometric_function(&mut self, modrm: u8, operand: F80) {
        let value = self.to_f64(operand);
        self.status &= !C2;
        if matches!(modrm, 0xF2 | 0xFB) && self.check_stack_fault() {
            return;
        }
        if value.is_finite() && value.abs() > TRIGONOMETRIC_LIMIT {
            self.status |= C2;
            return;
        }
        let result = match modrm {
            0xF2 => value.tan(),
            0xFF => value.cos(),
            _ => value.sin(),
        };
        if modrm == 0xFF && value == 0.0 {
            self.set_st(0, F80::ONE);
            return;
        }
        self.set_approximation(0, result, &[operand]);
        match modrm {
            0xF2 | 0xFB if result.is_nan() => {
                let value = self.st(0);
                self.push(value);
            }
            0xF2 => self.push(F80::ONE),
            0xFB => self.push(F80::from_f64(value.cos())),
            _ => {}
        }
    }

    fn extract(&mut self, value: F80) {
        if self.check_stack_fault() {
            return;
        }
        self.check_operands(&[value]);
        let value = value.unpack();
        let (exponent, significand) = match value.class {
            Class::Zero => {
                self.report(ZERO_DIVIDE);
                (Value::infinity(true), value)
            }
            Class::Finite { exponent, .. } => (Value::from_i64(exponent as i64), value.scale(-exponent)),
            Class::Infinity => (Value::infinity(false), value),
            Class::Nan { .. } => (value, value),
        };
        self.set_st(0, F80::from_value(exponent));
        self.push(F80::from_value(significand));
    }

    fn scale(&mut self, value: F80) {
        let power = self.st(1);
        self.check_operands(&[value, power]);
        let has_nan = value.is_nan() || power.is_nan();
        let (value, power) = (value.unpack(), power.unpack());
        let result = match power.class {
            Class::Nan { .. } => value.add(power, Rounding::Nearest),
            Class::Infinity if power.sign => value.mul(Value::zero(false)),
            Class::Infinity => value.mul(power),
            _ => {
                let limit = if power.sign { i32::MIN } else { i32::MAX };
                let power = power.to_integer(32, Rounding::Zero).map_or(limit, |power| power as i32);
                value.scale(power.clamp(-0x10000, 0x10000))
            }
        };
        if result.is_nan() && !has_nan {
            self.report(INVALID);
        }
        let packed = F80::pack(result, Control { precision: FULL_PRECISION, ..self.control });
        self.check_result(result, packed.unpack(), MAX_EXPONENT);
        self.set_st(0, packed);
    }

    /// Compute the partial remainder, with the quotient rounded to the nearest integer or to zero.
    fn compute_remainder(&mut self, is_nearest: bool, dividend: F80) {
        let divisor = self.st(1);
        self.check_operands(&[dividend, divisor]);
        let (a, b) = (dividend.unpack(), divisor.unpack());
        let (
            Class::Finite { exponent: ea, significand: sa },
            Class::Finite { exponent: eb, significand: sb },
        ) = (a.class, b.class)
        else {
            let result = match () {
                _ if dividend.is_unsupported() || divisor.is_unsupported() => DEFAULT_NAN,
                _ if a.is_nan() || b.is_nan() => a.add(b, Rounding::Nearest),
                _ if a.is_finite() && !b.is_zero() => {
                    self.set_conditions(0);
                    a
                }
                _ => {
                    self.report(INVALID);
                    DEFAULT_NAN
                }
            };
            self.set_st(0, F80::from_value(result));
            self.status &= !C2;
            return;
        };
        let difference = ea - eb;
        if difference < -1 {
            self.set_st(0, F80::from_value(a));
            self.set_conditions(0);
            return;
        }
        // The operands are `dividend` and `divisor`, times a power of two. A step makes the exponent up to 63 smaller.
        let is_complete = difference < 64;
        let step = if is_complete { difference.max(0) } else { 32 + difference % 32 };
        let (dividend, divisor) = ((sa >> 64) << step, (sb >> 64) << (difference == -1) as u32);
        let (mut quotient, mut rest) = (dividend / divisor, dividend % divisor);
        let mut sign = a.sign;
        if is_complete && is_nearest && (2 * rest, quotient & 1) > (divisor, 0) {
            (quotient, rest, sign) = (quotient + 1, divisor - rest, !sign);
        }
        let conditions =
            [(4, C0), (2, C3), (1, C1)].map(|(bit, flag)| if quotient & bit != 0 { flag } else { 0 });
        self.set_conditions(if is_complete { conditions.into_iter().sum() } else { C2 });
        let result = Value::normalized(sign, ea - step + 64, rest);
        self.set_st(0, F80::from_value(if rest == 0 { Value { sign: a.sign, ..result } } else { result }));
    }
}
