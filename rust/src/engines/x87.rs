//! The x87 floating-point unit.
//!
//! The specification has no exact model of the unit, so `Patcher` gives each x87 instruction p-code that reads the
//! memory operand, calls `X87::run`, and writes the result. The registers have their physical numbers, and the top of
//! the stack is in the status word. The MMX registers are the low 64 bits of the physical registers.
//!
//! The arithmetic is exact. The transcendental functions, the partial remainders and the logarithms have the precision
//! of `f64`.
use std::cmp::Ordering;

use anyhow::{Result, anyhow};
use icicle_cpu::{Cpu, ValueSource};
use pcode::VarNode;

use super::softfloat::{Control, F32, F64, F80, Rounding, Value};

const C0: u16 = 1 << 8;
const C1: u16 = 1 << 9;
const C2: u16 = 1 << 10;
const C3: u16 = 1 << 14;
const CONDITIONS: u16 = C0 | C1 | C2 | C3;
pub const TOP_MASK: u16 = 7 << 11;
const ZERO_DIVIDE: u16 = 1 << 2;
const ERROR_SUMMARY: u16 = 1 << 7;
const BUSY: u16 = 1 << 15;
const EXCEPTIONS: u16 = 0x3F;

pub const INITIAL_CONTROL: u16 = 0x37F;
/// The number of bits of the significand of an 80-bit number.
const FULL_PRECISION: u32 = 64;
const EMPTY: u16 = 3;
const ALL_EMPTY: u16 = 0xFFFF;

/// The limit of the operand of the trigonometric functions.
const TRIGONOMETRIC_LIMIT: f64 = (1_u64 << 63) as f64;

/// The registers of the unit, and those that connect it with the p-code.
#[derive(Clone, Copy)]
pub struct X87 {
    pub registers: [VarNode; 8],
    pub status: VarNode,
    pub control: VarNode,
    /// Whether the unit computes with the full precision, whatever the control word says.
    is_precision_full: VarNode,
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
    const INDEFINITE: u128 = 0xFFFF_C000_0000_0000_0000;
    const LIMIT: u64 = 1_000_000_000_000_000_000;

    let Some(integer) = value.to_integer(64, rounding).filter(|integer| integer.unsigned_abs() < LIMIT)
    else {
        return INDEFINITE;
    };
    let mut rest = integer.unsigned_abs();
    let mut bits = if integer < 0 { 0x80 << 72 } else { 0 };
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
        let mut add = |name: &str, size| {
            cpu.arch.sleigh.add_custom_reg(name, size).ok_or_else(|| anyhow!("add the register {name}"))
        };
        Ok(Self {
            registers,
            status,
            control,
            is_precision_full: add("x87_is_precision_full", 1)?,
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

    pub fn write_control(&self, cpu: &mut Cpu, value: u16) {
        cpu.write_var(self.control, value);
        cpu.write_var(self.is_precision_full, 0_u8);
    }

    /// Set the state from before the first instruction. In Unicorn, the control word is zero and no register is empty,
    /// but the unit computes with the full precision until the first write of the control word.
    pub fn start(&self, cpu: &mut Cpu) {
        self.reset(cpu);
        cpu.write_var(self.control, 0_u16);
        cpu.write_var(self.is_precision_full, 1_u8);
        cpu.write_var(self.tags, 0_u16);
        for i in 0..8 {
            self.write_register(cpu, i, F80::ZERO);
        }
    }

    /// Set the state that `fninit` gives.
    pub fn reset(&self, cpu: &mut Cpu) {
        cpu.write_var(self.status, 0_u16);
        self.write_control(cpu, INITIAL_CONTROL);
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

    /// Run the instruction with this opcode and ModRM byte, from `X87::operand` to `X87::result`.
    pub fn run(&self, cpu: &mut Cpu, opcode: u8, modrm: u8) {
        let mut control = get_control(self.read16(cpu, self.control));
        if cpu.read_var::<u8>(self.is_precision_full) != 0 {
            control.precision = FULL_PRECISION;
        }
        let mut unit = Unit {
            status: self.read16(cpu, self.status),
            tags: self.read16(cpu, self.tags),
            control,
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
}

impl Unit<'_> {
    fn physical(&self, index: usize) -> usize {
        ((self.status >> 11) as usize + index) & 7
    }

    fn st(&self, index: usize) -> F80 {
        self.x87.read_register(self.cpu, self.physical(index))
    }

    fn set_st(&mut self, index: usize, value: F80) {
        self.x87.write_register(self.cpu, self.physical(index), value);
    }

    fn st_f64(&self, index: usize) -> f64 {
        self.st(index).to_f64(self.control.rounding)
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
        self.set_st(0, value);
        self.set_tag(0, false);
    }

    fn pop(&mut self) {
        self.set_tag(0, true);
        self.move_top(1);
    }

    fn set_conditions(&mut self, bits: u16) {
        self.status = self.status & !CONDITIONS | bits;
    }

    fn pack(&self, value: Value) -> F80 {
        F80::pack(value, self.control)
    }

    /// Compute `a op b` for the operations with the numbers 0 to 7 of the ModRM byte, without the comparisons.
    fn compute(&mut self, operation: u8, a: F80, b: F80) -> F80 {
        let rounding = self.control.rounding;
        let divisor = match operation {
            6 => Some(b),
            7 => Some(a),
            _ => None,
        };
        // Unicorn sets the flag for each division by zero, also if the other operand is zero or a NaN.
        if divisor.is_some_and(|divisor| divisor.unpack().is_zero()) {
            self.status |= ZERO_DIVIDE;
            self.update_error_summary();
        }
        if a.is_unsupported() || b.is_unsupported() {
            return F80::DEFAULT_NAN;
        }
        // Unicorn loses the carry of the sum of two significands with the exponent 0.
        let is_sum = matches!(operation, 0 | 4 | 5) && (operation == 0) == (a.sign() == b.sign());
        if is_sum && a.exponent() == 0 && b.exponent() == 0 {
            let sign = if operation == 5 { b.high() } else { a.high() };
            return self.pack(F80::new(sign, a.significand().wrapping_add(b.significand())).unpack());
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
        self.pack(value)
    }

    fn update_error_summary(&mut self) {
        let masks = self.x87.read16(self.cpu, self.x87.control);
        if self.status & !masks & EXCEPTIONS != 0 {
            self.status |= ERROR_SUMMARY | BUSY;
        }
    }

    fn compare(&mut self, other: F80) {
        let bits = match compare(self.st(0), other) {
            Some(Ordering::Less) => C0,
            Some(Ordering::Equal) => C3,
            Some(Ordering::Greater) => 0,
            None => C0 | C2 | C3,
        };
        self.status = self.status & !(C0 | C2 | C3) | bits;
    }

    fn compare_to_flags(&mut self, other: F80) {
        let (zero, parity, carry) = match compare(self.st(0), other) {
            Some(Ordering::Less) => (0, 0, 1),
            Some(Ordering::Equal) => (1, 0, 0),
            Some(Ordering::Greater) => (0, 0, 0),
            None => (1, 1, 1),
        };
        self.cpu.write_var::<u8>(self.x87.zero, zero);
        self.cpu.write_var::<u8>(self.x87.parity, parity);
        self.cpu.write_var::<u8>(self.x87.carry, carry);
    }

    /// Run an instruction with a memory operand. Return whether it stores to memory.
    fn run_memory_instruction(&mut self, opcode: u8, reg: u8, operand: u128) -> bool {
        match get_memory_use(opcode, reg) {
            Some(MemoryUse::Load(MemoryKind::Word)) => {
                self.x87.write_control(self.cpu, operand as u16);
                false
            }
            Some(MemoryUse::Load(kind)) => {
                let value = match kind {
                    MemoryKind::F32 => F80::from_value(F32.unpack(operand as u32 as u64)),
                    MemoryKind::F64 => F80::from_value(F64.unpack(operand as u64)),
                    MemoryKind::F80 => F80(operand & ((1 << 80) - 1)),
                    MemoryKind::Bcd => read_bcd(operand),
                    _ => F80::from_value(Value::from_i64(read_integer(operand, kind))),
                };
                if opcode & 1 != 0 {
                    self.push(value);
                } else {
                    self.run_arithmetic(reg, value);
                }
                false
            }
            Some(MemoryUse::Store(kind)) => {
                let truncates = reg == 1;
                let rounding = if truncates { Rounding::Zero } else { self.control.rounding };
                let value = self.st(0).unpack();
                let integer =
                    |bits: u32| value.to_integer(bits, rounding).unwrap_or(i64::MIN >> (64 - bits)) as u128;
                let result = match kind {
                    MemoryKind::F32 => F32.pack(value, rounding, false) as u128,
                    MemoryKind::F64 => F64.pack(value, rounding, false) as u128,
                    MemoryKind::F80 => self.st(0).0,
                    MemoryKind::I16 => integer(16),
                    MemoryKind::I32 => integer(32),
                    MemoryKind::I64 => integer(64),
                    MemoryKind::Bcd => to_bcd(value, rounding),
                    MemoryKind::Word => {
                        let word = if opcode == 0xD9 { self.x87.control } else { self.x87.status };
                        self.x87.read16(self.cpu, word) as u128
                    }
                };
                self.cpu.write_var(self.x87.result, result);
                if kind != MemoryKind::Word && reg != 2 {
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
            2 => self.compare(value),
            3 => {
                self.compare(value);
                self.pop();
            }
            _ => {
                let result = self.compute(operation, self.st(0), value);
                self.set_st(0, result);
            }
        }
    }

    fn run_register_instruction(&mut self, opcode: u8, modrm: u8) {
        let (reg, index) = (modrm >> 3 & 7, (modrm & 7) as usize);
        match (opcode, reg) {
            (0xD8, _) => self.run_arithmetic(reg, self.st(index)),
            (0xDC | 0xDE, 2 | 3) => {
                self.compare(self.st(if modrm == 0xD9 && opcode == 0xDE { 1 } else { index }));
                if reg == 3 || opcode == 0xDE {
                    self.pop();
                }
                if reg == 3 && opcode == 0xDE {
                    self.pop();
                }
            }
            (0xDC | 0xDE, _) => {
                let result = self.compute(reg, self.st(0), self.st(index));
                self.set_st(index, result);
                if opcode == 0xDE {
                    self.pop();
                }
            }
            (0xD9, 0) => self.push(self.st(index)),
            (0xD9 | 0xDD | 0xDF, 1) => {
                let (a, b) = (self.st(0), self.st(index));
                self.set_st(0, b);
                self.set_st(index, a);
            }
            (0xD9, 3) | (0xDD | 0xDF, 2 | 3) => {
                self.set_st(index, self.st(0));
                if reg == 3 || opcode == 0xDF {
                    self.pop();
                }
            }
            (0xD9, 4..) => self.run_function(modrm),
            (0xDA | 0xDB, 0..=3) => {
                let flags = [self.x87.carry, self.x87.zero, self.x87.carry, self.x87.parity];
                let flag = |unit: &Self, register: VarNode| unit.cpu.read_var::<u8>(register) != 0;
                let holds = flag(self, flags[reg as usize]) || reg == 2 && flag(self, self.x87.zero);
                if holds == (opcode == 0xDA) {
                    self.set_st(0, self.st(index));
                }
            }
            (0xDA, _) => {
                self.compare(self.st(1));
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
                self.compare_to_flags(self.st(index));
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
                self.compare(self.st(index));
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
        const CONSTANTS: [F80; 7] = [
            F80::ONE,
            F80::new(0x4000, 0xD49A_784B_CD1B_8AFE),
            F80::new(0x3FFF, 0xB8AA_3B29_5C17_F0BC),
            F80::new(0x4000, 0xC90F_DAA2_2168_C235),
            F80::new(0x3FFD, 0x9A20_9A84_FBCF_F799),
            F80::new(0x3FFE, 0xB172_17F7_D1CF_79AC),
            F80::ZERO,
        ];
        let st0 = self.st(0);
        match modrm {
            0xE0 => self.set_st(0, F80(st0.0 ^ 1 << 79)),
            0xE1 => self.set_st(0, F80(st0.0 & !(1 << 79))),
            0xE4 => self.compare(F80::ZERO),
            0xE5 => self.examine(st0),
            0xE8..=0xEE => self.push(CONSTANTS[(modrm - 0xE8) as usize]),
            0xF0 => {
                let value = 2_f64.powf(self.st_f64(0)) - 1.0;
                self.set_st(0, F80::from_f64(value));
            }
            0xF1 | 0xF9 => {
                let value = self.st_f64(0) + if modrm == 0xF9 { 1.0 } else { 0.0 };
                if value > 0.0 {
                    let result = value.ln() / 2_f64.ln() * self.st_f64(1);
                    self.set_st(1, F80::from_f64(result));
                    self.pop();
                } else {
                    self.set_conditions(C2);
                }
            }
            0xF2 | 0xFB | 0xFE | 0xFF => self.run_trigonometric_function(modrm),
            0xF3 => {
                let result = self.st_f64(1).atan2(self.st_f64(0));
                self.set_st(1, F80::from_f64(result));
                self.pop();
            }
            0xF4 => self.extract(st0),
            0xF5 | 0xF8 => self.compute_remainder(modrm == 0xF5),
            0xF6 | 0xF7 => {
                self.move_top(if modrm == 0xF6 { 7 } else { 1 });
                self.set_conditions(0);
            }
            0xFA => {
                if st0.sign() {
                    self.set_conditions(C2);
                }
                let result =
                    if st0.is_unsupported() { F80::DEFAULT_NAN } else { self.pack(st0.unpack().sqrt()) };
                self.set_st(0, result);
            }
            0xFC => {
                let value = if st0.is_unsupported() { F80::DEFAULT_NAN } else { self.round(st0) };
                self.set_st(0, value);
            }
            0xFD => self.scale(st0),
            _ => {}
        }
    }

    fn round(&self, value: F80) -> F80 {
        // Unicorn does not round the number with only the integer bit and the exponent 0.
        if value.exponent() == 0 && value.significand() == 1 << 63 {
            return value;
        }
        F80::from_value(value.unpack().round(self.control.rounding))
    }

    fn examine(&mut self, value: F80) {
        let class = match (value.exponent(), value.significand()) {
            _ if self.tags >> (2 * self.physical(0)) & EMPTY == EMPTY => C0 | C3,
            (0x7FFF, significand) if significand << 1 == 0 && significand != 0 => C0 | C2,
            (0x7FFF, _) => C0,
            (0, 0) => C3,
            (0, _) => C2 | C3,
            _ => C2,
        };
        self.set_conditions(class | if value.sign() { C1 } else { 0 });
    }

    fn run_trigonometric_function(&mut self, modrm: u8) {
        let value = self.st_f64(0);
        if value.abs() > TRIGONOMETRIC_LIMIT {
            self.status |= C2;
            return;
        }
        let result = match modrm {
            0xF2 => value.tan(),
            0xFF => value.cos(),
            _ => value.sin(),
        };
        self.set_st(0, F80::from_f64(result));
        match modrm {
            0xF2 => self.push(F80::ONE),
            0xFB => self.push(F80::from_f64(value.cos())),
            _ => {}
        }
        self.status &= !C2;
    }

    fn extract(&mut self, value: F80) {
        if value.unpack().is_zero() {
            self.set_st(0, F80::new(0xFFFF, 1 << 63));
            self.push(value);
            return;
        }
        self.set_st(0, F80::from_value(Value::from_i64((value.exponent() - 0x3FFF) as i64)));
        self.push(F80::new(value.high() & 0x8000 | 0x3FFF, value.significand()));
    }

    fn scale(&mut self, value: F80) {
        let power = self.st(1);
        if power.is_unsupported() || value.is_unsupported() {
            self.set_st(0, F80::DEFAULT_NAN);
            return;
        }
        let result = match power.unpack() {
            power if power.is_nan() => F80::from_value(power),
            power => {
                let limit = if power.sign { i32::MIN } else { i32::MAX };
                let power = power.to_integer(32, Rounding::Zero).map_or(limit, |power| power as i32);
                self.pack(value.unpack().scale(power.clamp(-0x10000, 0x10000)))
            }
        };
        self.set_st(0, result);
    }

    /// Compute the partial remainder, with the quotient rounded to the nearest integer or to zero.
    fn compute_remainder(&mut self, is_nearest: bool) {
        let (a, b) = (self.st_f64(0), self.st_f64(1));
        if a.is_infinite() || a.is_nan() || b.is_nan() || b == 0.0 {
            self.set_st(0, F80::DEFAULT_NAN);
            self.set_conditions(0);
            return;
        }
        let difference = self.st(0).exponent() - self.st(1).exponent();
        if difference < 0 {
            self.set_conditions(0);
            return;
        }
        let result = if difference < 53 {
            let quotient = a / b;
            let quotient = if is_nearest { quotient.round_ties_even() } else { quotient.trunc() };
            let bits = quotient.abs() as i64;
            let mut conditions = 0;
            for (bit, condition) in [(4, C0), (2, C3), (1, C1)] {
                if bits & bit != 0 {
                    conditions |= condition;
                }
            }
            self.set_conditions(conditions);
            a - b * quotient
        } else {
            let bits = if is_nearest { 50 } else { 32 + difference % 32 };
            let factor = 2_f64.powf((difference - bits) as f64);
            self.status |= C2;
            let quotient = (a / b / factor).trunc();
            a - b * quotient * factor
        };
        self.set_st(0, F80::from_f64(result));
    }
}

fn compare(a: F80, b: F80) -> Option<Ordering> {
    if a.is_unsupported() || b.is_unsupported() {
        return None;
    }
    a.unpack().compare(b.unpack())
}
