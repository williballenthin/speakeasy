//! P-code for the integer instructions whose flags, order of memory accesses, or address computation the SLEIGH
//! specification does not have right.
//!
//! The manual of Intel leaves some flags undefined, for example the sign flag of a multiplication. The processors give
//! them a stable value, and packers depend on it. So these flags get the values that an Intel processor gives.
use icicle_cpu::{Cpu, ValueSource};
use pcode::{BranchHint, Op, Value, VarNode};

use super::{
    decode::{Decoded, OpcodeMap},
    emit::{Emitter, Operand, RAX, RBX, RCX, RDI, RDX, RSI, RSP},
};

/// An operation of `compute_bits`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BitOperation {
    SwapBytes,
    Checksum,
    Deposit,
    Extract,
}

/// An instruction whose p-code this module writes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IntegerInstruction {
    /// `rol`, `ror`, `rcl`, `rcr`, `shl`, `shr` and `sar`.
    Shift,
    DoubleShift,
    BitTest,
    BitScan,
    CompareExchange,
    /// `cmpxchg8b`.
    CompareExchangeWide,
    Exchange,
    /// `bswap` of a 16-bit register. Its result is undefined, and most processors give zero.
    SwapWord,
    String,
    TableLookup,
    Push,
    PushAll,
    PopAll,
    PushSegment(u8),
    PushFlags,
    PopFlags,
    PopOperand,
    DecimalAdjust,
    Enter,
    MoveFromSegment,
    AdjustPrivilegeLevel,
    /// `call` with a distance.
    Call,
    /// `jmp` and `call` with the target in an operand.
    IndirectJump,
    IndirectCall,
    /// `movbe`, `crc32`, `pdep` and `pext`.
    Bits(BitOperation),
}

impl IntegerInstruction {
    pub fn from_decoded(decoded: &Decoded) -> Option<Self> {
        use IntegerInstruction::*;

        if decoded.vex.is_some() {
            return match (decoded.map, decoded.opcode, decoded.repeat) {
                (OpcodeMap::Map38, 0xF5, Some(0xF2)) => Some(Bits(BitOperation::Deposit)),
                (OpcodeMap::Map38, 0xF5, Some(_)) => Some(Bits(BitOperation::Extract)),
                _ => None,
            };
        }
        let is_memory = decoded.is_memory();
        Some(match (decoded.map, decoded.opcode) {
            (OpcodeMap::OneByte, opcode) => match opcode {
                0x06 | 0x0E | 0x16 | 0x1E if !decoded.is_64bit => PushSegment(opcode >> 3),
                0x27 | 0x2F | 0x37 | 0x3F | 0xD4 | 0xD5 if !decoded.is_64bit => DecimalAdjust,
                0x50..=0x57 | 0x68 | 0x6A => Push,
                0x60 if !decoded.is_64bit => PushAll,
                0x61 if !decoded.is_64bit => PopAll,
                0x63 if !decoded.is_64bit => AdjustPrivilegeLevel,
                0x86 | 0x87 => Exchange,
                0x8C => MoveFromSegment,
                0x8F if decoded.reg() == 0 => PopOperand,
                0x9C => PushFlags,
                0x9D => PopFlags,
                0xA4..=0xA7 | 0xAA..=0xAF => String,
                0xC0 | 0xC1 | 0xD0..=0xD3 => Shift,
                0xC8 => Enter,
                0xD7 => TableLookup,
                0xE8 => Call,
                0xFF if decoded.reg() == 2 => IndirectCall,
                0xFF if decoded.reg() == 4 => IndirectJump,
                0xFF if decoded.reg() == 6 => Push,
                _ => return None,
            },
            (OpcodeMap::TwoByte, opcode) => match opcode {
                0xA0 | 0xA8 => PushSegment(4 + (opcode >> 3 & 1)),
                0xA3 | 0xAB | 0xB3 | 0xBB => BitTest,
                0xBA if decoded.reg() >= 4 => BitTest,
                0xA4 | 0xA5 | 0xAC | 0xAD => DoubleShift,
                0xB0 | 0xB1 => CompareExchange,
                0xBC | 0xBD => BitScan,
                0xC8..=0xCF if decoded.operand_size == 2 => SwapWord,
                0xC7 if is_memory && decoded.reg() == 1 => CompareExchangeWide,
                _ => return None,
            },
            (OpcodeMap::Map38, 0xF0 | 0xF1) => match decoded.repeat {
                Some(0xF2) => Bits(BitOperation::Checksum),
                None if is_memory => Bits(BitOperation::SwapBytes),
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// Whether the instruction is `and`, `or`, `xor` or `test`.
fn is_logic(decoded: &Decoded) -> bool {
    decoded.map == OpcodeMap::OneByte
        && match decoded.opcode {
            0x08..=0x0D | 0x20..=0x25 | 0x30..=0x35 | 0x84 | 0x85 | 0xA8 | 0xA9 => true,
            0x80..=0x83 => matches!(decoded.reg(), 1 | 4 | 6),
            0xF6 | 0xF7 => decoded.reg() < 2,
            _ => false,
        }
}

/// Get the register with the lower half of the product of a multiplication.
fn get_product(decoded: &Decoded) -> Option<(u8, u8)> {
    match (decoded.map, decoded.opcode, decoded.reg()) {
        (OpcodeMap::OneByte, 0xF6, 4 | 5) => Some((RAX, 1)),
        (OpcodeMap::OneByte, 0xF7, 4 | 5) => Some((RAX, decoded.operand_size)),
        (OpcodeMap::OneByte, 0x69 | 0x6B, _) | (OpcodeMap::TwoByte, 0xAF, _) => {
            Some((decoded.reg_index(), decoded.operand_size))
        }
        _ => None,
    }
}

/// Whether the instruction is a branch with a distance that sets only the lower 16 bits of the instruction pointer, and
/// clears the others.
pub fn is_short_pointer_branch(decoded: &Decoded) -> bool {
    decoded.is_relative_branch() && !decoded.is_64bit && decoded.operand_size == 2
}

/// Whether R12D is the index of the memory operand, and there is no base.
pub fn has_only_r12d(decoded: &Decoded) -> bool {
    decoded.address_size == 4
        && decoded.memory.is_some_and(|memory| memory.base.is_none() && memory.index == Some(12))
}

impl Emitter<'_> {
    /// Set the flags that the SLEIGH specification leaves as they are.
    pub fn complete_flags(&mut self) {
        let flags = self.registers.flags;
        if let Some((index, size)) = get_product(&self.decoded) {
            let product = self.register(index, size);
            self.set_result_flags(product);
            self.clear(&[flags.zero, flags.adjust]);
        } else if is_logic(&self.decoded) {
            self.clear(&[flags.adjust]);
        } else if self.decoded.vex.is_some() && self.decoded.map == OpcodeMap::Map38 {
            match (self.decoded.opcode, self.decoded.repeat) {
                // `andn`, `blsr`, `blsmsk`, `blsi` and `bzhi`.
                (0xF2 | 0xF3, _) | (0xF5, None) => self.clear(&[flags.adjust, flags.parity]),
                // `bextr`.
                (0xF7, None) if !self.decoded.has_operand_prefix => {
                    self.clear(&[flags.adjust, flags.parity, flags.sign])
                }
                _ => {}
            }
        }
    }

    fn clear(&mut self, flags: &[VarNode]) {
        flags.iter().for_each(|flag| self.copy(*flag, 0_u8));
    }

    /// Correct the target in the p-code of the SLEIGH specification for a branch that clears the upper half of the
    /// instruction pointer.
    pub fn complete_short_branch(&mut self) {
        if !is_short_pointer_branch(&self.decoded) {
            return;
        }
        let next = self.next_address();
        let target = self.branch_target();
        for op in &mut self.block.instructions {
            if let (Op::Branch(_), [condition, Value::Const(old, size)]) = (op.op, op.inputs.get())
                && old != next
            {
                *op = (op.op, (condition, Value::Const(target, size))).into();
            }
        }
    }

    /// Get the target of a branch with a distance.
    fn branch_target(&self) -> u64 {
        let target = self.next_address().wrapping_add(self.decoded.immediate as u64);
        let size = if is_short_pointer_branch(&self.decoded) { 2 } else { self.pointer_size() };
        self.constant(target, size).as_u64()
    }

    /// Correct the address of a memory operand of 32 bits in 64-bit code. The SLEIGH specification extends its sign,
    /// and a processor extends it with zeros.
    pub fn complete_address(&mut self) {
        let has_register =
            self.decoded.memory.is_some_and(|memory| memory.base.is_some() || memory.index.is_some());
        if !self.decoded.is_64bit || self.decoded.address_size != 4 || !has_register {
            return;
        }
        if has_only_r12d(&self.decoded) {
            let [r12d, r13d] = [12, 13].map(|index| self.registers.general[index].truncate(4));
            let product =
                |op: &&mut pcode::Instruction| op.op == Op::IntMul && op.inputs.first() == r13d.into();
            if let Some(op) = self.block.instructions.iter_mut().find(product) {
                op.inputs = (r12d, op.inputs.second()).into();
            }
        }
        // The address comes first. An address without a register is a constant.
        if let Some(op) = self.block.instructions.iter_mut().find(|op| op.op == Op::SignExtend) {
            op.op = Op::ZeroExtend;
        }
    }

    pub fn emit_integer(&mut self, instruction: IntegerInstruction, decimal_helper: u16) {
        match instruction {
            IntegerInstruction::Shift => self.emit_shift(),
            IntegerInstruction::DoubleShift => self.emit_double_shift(),
            IntegerInstruction::BitTest => self.emit_bit_test(),
            IntegerInstruction::BitScan => self.emit_bit_scan(),
            IntegerInstruction::CompareExchange => self.emit_compare_exchange(),
            IntegerInstruction::CompareExchangeWide => self.emit_compare_exchange_wide(),
            IntegerInstruction::Exchange => self.emit_exchange(),
            IntegerInstruction::SwapWord => self.set_register(self.decoded.opcode_register(), 0_u16),
            IntegerInstruction::String => self.emit_string(),
            IntegerInstruction::TableLookup => self.emit_table_lookup(),
            IntegerInstruction::Push => self.emit_push(),
            IntegerInstruction::PushAll => self.emit_push_all(),
            IntegerInstruction::PopAll => self.emit_pop_all(),
            IntegerInstruction::PushSegment(segment) => {
                let value = self.extend(self.registers.segments[segment as usize], self.decoded.stack_size());
                self.push(value);
            }
            IntegerInstruction::PushFlags => self.emit_push_flags(),
            IntegerInstruction::PopFlags => self.emit_pop_flags(),
            IntegerInstruction::PopOperand => self.emit_pop_operand(),
            IntegerInstruction::DecimalAdjust => self.emit_decimal_adjust(decimal_helper),
            IntegerInstruction::Enter => self.emit_enter(),
            IntegerInstruction::MoveFromSegment => self.emit_move_from_segment(),
            IntegerInstruction::AdjustPrivilegeLevel => self.emit_adjust_privilege_level(),
            IntegerInstruction::Call => self.emit_call(),
            IntegerInstruction::IndirectJump => self.emit_indirect_branch(false),
            IntegerInstruction::IndirectCall => self.emit_indirect_branch(true),
            IntegerInstruction::Bits(_) => unreachable!("the operation needs another helper"),
        }
    }

    /// Get the size of the operand. The lowest bit of the opcode selects one byte or the operand size.
    fn width(&self) -> u8 {
        if self.decoded.opcode & 1 == 0 { 1 } else { self.decoded.operand_size }
    }

    /// Get the number of bits to shift, the lower bits of the count. If it is in a register, the condition of `select`
    /// tells if it is not zero.
    fn shift_count(&mut self, count: Option<u8>, size: u8, divisor: Option<u8>) -> Value {
        let mask = if size == 8 { 0x3F } else { 0x1F };
        if let Some(count) = count {
            let count = count & mask;
            return divisor.map_or(count, |divisor| count % divisor).into();
        }
        let mut count = self.compute(1, Op::IntAnd, self.registers.general[RCX as usize].truncate(1), mask);
        if let Some(divisor) = divisor {
            count = self.compute(1, Op::IntRem, count, divisor);
        }
        let is_shifted = self.compute(1, Op::IntNotEqual, count, 0_u8);
        self.set_condition(is_shifted);
        count.into()
    }

    /// Give the flags new values if the shift count is not zero.
    fn set_shift_flags(&mut self, count: Value, values: &[(VarNode, Value)]) {
        if let Value::Const(count, _) = count {
            if count != 0 {
                values.iter().for_each(|(flag, value)| self.copy(*flag, *value));
            }
            return;
        }
        for (flag, value) in values {
            let value = self.select(*value, *flag);
            self.copy(*flag, value);
        }
    }

    fn get_bit(&mut self, value: VarNode, bit: impl Into<Value>) -> VarNode {
        let shifted = self.compute(value.size, Op::IntRight, value, bit);
        self.compute(1, Op::IntAnd, shifted.truncate(1), 1_u8)
    }

    /// Get the overflow flag of a shift or a rotation: if the first of its steps by one bit changes the highest bit.
    /// `incoming` is the bit that a step to the right moves to the highest bit.
    fn get_shift_overflow(&mut self, value: VarNode, is_left: bool, incoming: impl Into<Value>) -> VarNode {
        let bits = 8 * value.size;
        let top = self.get_bit(value, bits - 1);
        let next = if is_left { self.get_bit(value, bits - 2).into() } else { incoming.into() };
        self.compute(1, Op::IntXor, top, next)
    }

    /// Set the flags of a shift. `previous` is the operand after a shift by one bit less than `result`.
    fn finish_shift(
        &mut self,
        count: Value,
        previous: VarNode,
        result: VarNode,
        overflow: VarNode,
        is_left: bool,
    ) {
        let flags = self.registers.flags;
        let carry = self.get_bit(previous, if is_left { 8 * previous.size - 1 } else { 0 });
        let (zero, sign) = (self.is_zero(result), self.is_negative(result));
        let parity = self.has_even_parity(result);
        self.set_shift_flags(
            count,
            &[
                (flags.carry, carry.into()),
                (flags.overflow, overflow.into()),
                (flags.adjust, 0_u8.into()),
                (flags.zero, zero.into()),
                (flags.sign, sign.into()),
                (flags.parity, parity.into()),
            ],
        );
    }

    fn subtract_one(&mut self, count: Value) -> Value {
        match count {
            Value::Const(count, size) => Value::Const(count.saturating_sub(1), size),
            _ => {
                let previous = self.compute(1, Op::IntSub, count, 1_u8);
                self.compute(1, Op::IntAnd, previous, 0x3F_u8).into()
            }
        }
    }

    fn emit_shift(&mut self) {
        let size = self.width();
        let count = match self.decoded.opcode {
            0xC0 | 0xC1 => Some(self.decoded.immediate as u8),
            0xD0 | 0xD1 => Some(1),
            _ => None,
        };
        // The rotation of a byte or a word with the carry flag starts again after all bits.
        let divisor = (matches!(self.decoded.reg(), 2 | 3) && size < 4).then_some(8 * size + 1);
        let count = self.shift_count(count, size, divisor);
        let operand = self.operand();
        let value = self.read(operand, size);
        match self.decoded.reg() {
            0 | 1 => return self.emit_rotate(operand, value, count),
            2 | 3 => return self.emit_rotate_with_carry(operand, value, count),
            _ => {}
        }
        let (op, is_left) = match self.decoded.reg() {
            5 => (Op::IntRight, false),
            7 => (Op::IntSignedRight, false),
            _ => (Op::IntLeft, true),
        };
        let wide_size = size.max(4);
        let wide = if op == Op::IntSignedRight && size < wide_size {
            self.convert(wide_size, Op::SignExtend, value)
        } else {
            self.extend(value, wide_size)
        };
        let previous_count = self.subtract_one(count);
        let previous = self.compute(wide_size, op, wide, previous_count).truncate(size);
        let result = self.compute(wide_size, op, wide, count).truncate(size);
        let incoming =
            if op == Op::IntSignedRight { self.is_negative(value).into() } else { Value::from(0_u8) };
        let overflow = self.get_shift_overflow(value, is_left, incoming);
        self.write(operand, result);
        self.finish_shift(count, previous, result, overflow, is_left);
    }

    fn emit_rotate(&mut self, operand: Operand, value: VarNode, count: Value) {
        let (size, flags) = (value.size, self.registers.flags);
        let is_left = self.decoded.reg() == 0;
        let bits = 8 * size;
        let amount = self.compute(1, Op::IntAnd, count, bits - 1);
        let opposite = self.compute(1, Op::IntSub, bits, amount);
        let opposite = self.compute(1, Op::IntAnd, opposite, bits - 1);
        let (left, right) = if is_left { (amount, opposite) } else { (opposite, amount) };
        let high = self.compute(size, Op::IntLeft, value, left);
        let low = self.compute(size, Op::IntRight, value, right);
        let result = self.compute(size, Op::IntOr, high, low);
        let carry = self.get_bit(result, if is_left { 0 } else { bits - 1 });
        let lowest = self.get_bit(value, 0_u8);
        let overflow = self.get_shift_overflow(value, is_left, lowest);
        // A rotation of a register by a constant keeps the overflow flag, but not a rotation by one bit.
        let keeps_overflow = matches!(count, Value::Const(2.., _)) && matches!(operand, Operand::Register(_));
        let overflow = if keeps_overflow { flags.overflow } else { overflow };
        self.write(operand, result);
        self.set_shift_flags(count, &[(flags.carry, carry.into()), (flags.overflow, overflow.into())]);
    }

    fn emit_rotate_with_carry(&mut self, operand: Operand, value: VarNode, count: Value) {
        let (size, flags) = (value.size, self.registers.flags);
        let is_left = self.decoded.reg() == 2;
        let bits = 8 * size;
        // The parts on both sides of the carry. The distances are smaller than the size if the count is not zero.
        let previous = self.subtract_one(count);
        let rest = self.compute(1, Op::IntSub, bits - 1, previous);
        let rest = self.compute(1, Op::IntAnd, rest, 0x3F_u8);
        let (near, far) = if is_left { (Op::IntLeft, Op::IntRight) } else { (Op::IntRight, Op::IntLeft) };
        let shifted = self.compute(size, near, value, previous);
        let carry_index = if is_left { bits - 1 } else { 0 };
        let new_carry = self.get_bit(shifted, carry_index);
        let first = self.compute(size, near, shifted, 1_u8);
        let second = self.compute(size, far, value, 1_u8);
        let second = self.compute(size, far, second, rest);
        let carry = self.extend(flags.carry, size);
        let carry = self.compute(size, Op::IntLeft, carry, if is_left { previous } else { rest.into() });
        let result = self.compute(size, Op::IntOr, first, second);
        let result = self.compute(size, Op::IntOr, result, carry);
        let result = match count {
            Value::Const(0, _) => value,
            Value::Const(..) => result,
            Value::Var(_) => self.select(result, value),
        };
        let overflow = self.get_shift_overflow(value, is_left, flags.carry);
        self.write(operand, result);
        self.set_shift_flags(count, &[(flags.carry, new_carry.into()), (flags.overflow, overflow.into())]);
    }

    fn emit_double_shift(&mut self) {
        let size = self.decoded.operand_size;
        let is_left = self.decoded.opcode < 0xA8;
        let count = (self.decoded.opcode & 1 == 0).then_some(self.decoded.immediate as u8);
        let count = self.shift_count(count, size, None);
        let previous_count = self.subtract_one(count);
        let operand = self.operand();
        let value = self.read(operand, size);
        let filler = self.register(self.decoded.reg_index(), size);
        let op = if is_left { Op::IntLeft } else { Op::IntRight };
        let (previous, result) = if size == 8 {
            let previous = self.compute(8, op, value, previous_count);
            let first = self.compute(8, op, value, count);
            let rest = self.compute(1, Op::IntSub, 63_u8, previous_count);
            let opposite = if is_left { Op::IntRight } else { Op::IntLeft };
            let second = self.compute(8, opposite, filler, rest);
            // The other operand has no part in the result if the count is zero. A shift by 64 bits is not possible.
            let second = match count {
                Value::Const(0, _) => return self.write(operand, value),
                Value::Const(..) => second,
                Value::Var(_) => self.select(second, 0_u64),
            };
            (previous, self.compute(8, Op::IntOr, first, second))
        } else {
            // The operands are parts of one value of 8 bytes. With 2 bytes, the first operand comes in again after
            // the second operand.
            let half = 32_u8;
            let parts: &[(VarNode, u8)] = match (size, is_left) {
                (2, _) => &[(value, 0), (filler, 16), (value, half)],
                (_, true) => &[(filler, 0), (value, half)],
                (_, false) => &[(value, 0), (filler, half)],
            };
            let mut joined = self.extend(parts[0].0, 8);
            for (part, position) in &parts[1..] {
                let part = self.extend(*part, 8);
                let part = self.compute(8, Op::IntLeft, part, *position);
                joined = self.compute(8, Op::IntOr, joined, part);
            }
            let start = if is_left { half / 8 } else { 0 };
            let previous = self.compute(8, op, joined, previous_count).slice(start, size);
            (previous, self.compute(8, op, joined, count).slice(start, size))
        };
        let incoming = self.get_bit(filler, 0_u8);
        let overflow = self.get_shift_overflow(value, is_left, incoming);
        self.write(operand, result);
        self.finish_shift(count, previous, result, overflow, is_left);
    }

    fn emit_bit_test(&mut self) {
        let size = self.decoded.operand_size;
        let bits = 8 * size;
        let has_immediate = self.decoded.opcode == 0xBA;
        let action = if has_immediate { self.decoded.reg() & 3 } else { self.decoded.opcode >> 3 & 3 };
        let (bit, operand) = if has_immediate {
            (Value::from(self.decoded.immediate as u8 & (bits - 1)), self.operand())
        } else {
            let index = self.register(self.decoded.reg_index(), size);
            let bit = self.compute(1, Op::IntAnd, index.truncate(1), bits - 1);
            let operand = if self.decoded.is_memory() {
                // The index selects an element before or after the address too.
                let address = self.operand_offset();
                let shift = size.trailing_zeros() as u8;
                let element = self.compute(size, Op::IntSignedRight, index, 3 + shift);
                let offset = match address.size() {
                    wide if wide > size => self.convert(wide, Op::SignExtend, element),
                    wide => element.truncate(wide),
                };
                let offset = self.compute(offset.size, Op::IntLeft, offset, shift);
                let address = self.compute(offset.size, Op::IntAdd, address, offset);
                Operand::Memory(self.linear_address(address.into()))
            } else {
                self.operand()
            };
            (bit.into(), operand)
        };
        let value = self.read(operand, size);
        let carry = self.get_bit(value, bit);
        if action != 0 {
            let mask = self.compute(size, Op::IntLeft, Value::Const(1, size), bit);
            let result = match action {
                1 => self.compute(size, Op::IntOr, value, mask),
                2 => {
                    let mask = self.convert(size, Op::IntNot, mask);
                    self.compute(size, Op::IntAnd, value, mask)
                }
                _ => self.compute(size, Op::IntXor, value, mask),
            };
            self.write(operand, result);
        }
        self.copy(self.registers.flags.carry, carry);
    }

    /// `bsf` and `bsr`, or `tzcnt` and `lzcnt`.
    fn emit_bit_scan(&mut self) {
        let (size, flags) = (self.decoded.operand_size, self.registers.flags);
        let bits = 8 * size as u64;
        let is_forward = self.decoded.opcode == 0xBC;
        let is_count = self.decoded.repeat == Some(0xF3);
        let operand = self.operand();
        let value = self.read(operand, size);
        let is_zero = self.is_zero(value);
        let number = if is_forward {
            // The bits below the lowest bit that is set.
            let below = self.compute(size, Op::IntSub, value, Value::Const(1, size));
            let inverse = self.convert(size, Op::IntNot, value);
            let mask = self.compute(size, Op::IntAnd, below, inverse);
            self.convert(size, Op::IntCountOnes, mask)
        } else {
            self.convert(size, Op::IntCountLeadingZeroes, value)
        };
        self.clear(&[flags.adjust, flags.overflow, flags.sign]);
        if is_count {
            self.clear(&[flags.parity]);
            self.copy(flags.carry, is_zero);
            let is_first = self.is_zero(number);
            self.copy(flags.zero, is_first);
            return self.set_register(self.decoded.reg_index(), number);
        }
        let index = if is_forward {
            number
        } else {
            self.compute(size, Op::IntSub, Value::Const(bits - 1, size), number)
        };
        // The parity flag is that of the index, or of zero if the operand is zero.
        let parity = self.has_even_parity(index);
        self.block.push((flags.parity, Op::IntOr, parity, is_zero));
        self.clear(&[flags.carry]);
        self.copy(flags.zero, is_zero);
        // If the operand is zero, the instruction does not write the register, also not the upper half.
        let destination = self.decoded.reg_index();
        let register = if size == 2 {
            self.register(destination, 2)
        } else {
            self.registers.general[destination as usize]
        };
        let index = self.extend(index, register.size);
        self.set_condition(is_zero);
        let result = self.select(register, index);
        self.copy(register, result);
    }

    fn emit_compare_exchange(&mut self) {
        let size = self.width();
        let operand = self.operand();
        let new = self.read(Operand::Register(self.decoded.reg_index()), size);
        let accumulator = self.read(Operand::Register(RAX), size);
        let old = self.read(operand, size);
        let is_equal = self.compute(1, Op::IntEqual, accumulator, old);
        self.set_condition(is_equal);
        // The instruction writes memory also if the values are different.
        if self.decoded.is_memory() {
            let stored = self.select(new, old);
            self.write(operand, stored);
        }
        // Only the register that gets another value changes. A change of 4 bytes clears the upper half in 64-bit code.
        let full_size = if size == 4 { self.pointer_size() } else { size };
        let register = self.register(RAX, full_size);
        let value = self.extend(old, full_size);
        let value = self.select(register, value);
        self.copy(register, value);
        if !self.decoded.is_memory() {
            let register = self.register(self.decoded.rm(), full_size);
            let value = self.extend(new, full_size);
            let value = self.select(value, register);
            self.copy(register, value);
        }
        self.compare(accumulator, old);
    }

    fn emit_compare_exchange_wide(&mut self) {
        const HALF: u8 = 4;
        const SIZE: u8 = 2 * HALF;

        let operand = self.operand();
        let pair = |emitter: &mut Self, high: u8, low: u8| {
            let output = emitter.block.alloc_tmp(SIZE);
            emitter.copy(output.slice(0, HALF), emitter.register(low, HALF));
            emitter.copy(output.slice(HALF, HALF), emitter.register(high, HALF));
            output
        };
        let expected = pair(self, RDX, RAX);
        let new = pair(self, RCX, RBX);
        let old = self.read(operand, SIZE);
        let halves =
            [0, HALF].map(|at| self.compute(HALF, Op::IntXor, expected.slice(at, HALF), old.slice(at, HALF)));
        let difference = self.compute(HALF, Op::IntOr, halves[0], halves[1]);
        let is_equal = self.is_zero(difference);
        self.set_condition(is_equal);
        let stored = self.block.alloc_tmp(SIZE);
        for at in [0, HALF] {
            let part = self.select(new.slice(at, HALF), old.slice(at, HALF));
            self.copy(stored.slice(at, HALF), part);
        }
        self.write(operand, stored);
        for (index, at) in [(RAX, 0), (RDX, HALF)] {
            let register = self.registers.general[index as usize];
            let value = self.extend(old.slice(at, HALF), register.size);
            let value = self.select(register, value);
            self.copy(register, value);
        }
        self.copy(self.registers.flags.zero, is_equal);
    }

    fn emit_exchange(&mut self) {
        let size = self.width();
        let operand = self.operand();
        let new = self.read(Operand::Register(self.decoded.reg_index()), size);
        let old = self.read(operand, size);
        self.write(operand, new);
        self.set_register(self.decoded.reg_index(), old);
    }

    /// Add a value to a register that holds an offset of an address.
    fn advance(&mut self, index: u8, step: VarNode) {
        let size = self.decoded.address_size;
        let sum = self.compute(size, Op::IntAdd, self.register(index, size), step.truncate(size));
        self.set_register(index, sum);
    }

    fn emit_string(&mut self) {
        let size = self.width();
        let address_size = self.decoded.address_size;
        let flags = self.registers.flags;
        let repeat = self.decoded.repeat;
        let counter = self.registers.general[RCX as usize].truncate(address_size);
        if repeat.is_some() {
            let is_done = self.is_zero(counter);
            self.skip_rest_if(is_done);
        }

        let source = self.registers.general[RSI as usize].truncate(address_size);
        let destination = self.registers.general[RDI as usize].truncate(address_size);
        let source_address = self.linear_address(source.into());
        // The destination is in ES, and an override does not change it.
        let destination_address = Operand::Memory(match destination.size {
            size if size < self.pointer_size() => self.extend(destination, self.pointer_size()).into(),
            _ => destination.into(),
        });
        let accumulator = self.register(RAX, size);
        let (uses_source, uses_destination, compares) = match self.decoded.opcode & 0xFE {
            0xA4 => {
                let value = self.read(Operand::Memory(source_address), size);
                self.write(destination_address, value);
                (true, true, false)
            }
            0xA6 => {
                let second = self.read(destination_address, size);
                let first = self.read(Operand::Memory(source_address), size);
                self.compare(first, second);
                (true, true, true)
            }
            0xAA => {
                self.write(destination_address, accumulator);
                (false, true, false)
            }
            0xAC => {
                let value = self.read(Operand::Memory(source_address), size);
                self.set_register(RAX, value);
                (true, false, false)
            }
            _ => {
                let value = self.read(destination_address, size);
                self.compare(accumulator, value);
                (false, true, true)
            }
        };

        // The step is `size`, or `-size` if the direction flag is set.
        let direction = self.extend(flags.direction, address_size);
        let twice =
            self.compute(address_size, Op::IntMul, direction, Value::Const(2 * size as u64, address_size));
        let step = self.compute(address_size, Op::IntSub, Value::Const(size as u64, address_size), twice);
        if uses_source {
            self.advance(RSI, step);
        }
        if uses_destination {
            self.advance(RDI, step);
        }
        let Some(repeat) = repeat else { return };
        let rest = self.compute(address_size, Op::IntSub, counter, Value::Const(1, address_size));
        self.set_register(RCX, rest);
        if compares {
            let ends = self.compute(1, Op::IntEqual, flags.zero, (repeat == 0xF2) as u8);
            self.skip_rest_if(ends);
        }
        self.repeat();
    }

    fn emit_table_lookup(&mut self) {
        let size = self.decoded.address_size;
        let base = self.registers.general[RBX as usize].truncate(size);
        let index = self.extend(self.registers.general[RAX as usize].truncate(1), size);
        let offset = self.compute(size, Op::IntAdd, base, index);
        let address = self.linear_address(offset.into());
        let value = self.read(Operand::Memory(address), 1);
        self.set_register(RAX, value);
    }

    fn emit_push(&mut self) {
        let size = self.decoded.stack_size();
        let value: Value = match self.decoded.opcode {
            0x68 | 0x6A => self.constant(self.decoded.immediate as u64, size),
            0xFF => {
                let operand = self.operand();
                self.read(operand, size).into()
            }
            _ => self.register(self.decoded.opcode_register(), size).into(),
        };
        self.push(value);
    }

    fn emit_push_all(&mut self) {
        let size = self.decoded.stack_size();
        for i in 0..8 {
            let address = self.stack_address((i as i64 - 8) * size as i64);
            self.store(address, self.registers.general[7 - i].truncate(size));
        }
        self.move_stack_pointer(-8 * size as i64);
    }

    fn emit_pop_all(&mut self) {
        let size = self.decoded.stack_size();
        for i in (0..8).filter(|i| 7 - i != RSP) {
            let address = self.stack_address(i as i64 * size as i64);
            let value = self.read(Operand::Memory(address), size);
            self.set_register(7 - i, value);
        }
        self.move_stack_pointer(8 * size as i64);
    }

    fn emit_push_flags(&mut self) {
        let size = self.decoded.stack_size();
        // Bit 1 is always set.
        let mut value = self.extend(2_u32, 4);
        for (bit, _, flag) in &self.registers.all_flags {
            let part = self.extend(*flag, 4);
            let part = self.compute(4, Op::IntLeft, part, *bit);
            value = self.compute(4, Op::IntOr, value, part);
        }
        let value = if size > 4 { self.extend(value, size) } else { value.truncate(size) };
        self.push(value);
    }

    fn emit_pop_flags(&mut self) {
        let size = self.decoded.stack_size();
        let address = self.stack_address(0);
        let value = self.read(Operand::Memory(address), size);
        for (bit, count, flag) in &self.registers.all_flags {
            if *bit < 8 * size {
                let part = self.compute(size, Op::IntRight, value, *bit);
                self.block.push((*flag, Op::IntAnd, part.truncate(1), (1_u8 << count) - 1));
            }
        }
        self.move_stack_pointer(size as i64);
    }

    fn emit_pop_operand(&mut self) {
        let size = self.decoded.stack_size();
        let stack_address = self.stack_address(0);
        let value = self.read(Operand::Memory(stack_address), size);
        if !self.decoded.is_memory() {
            self.move_stack_pointer(size as i64);
            return self.set_register(self.decoded.rm(), value);
        }
        // An address relative to the stack pointer uses its value after the pop.
        if let Some(memory) = &mut self.decoded.memory
            && memory.base == Some(RSP)
            && self.decoded.address_size > 2
        {
            memory.displacement += size as i64;
        }
        let operand = self.operand();
        self.write(operand, value);
        self.move_stack_pointer(size as i64);
    }

    fn emit_enter(&mut self) {
        const RBP: u8 = 5;

        let size = self.decoded.stack_size();
        let pointer_size = self.pointer_size();
        let step = size as i64;
        let level = (self.decoded.second_immediate & 31) as i64;
        let frame = self.block.alloc_tmp(pointer_size);
        let address = self.stack_address(-step);
        self.copy(frame, address);
        self.store(frame.into(), self.registers.general[RBP as usize].truncate(size));
        let at = |emitter: &mut Self, base: VarNode, offset: i64| {
            let offset = emitter.constant(offset as u64, pointer_size).as_u64();
            emitter.offset(base.into(), offset)
        };
        for i in 1..level {
            let source = at(self, self.registers.general[RBP as usize], -step * i);
            let value = self.read(Operand::Memory(source), size);
            let target = at(self, frame, -step * i);
            self.store(target, value);
        }
        if level != 0 {
            let target = at(self, frame, -step * level);
            self.store(target, frame.truncate(size));
        }
        let stack = at(self, frame, -(self.decoded.immediate as u16 as i64) - step * level);
        self.copy(self.registers.general[RBP as usize], frame);
        self.copy(self.registers.general[RSP as usize], stack);
    }

    fn emit_move_from_segment(&mut self) {
        let operand = self.operand();
        let size = if self.decoded.is_memory() { 2 } else { self.decoded.operand_size };
        let value = self.extend(self.registers.segments[self.decoded.reg() as usize], size);
        self.write(operand, value);
    }

    fn emit_adjust_privilege_level(&mut self) {
        let operand = self.operand();
        let value = self.read(operand, 2);
        let source = self.register(self.decoded.reg_index(), 2);
        let level = self.compute(2, Op::IntAnd, value, 3_u16);
        let wanted = self.compute(2, Op::IntAnd, source, 3_u16);
        let is_lower = self.compute(1, Op::IntLess, level, wanted);
        let base = self.compute(2, Op::IntAnd, value, !3_u16);
        let adjusted = self.compute(2, Op::IntOr, base, wanted);
        self.set_condition(is_lower);
        let result = self.select(adjusted, value);
        self.write(operand, result);
        self.copy(self.registers.flags.zero, is_lower);
    }

    fn push_next_address(&mut self) {
        self.push(self.constant(self.next_address(), self.decoded.stack_size()));
    }

    fn emit_call(&mut self) {
        self.push_next_address();
        let target = self.branch_target();
        // The lifter continues after a jump to the next instruction, but a call ends the block.
        let hint = if target == self.next_address() { BranchHint::Jump } else { BranchHint::Call };
        self.block.push((Op::Branch(hint), (1_u8, self.code_address(target))));
    }

    fn emit_indirect_branch(&mut self, is_call: bool) {
        let size = self.decoded.stack_size();
        let operand = self.operand();
        let target = self.read(operand, size);
        let target = self.extend(target, self.pointer_size());
        if is_call {
            self.push_next_address();
        }
        let hint = if is_call { BranchHint::Call } else { BranchHint::Jump };
        self.block.push((Op::Branch(hint), (1_u8, target)));
    }

    pub fn emit_bits(&mut self, operation: BitOperation, helper: u16) {
        let decoded = self.decoded;
        let mut size = decoded.operand_size;
        let operand = self.operand();
        let destination = decoded.reg_index();
        let (first, second): (Value, Value) = match operation {
            BitOperation::SwapBytes if decoded.opcode == 0xF1 => {
                (self.extend(self.register(destination, size), 8).into(), 0_u64.into())
            }
            BitOperation::SwapBytes => {
                let value = self.read(operand, size);
                (self.extend(value, 8).into(), 0_u64.into())
            }
            BitOperation::Checksum => {
                size = if decoded.opcode == 0xF0 { 1 } else { size };
                let value = self.read(operand, size);
                let checksum = self.extend(self.register(destination, 4), 8);
                (checksum.into(), self.extend(value, 8).into())
            }
            BitOperation::Deposit | BitOperation::Extract => {
                let mask = self.read(operand, size);
                let register = decoded.vex.map_or(0, |vex| vex.register);
                let source = self.extend(self.register(register, size), 8);
                (source.into(), self.extend(mask, 8).into())
            }
        };
        self.block.push((Op::Arg(0), Value::Const(operation as u64 | (size as u64) << 8, 2)));
        let output = self.block.alloc_tmp(8);
        self.block.push((output, Op::PcodeOp(helper), (first, second)));
        match operation {
            BitOperation::SwapBytes if decoded.opcode == 0xF1 => self.write(operand, output.truncate(size)),
            BitOperation::Checksum => {
                let size = decoded.operand_size.max(4);
                self.set_register(destination, output.truncate(size));
            }
            _ => self.set_register(destination, output.truncate(size)),
        }
    }

    fn emit_decimal_adjust(&mut self, helper: u16) {
        let flags = self.registers.flags;
        let accumulator = self.registers.general[RAX as usize].truncate(2);
        let instruction = self.decoded.opcode as u64 | (self.decoded.immediate as u8 as u64) << 8;
        self.block.push((Op::Arg(0), Value::Const(instruction, 2)));
        let inputs = self.block.alloc_tmp(4);
        self.copy(inputs.slice(0, 2), accumulator);
        self.copy(inputs.slice(2, 1), flags.carry);
        self.copy(inputs.slice(3, 1), flags.adjust);
        let output = self.block.alloc_tmp(8);
        self.block.push((output, Op::PcodeOp(helper), (inputs, 0_u8)));
        self.copy(accumulator, output.slice(0, 2));
        self.copy(flags.carry, output.slice(2, 1));
        self.copy(flags.adjust, output.slice(3, 1));
        self.copy(flags.overflow, output.slice(4, 1));
        self.set_result_flags(accumulator.truncate(1));
    }
}

/// Run a `BitOperation`. The first argument has its number and the size of the operand.
pub fn compute_bits(cpu: &mut Cpu, output: VarNode, inputs: [Value; 2]) {
    const POLYNOMIAL: u32 = 0x82F6_3B78;

    let [operation, size, ..] = cpu.args[0].to_le_bytes();
    let (a, b) = (cpu.read::<u64>(inputs[0]), cpu.read::<u64>(inputs[1]));
    let set_bits = (0..64).filter(|bit| b >> bit & 1 != 0).enumerate();
    let result = match operation {
        _ if operation == BitOperation::SwapBytes as u8 => a.swap_bytes() >> (64 - 8 * size as u32),
        _ if operation == BitOperation::Checksum as u8 => {
            b.to_le_bytes()[..size as usize].iter().fold(a as u32, |checksum, byte| {
                (0..8).fold(checksum ^ *byte as u32, |checksum, _| {
                    checksum >> 1 ^ if checksum & 1 != 0 { POLYNOMIAL } else { 0 }
                })
            }) as u64
        }
        _ if operation == BitOperation::Deposit as u8 => {
            set_bits.fold(0, |result, (i, bit)| result | (a >> i & 1) << bit)
        }
        _ => set_bits.fold(0, |result, (i, bit)| result | (a >> bit & 1) << i),
    };
    cpu.write_var::<u64>(output, result);
}

/// Run `aaa`, `aas`, `aam`, `aad`, `daa` or `das`. The lower half of the input and of the output is AX, then come the
/// carry flag, the adjust flag and, only in the output, the overflow flag. The divisor of `aam` is not zero.
pub fn adjust_decimal(cpu: &mut Cpu, output: VarNode, inputs: [Value; 2]) {
    let [opcode, base, ..] = cpu.args[0].to_le_bytes();
    let [al, ah, carry, adjust] = cpu.read::<u32>(inputs[0]).to_le_bytes();
    let (carry, adjust) = (carry != 0, adjust != 0);
    let is_low_digit_wrong = al & 0xF > 9 || adjust;
    let is_high_digit_wrong = al > 0x99 || carry;
    let mut overflow = false;
    let result = match opcode {
        0x37 if is_low_digit_wrong => {
            [al.wrapping_add(6) & 0xF, ah.wrapping_add(1 + (al > 0xF9) as u8), 1, 1]
        }
        0x3F if is_low_digit_wrong => [al.wrapping_sub(6) & 0xF, ah.wrapping_sub(1 + (al < 6) as u8), 1, 1],
        0x37 | 0x3F => [al & 0xF, ah, 0, 0],
        0xD4 => [al % base, al / base, 0, 0],
        0xD5 => {
            let product = ah.wrapping_mul(base);
            let (sum, carry) = product.overflowing_add(al);
            overflow = (product as i8).checked_add(al as i8).is_none();
            [sum, 0, carry as u8, (product ^ al ^ sum) >> 4 & 1]
        }
        opcode => {
            let correction =
                if is_low_digit_wrong { 6 } else { 0 } + if is_high_digit_wrong { 0x60 } else { 0 };
            let is_addition = opcode == 0x27;
            let borrows = !is_addition && is_low_digit_wrong && al < 6;
            let al = if is_addition { al.wrapping_add(correction) } else { al.wrapping_sub(correction) };
            [al, ah, (is_high_digit_wrong || borrows) as u8, is_low_digit_wrong as u8]
        }
    };
    cpu.write_var::<u64>(output, u32::from_le_bytes(result) as u64 | (overflow as u64) << 32);
}
