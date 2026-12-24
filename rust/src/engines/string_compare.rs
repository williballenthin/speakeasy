//! The operation of `pcmpestri`, `pcmpestrm`, `pcmpistri` and `pcmpistrm`.
use icicle_cpu::{Cpu, ValueSource};
use pcode::{Value, VarNode};

use super::decode::{Decoded, OpcodeMap};

/// Bits of the first argument of `compute_string_compare`, after the immediate of the instruction.
pub const SELECTS_MASK: u16 = 1 << 8;
pub const SELECTS_FLAGS: u16 = 1 << 9;
pub const HAS_LENGTHS: u16 = 1 << 10;
pub const HAS_WIDE_LENGTHS: u16 = 1 << 11;

/// A comparison of two strings in vectors.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StringCompare {
    /// Whether the lengths are in EAX and EDX. Or else, a zero ends a string.
    pub has_lengths: bool,
    /// Whether the result is a mask in XMM0. Or else, it is an index in ECX.
    pub returns_mask: bool,
}

pub fn decode_string_compare(decoded: &Decoded) -> Option<StringCompare> {
    let is_known = decoded.map == OpcodeMap::Map3A
        && matches!(decoded.opcode, 0x60..=0x63)
        && decoded.vex.is_none()
        && decoded.has_operand_prefix
        && decoded.repeat.is_none();
    is_known.then_some(StringCompare {
        has_lengths: decoded.opcode < 0x62,
        returns_mask: decoded.opcode & 1 == 0,
    })
}

/// The control byte of a comparison.
#[derive(Clone, Copy)]
struct Control(u8);

impl Control {
    fn element_size(self) -> usize {
        if self.0 & 1 == 0 { 1 } else { 2 }
    }

    fn count(self) -> usize {
        16 / self.element_size()
    }

    fn get_element(self, vector: u128, index: usize) -> i32 {
        let bits = vector >> (8 * self.element_size() * index);
        match self.0 & 3 {
            0 => bits as u8 as i32,
            1 => bits as u16 as i32,
            2 => bits as i8 as i32,
            _ => bits as i16 as i32,
        }
    }

    /// Get the number of elements before the first zero.
    fn find_end(self, vector: u128) -> usize {
        (0..self.count()).find(|i| self.get_element(vector, *i) == 0).unwrap_or(self.count())
    }

    fn limit_length(self, length: i64) -> usize {
        length.unsigned_abs().min(self.count() as u64) as usize
    }

    /// Compare the first `a_length` elements of `a` with the first `b_length` elements of `b`. The result has a bit for
    /// each element of `b`.
    fn compare(self, (a, a_length): (u128, usize), (b, b_length): (u128, usize)) -> u16 {
        let count = self.count();
        let a = |i: usize| self.get_element(a, i);
        let b = |i: usize| self.get_element(b, i);
        let matches = |j: usize| match self.0 >> 2 & 3 {
            0 => j < b_length && (0..a_length).any(|i| a(i) == b(j)),
            1 => j < b_length && (0..a_length / 2).any(|i| (a(2 * i)..=a(2 * i + 1)).contains(&b(j))),
            2 if j < a_length && j < b_length => a(j) == b(j),
            2 => j >= a_length && j >= b_length,
            _ => (0..a_length.min(count - j)).all(|i| i + j < b_length && a(i) == b(i + j)),
        };
        let bits = (0..count).filter(|j| matches(*j)).fold(0, |bits, j| bits | 1 << j);
        let inverted = match self.0 >> 4 & 3 {
            1 => (1_u32 << count) - 1,
            3 => (1_u32 << b_length) - 1,
            _ => 0,
        };
        bits ^ inverted as u16
    }

    fn get_index(self, bits: u16) -> usize {
        match bits {
            0 => self.count(),
            _ if self.0 & 0x40 == 0 => bits.trailing_zeros() as usize,
            _ => bits.ilog2() as usize,
        }
    }

    fn get_mask(self, bits: u16) -> u128 {
        if self.0 & 0x40 == 0 {
            return bits as u128;
        }
        let width = 8 * self.element_size();
        let element = (1_u128 << width) - 1;
        (0..self.count()).filter(|i| bits >> i & 1 != 0).fold(0, |mask, i| mask | element << (i * width))
    }
}

/// Compare two vectors. The first argument has the immediate and the bits that select the result, and the next two have
/// the lengths of the inputs. The result is the index, the mask, or the carry, zero, sign and overflow flags in one
/// byte each.
pub fn compute_string_compare(cpu: &mut Cpu, output: VarNode, inputs: [Value; 2]) {
    let selection = cpu.args[0] as u16;
    let control = Control(selection as u8);
    let [a, b] = inputs.map(|input| cpu.read::<u128>(input));
    let [a_length, b_length] = if selection & HAS_LENGTHS != 0 {
        [cpu.args[1], cpu.args[2]].map(|length| {
            let is_wide = selection & HAS_WIDE_LENGTHS != 0;
            control.limit_length(if is_wide { length as i64 } else { length as i32 as i64 })
        })
    } else {
        [a, b].map(|vector| control.find_end(vector))
    };
    let bits = control.compare((a, a_length), (b, b_length));
    let result = if selection & SELECTS_FLAGS != 0 {
        let flags = [bits != 0, b_length < control.count(), a_length < control.count(), bits & 1 != 0];
        u32::from_le_bytes(flags.map(u8::from)) as u128
    } else if selection & SELECTS_MASK != 0 {
        control.get_mask(bits)
    } else {
        control.get_index(bits) as u128
    };
    cpu.write_var::<u128>(output, result);
}
