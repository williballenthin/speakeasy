//! The operations of the MMX and SSE instructions that work on the elements of a vector.
//!
//! `decode_vector` gives the operation and the operands of an instruction, and `run` computes the result. The rounding
//! mode and the handling of denormals come from MXCSR. The operations do not set the exception flags of MXCSR.
//! `rcpps` and `rsqrtps` give the rounded results, where a processor gives an approximation.
use std::cmp::Ordering;

use super::{
    decode::{Decoded, MemoryOperand, OpcodeMap},
    softfloat::{F32, F64, Format, Rounding, Value},
};

/// The type of the elements of a floating-point operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Float {
    Single,
    Double,
}

impl Float {
    fn size(self) -> usize {
        match self {
            Self::Single => 4,
            Self::Double => 8,
        }
    }

    fn format(self) -> Format {
        match self {
            Self::Single => F32,
            Self::Double => F64,
        }
    }
}

/// An operation. A number in a variant is the number of bytes of an element.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Operation {
    Add(Float),
    Subtract(Float),
    Multiply(Float),
    Divide(Float),
    Minimum(Float),
    Maximum(Float),
    SquareRoot(Float),
    Reciprocal,
    ReciprocalSquareRoot,
    Compare(Float),
    HorizontalAdd(Float),
    HorizontalSubtract(Float),
    AddSubtract(Float),
    DotProduct(Float),
    Round(Float),
    /// The type of the result comes first.
    ConvertFloat(Float, Float),
    /// The number of bytes of the integer, and whether to truncate.
    ToInteger(Float, u8, bool),
    FromInteger(Float, u8),

    UnpackLow(u8),
    UnpackHigh(u8),
    /// The size of the source, and whether the result is signed.
    Pack(u8, bool),
    IntegerAdd(u8),
    IntegerSubtract(u8),
    AddSaturated(u8, bool),
    SubtractSaturated(u8, bool),
    Average(u8),
    IntegerMinimum(u8, bool),
    IntegerMaximum(u8, bool),
    Equal(u8),
    Greater(u8),
    Absolute(u8),
    Sign(u8),
    MultiplyLow(u8),
    MultiplyHigh(bool),
    MultiplyHighRounded,
    MultiplyEven(bool),
    MultiplyAdd,
    MultiplyAddBytes,
    SumDifferences,
    MultipleSumDifferences,
    ShiftLeft(u8),
    ShiftRight(u8),
    ShiftRightSigned(u8),
    ShiftBytesLeft,
    ShiftBytesRight,
    HorizontalAddInteger(u8, bool),
    HorizontalSubtractInteger(u8, bool),
    Shuffle(u8),
    ShuffleLowWords,
    ShuffleHighWords,
    ShuffleFloat(Float),
    ShuffleBytes,
    AlignRight,
    Blend(u8),
    BlendVariable(u8),
    /// The size of the source and of the result, and whether to extend the sign.
    Extend(u8, u8, bool),
    MinimumPosition,
    InsertFloat,
    Insert(u8),
    /// The sign bit of each element, as an integer.
    SignMask(u8),
    Extract(u8),
    /// Copy the source.
    Move,
}

/// Where an operand or a result is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    Mmx,
    Xmm,
    General,
}

/// An instruction that does an operation on vectors.
#[derive(Clone, Copy, Debug)]
pub struct VectorInstruction {
    pub operation: Operation,
    pub destination: Place,
    /// The number of bytes of the destination that change.
    pub size: u8,
    pub source: Place,
    /// The number of bytes of the source, also in memory.
    pub source_size: u8,
    /// Whether the ModRM byte selects the destination with its r/m field, and the source with its register field.
    pub is_reversed: bool,
    pub is_immediate: bool,
}

/// Get the vector operation of an instruction. Return `None` if the instruction is not one of them.
pub fn decode_vector(decoded: &Decoded) -> Option<VectorInstruction> {
    match decoded.map {
        OpcodeMap::OneByte => None,
        OpcodeMap::TwoByte => decode_two_byte(decoded),
        OpcodeMap::Map38 => decode_map38(decoded),
        OpcodeMap::Map3A => decode_map3a(decoded),
    }
}

/// Whether the processor raises a general protection fault for a memory operand whose address is not a multiple of 16.
pub fn needs_alignment(decoded: &Decoded) -> bool {
    let has_66 = decoded.has_operand_prefix && decoded.repeat.is_none();
    if !decoded.is_memory() {
        return false;
    }
    let is_aligned_move = match (decoded.map, decoded.opcode) {
        (OpcodeMap::TwoByte, 0x28 | 0x29 | 0x2B) => decoded.repeat.is_none(),
        (OpcodeMap::TwoByte, 0x6F | 0x7F | 0xE7) | (OpcodeMap::Map38, 0x2A) => has_66,
        _ => false,
    };
    if is_aligned_move || decoded.vex.is_some() {
        return is_aligned_move;
    }
    match (decoded.map, decoded.opcode) {
        // `lddqu`
        (OpcodeMap::TwoByte, 0xF0) => false,
        (OpcodeMap::TwoByte, 0x12 | 0x16) => decoded.repeat == Some(0xF3),
        (OpcodeMap::TwoByte, 0x54..=0x57) => decoded.repeat.is_none(),
        (OpcodeMap::TwoByte, 0xDB | 0xDF | 0xEB | 0xEF) => has_66,
        (OpcodeMap::Map38, 0x17 | 0xDB..=0xDF) | (OpcodeMap::Map3A, 0x44 | 0xDF) => has_66,
        _ => decode_vector(decoded).is_some_and(|instruction| {
            instruction.source == Place::Xmm && instruction.source_size == 16 && !instruction.is_reversed
        }),
    }
}

/// Make an instruction that works on whole MMX or XMM registers.
fn whole(operation: Operation, decoded: &Decoded) -> VectorInstruction {
    let (place, size) = if decoded.has_operand_prefix || decoded.repeat.is_some() {
        (Place::Xmm, 16)
    } else {
        (Place::Mmx, 8)
    };
    VectorInstruction {
        operation,
        destination: place,
        size,
        source: place,
        source_size: size,
        is_reversed: false,
        is_immediate: false,
    }
}

fn xmm(operation: Operation, size: u8, source_size: u8) -> VectorInstruction {
    VectorInstruction {
        operation,
        destination: Place::Xmm,
        size,
        source: Place::Xmm,
        source_size,
        is_reversed: false,
        is_immediate: false,
    }
}

fn decode_two_byte(decoded: &Decoded) -> Option<VectorInstruction> {
    use Float::*;
    use Operation::*;

    let has_66 = decoded.has_operand_prefix;
    // The prefix that selects the type of the elements, and the bytes that a scalar or a packed instruction changes.
    let (float, float_size) = match decoded.repeat {
        Some(0xF3) => (Single, 4),
        Some(_) => (Double, 8),
        None if has_66 => (Double, 16),
        None => (Single, 16),
    };
    let float_operation = |operation| Some(xmm(operation, float_size, float_size));
    let general_size = if decoded.operand_size == 8 { 8 } else { 4 };
    match decoded.opcode {
        0x51 => return float_operation(SquareRoot(float)),
        0x52 if float == Single => return float_operation(ReciprocalSquareRoot),
        0x53 if float == Single => return float_operation(Reciprocal),
        0x58 => return float_operation(Add(float)),
        0x59 => return float_operation(Multiply(float)),
        0x5C => return float_operation(Subtract(float)),
        0x5D => return float_operation(Minimum(float)),
        0x5E => return float_operation(Divide(float)),
        0x5F => return float_operation(Maximum(float)),
        0xC2 => return float_operation(Compare(float)),
        0x5A => {
            return Some(match (decoded.repeat, float) {
                (Some(_), Single) => xmm(ConvertFloat(Double, Single), 8, 4),
                (Some(_), Double) => xmm(ConvertFloat(Single, Double), 4, 8),
                (None, Single) => xmm(ConvertFloat(Double, Single), 16, 8),
                (None, Double) => xmm(ConvertFloat(Single, Double), 16, 16),
            });
        }
        0x5B => {
            return Some(match decoded.repeat {
                Some(0xF3) => xmm(ToInteger(Single, 4, true), 16, 16),
                Some(_) => return None,
                None if has_66 => xmm(ToInteger(Single, 4, false), 16, 16),
                None => xmm(FromInteger(Single, 4), 16, 16),
            });
        }
        0xE6 => {
            return Some(match decoded.repeat {
                Some(0xF3) => xmm(FromInteger(Double, 4), 16, 8),
                Some(_) => xmm(ToInteger(Double, 4, false), 16, 16),
                None if has_66 => xmm(ToInteger(Double, 4, true), 16, 16),
                None => return None,
            });
        }
        0x2A => {
            return Some(match decoded.repeat {
                Some(_) => VectorInstruction {
                    source: Place::General,
                    ..xmm(FromInteger(float, general_size), float_size, general_size)
                },
                None => VectorInstruction {
                    source: Place::Mmx,
                    ..xmm(FromInteger(float, 4), if has_66 { 16 } else { 8 }, 8)
                },
            });
        }
        0x2C | 0x2D => {
            let truncates = decoded.opcode == 0x2C;
            return Some(match decoded.repeat {
                Some(_) => VectorInstruction {
                    destination: Place::General,
                    ..xmm(ToInteger(float, general_size, truncates), general_size, float_size)
                },
                None => VectorInstruction {
                    destination: Place::Mmx,
                    ..xmm(ToInteger(float, 4, truncates), 8, if has_66 { 16 } else { 8 })
                },
            });
        }
        0x50 if !decoded.is_memory() && decoded.repeat.is_none() => {
            let operation = SignMask(float.size() as u8);
            return Some(VectorInstruction { destination: Place::General, ..xmm(operation, 4, 16) });
        }
        0x14 if decoded.repeat.is_none() => return Some(xmm(UnpackLow(float.size() as u8), 16, 16)),
        0x15 if decoded.repeat.is_none() => return Some(xmm(UnpackHigh(float.size() as u8), 16, 16)),
        0xC6 if decoded.repeat.is_none() => return Some(xmm(ShuffleFloat(float), 16, 16)),
        0x7C | 0x7D | 0xD0 => {
            let float = match decoded.repeat {
                Some(0xF2) => Single,
                None if has_66 => Double,
                _ => return None,
            };
            let operation = match decoded.opcode {
                0x7C => HorizontalAdd(float),
                0x7D => HorizontalSubtract(float),
                _ => AddSubtract(float),
            };
            return Some(xmm(operation, 16, 16));
        }
        0x70 => {
            let operation = match decoded.repeat {
                Some(0xF3) => ShuffleHighWords,
                Some(_) => ShuffleLowWords,
                None if has_66 => Shuffle(4),
                None => Shuffle(2),
            };
            return Some(whole(operation, decoded));
        }
        0xF0 if decoded.repeat == Some(0xF2) => return Some(xmm(Move, 16, 16)),
        0xD6 if decoded.repeat == Some(0xF2) && !decoded.is_memory() => {
            return Some(VectorInstruction { destination: Place::Mmx, ..xmm(Move, 8, 16) });
        }
        _ if decoded.repeat.is_some() => return None,
        0xC4 => {
            return Some(VectorInstruction {
                source: Place::General,
                source_size: 2,
                ..whole(Insert(2), decoded)
            });
        }
        0xC5 if !decoded.is_memory() => {
            return Some(VectorInstruction {
                destination: Place::General,
                size: 4,
                ..whole(Extract(2), decoded)
            });
        }
        0xD7 if !decoded.is_memory() => {
            return Some(VectorInstruction {
                destination: Place::General,
                size: 4,
                ..whole(SignMask(1), decoded)
            });
        }
        0x71..=0x73 if !decoded.is_memory() => {
            let size = 2 << (decoded.opcode - 0x71);
            let operation = match (decoded.reg(), size) {
                (2, _) => ShiftRight(size),
                (4, 2 | 4) => ShiftRightSigned(size),
                (6, _) => ShiftLeft(size),
                (3, 8) if has_66 => ShiftBytesRight,
                (7, 8) if has_66 => ShiftBytesLeft,
                _ => return None,
            };
            return Some(VectorInstruction {
                is_immediate: true,
                is_reversed: true,
                ..whole(operation, decoded)
            });
        }
        _ => {}
    }
    let operation = match decoded.opcode {
        0x60..=0x62 => UnpackLow(1 << (decoded.opcode - 0x60)),
        0x63 => Pack(2, true),
        0x64..=0x66 => Greater(1 << (decoded.opcode - 0x64)),
        0x67 => Pack(2, false),
        0x68..=0x6A => UnpackHigh(1 << (decoded.opcode - 0x68)),
        0x6B => Pack(4, true),
        0x6C if has_66 => UnpackLow(8),
        0x6D if has_66 => UnpackHigh(8),
        0x74..=0x76 => Equal(1 << (decoded.opcode - 0x74)),
        0xD1..=0xD3 => ShiftRight(1 << (decoded.opcode - 0xD0)),
        0xD4 => IntegerAdd(8),
        0xD5 => MultiplyLow(2),
        0xD8 | 0xD9 => SubtractSaturated(decoded.opcode - 0xD7, false),
        0xDA => IntegerMinimum(1, false),
        0xDC | 0xDD => AddSaturated(decoded.opcode - 0xDB, false),
        0xDE => IntegerMaximum(1, false),
        0xE0 => Average(1),
        0xE1 | 0xE2 => ShiftRightSigned(1 << (decoded.opcode - 0xE0)),
        0xE3 => Average(2),
        0xE4 => MultiplyHigh(false),
        0xE5 => MultiplyHigh(true),
        0xE8 | 0xE9 => SubtractSaturated(decoded.opcode - 0xE7, true),
        0xEA => IntegerMinimum(2, true),
        0xEC | 0xED => AddSaturated(decoded.opcode - 0xEB, true),
        0xEE => IntegerMaximum(2, true),
        0xF1..=0xF3 => ShiftLeft(1 << (decoded.opcode - 0xF0)),
        0xF4 => MultiplyEven(false),
        0xF5 => MultiplyAdd,
        0xF6 => SumDifferences,
        0xF8..=0xFB => IntegerSubtract(1 << (decoded.opcode - 0xF8)),
        0xFC..=0xFE => IntegerAdd(1 << (decoded.opcode - 0xFC)),
        _ => return None,
    };
    let is_low_unpack = matches!(operation, UnpackLow(_)) && !has_66;
    let instruction = whole(operation, decoded);
    Some(VectorInstruction {
        source_size: if is_low_unpack { 4 } else { instruction.source_size },
        ..instruction
    })
}

fn decode_map38(decoded: &Decoded) -> Option<VectorInstruction> {
    use Operation::*;

    if decoded.repeat.is_some() {
        return None;
    }
    let shared = match decoded.opcode {
        0x00 => ShuffleBytes,
        0x01 | 0x02 => HorizontalAddInteger(2 * decoded.opcode, false),
        0x03 => HorizontalAddInteger(2, true),
        0x04 => MultiplyAddBytes,
        0x05 | 0x06 => HorizontalSubtractInteger(2 * (decoded.opcode - 4), false),
        0x07 => HorizontalSubtractInteger(2, true),
        0x08..=0x0A => Sign(1 << (decoded.opcode - 0x08)),
        0x0B => MultiplyHighRounded,
        0x1C..=0x1E => Absolute(1 << (decoded.opcode - 0x1C)),
        _ if !decoded.has_operand_prefix => return None,
        0x10 => BlendVariable(1),
        0x14 => BlendVariable(4),
        0x15 => BlendVariable(8),
        0x20..=0x25 | 0x30..=0x35 => {
            let (from, to) = [(1, 2), (1, 4), (1, 8), (2, 4), (2, 8), (4, 8)][(decoded.opcode & 7) as usize];
            return Some(xmm(Extend(from, to, decoded.opcode < 0x30), 16, 16 / to * from));
        }
        0x28 => MultiplyEven(true),
        0x29 => Equal(8),
        0x2A if decoded.is_memory() => Move,
        0x2B => Pack(4, false),
        0x37 => Greater(8),
        0x38 => IntegerMinimum(1, true),
        0x39 => IntegerMinimum(4, true),
        0x3A => IntegerMinimum(2, false),
        0x3B => IntegerMinimum(4, false),
        0x3C => IntegerMaximum(1, true),
        0x3D => IntegerMaximum(4, true),
        0x3E => IntegerMaximum(2, false),
        0x3F => IntegerMaximum(4, false),
        0x40 => MultiplyLow(4),
        0x41 => MinimumPosition,
        _ => return None,
    };
    Some(whole(shared, decoded))
}

fn decode_map3a(decoded: &Decoded) -> Option<VectorInstruction> {
    use Float::*;
    use Operation::*;

    if decoded.opcode == 0x0F && decoded.repeat.is_none() {
        return Some(whole(AlignRight, decoded));
    }
    if !decoded.has_operand_prefix || decoded.repeat.is_some() {
        return None;
    }
    let general_size = if decoded.operand_size == 8 { 8 } else { 4 };
    let extract = |element: u8| {
        // A register gets a zero-extended element, and memory gets the element alone.
        let size = if decoded.is_memory() { element } else { element.max(4) };
        VectorInstruction {
            destination: Place::General,
            is_reversed: true,
            ..xmm(Extract(element), size, 16)
        }
    };
    let insert =
        |element: u8| VectorInstruction { source: Place::General, ..xmm(Insert(element), 16, element) };
    Some(match decoded.opcode {
        0x08 => xmm(Round(Single), 16, 16),
        0x09 => xmm(Round(Double), 16, 16),
        0x0A => xmm(Round(Single), 4, 4),
        0x0B => xmm(Round(Double), 8, 8),
        0x0C => xmm(Blend(4), 16, 16),
        0x0D => xmm(Blend(8), 16, 16),
        0x0E => xmm(Blend(2), 16, 16),
        0x14 => extract(1),
        0x15 => extract(2),
        0x16 => extract(general_size),
        0x17 => extract(4),
        0x20 => insert(1),
        0x21 => xmm(InsertFloat, 16, if decoded.is_memory() { 4 } else { 16 }),
        0x22 => insert(general_size),
        0x40 => xmm(DotProduct(Single), 16, 16),
        0x41 => xmm(DotProduct(Double), 16, 16),
        0x42 => xmm(MultipleSumDifferences, 16, 16),
        _ => return None,
    })
}

/// The rounding mode and the handling of denormals.
#[derive(Clone, Copy, Debug)]
struct Environment {
    rounding: Rounding,
    denormals_are_zero: bool,
    flushes_to_zero: bool,
}

impl Environment {
    fn from_mxcsr(mxcsr: u32) -> Self {
        Self {
            rounding: Rounding::from_bits(mxcsr >> 13),
            denormals_are_zero: mxcsr & 1 << 6 != 0,
            flushes_to_zero: mxcsr & 1 << 15 != 0,
        }
    }

    fn is_default(self) -> bool {
        self.rounding == Rounding::Nearest && !self.denormals_are_zero && !self.flushes_to_zero
    }

    fn unpack(self, float: Float, bits: u64) -> Value {
        float.format().unpack(self.read(float, bits))
    }

    /// Give an operand as the processor uses it.
    fn read(self, float: Float, bits: u64) -> u64 {
        if self.denormals_are_zero && float.is_denormal(bits) { bits & float.sign_bit() } else { bits }
    }

    fn pack(self, float: Float, value: Value) -> u64 {
        float.format().pack(value, self.rounding, self.flushes_to_zero)
    }
}

impl Float {
    fn sign_bit(self) -> u64 {
        1 << (8 * self.size() - 1)
    }

    fn infinity(self) -> u64 {
        match self {
            Self::Single => 0x7F80_0000,
            Self::Double => 0x7FF0_0000_0000_0000,
        }
    }

    fn quiet_bit(self) -> u64 {
        match self {
            Self::Single => 1 << 22,
            Self::Double => 1 << 51,
        }
    }

    fn is_nan(self, bits: u64) -> bool {
        bits & (self.sign_bit() - 1) > self.infinity()
    }

    fn is_denormal(self, bits: u64) -> bool {
        bits & self.infinity() == 0 && bits & (self.sign_bit() - 1) != 0
    }

    /// Get the result of an operation that has a NaN operand, or no valid result. The first of two NaNs wins.
    fn select_nan(self, a: u64, b: u64) -> u64 {
        match [a, b].into_iter().find(|bits| self.is_nan(*bits)) {
            Some(bits) => bits | self.quiet_bit(),
            None => self.sign_bit() | self.infinity() | self.quiet_bit(),
        }
    }
}

fn add_floats(environment: Environment, float: Float, a: u64, b: u64, is_subtraction: bool) -> u64 {
    calculate(
        environment,
        float,
        (a, b),
        |a, b| if is_subtraction { a - b } else { a + b },
        |a, b| if is_subtraction { a - b } else { a + b },
        |a, b| if is_subtraction { a.sub(b, environment.rounding) } else { a.add(b, environment.rounding) },
    )
}

fn multiply_floats(environment: Environment, float: Float, a: u64, b: u64) -> u64 {
    calculate(environment, float, (a, b), |a, b| a * b, |a, b| a * b, |a, b| a.mul(b))
}

fn divide_floats(environment: Environment, float: Float, a: u64, b: u64) -> u64 {
    calculate(environment, float, (a, b), |a, b| a / b, |a, b| a / b, |a, b| a.div(b))
}

/// Do an operation with the floating-point unit of the host if it rounds like the guest, or else in software.
fn calculate(
    environment: Environment,
    float: Float,
    (a, b): (u64, u64),
    single: impl Fn(f32, f32) -> f32,
    double: impl Fn(f64, f64) -> f64,
    exact: impl Fn(Value, Value) -> Value,
) -> u64 {
    let result = if !environment.is_default() {
        environment.pack(float, exact(environment.unpack(float, a), environment.unpack(float, b)))
    } else {
        match float {
            Float::Single => single(f32::from_bits(a as u32), f32::from_bits(b as u32)).to_bits() as u64,
            Float::Double => double(f64::from_bits(a), f64::from_bits(b)).to_bits(),
        }
    };
    if float.is_nan(result) { float.select_nan(a, b) } else { result }
}

fn take_square_root(environment: Environment, float: Float, bits: u64) -> u64 {
    calculate(environment, float, (bits, bits), |a, _| a.sqrt(), |a, _| a.sqrt(), |a, _| a.sqrt())
}

/// `ucomiss`, `comiss`, `ucomisd` or `comisd`.
#[derive(Clone, Copy, Debug)]
pub struct FloatCompare {
    pub is_double: bool,
}

pub fn decode_compare(decoded: &Decoded) -> Option<FloatCompare> {
    let is_compare = decoded.repeat.is_none()
        && decoded.map == OpcodeMap::TwoByte
        && matches!(decoded.opcode, 0x2E | 0x2F);
    is_compare.then_some(FloatCompare { is_double: decoded.has_operand_prefix })
}

/// Whether an instruction with a VEX prefix computes its result from the register in the prefix and from the operand of
/// the ModRM byte. Its SSE form uses the destination in place of the first source.
pub fn has_first_source(decoded: &Decoded) -> bool {
    let is_scalar = decoded.repeat.is_some();
    match (decoded.map, decoded.opcode) {
        (OpcodeMap::OneByte, _) => false,
        (OpcodeMap::TwoByte, 0x10 | 0x11) => is_scalar && !decoded.is_memory(),
        (OpcodeMap::TwoByte, 0x12 | 0x16) => !is_scalar,
        (OpcodeMap::TwoByte, 0x2A | 0x51..=0x53 | 0x5A) => is_scalar,
        (
            OpcodeMap::TwoByte,
            0x14
            | 0x15
            | 0x54..=0x59
            | 0x5C..=0x6D
            | 0x74..=0x76
            | 0x7C
            | 0x7D
            | 0xC2
            | 0xC4
            | 0xC6
            | 0xD0..=0xD5
            | 0xD8..=0xE5
            | 0xE8..=0xEF
            | 0xF1..=0xF6
            | 0xF8..=0xFE,
        ) => true,
        (OpcodeMap::TwoByte, _) => false,
        (OpcodeMap::Map38, opcode) => {
            matches!(opcode, 0x00..=0x0B | 0x28 | 0x29 | 0x2B | 0x37..=0x40 | 0xDC..=0xDF)
        }
        (OpcodeMap::Map3A, opcode) => matches!(opcode, 0x0A..=0x0F | 0x20..=0x22 | 0x40..=0x42 | 0x44),
    }
}

/// Whether the instruction is `ptest`.
pub fn is_test(decoded: &Decoded) -> bool {
    decoded.repeat.is_none()
        && decoded.has_operand_prefix
        && decoded.map == OpcodeMap::Map38
        && decoded.opcode == 0x17
}

/// Compare two values. The result has the carry flag, the parity flag and the zero flag at their places in EFLAGS.
pub fn compare_flags(mxcsr: u32, is_double: bool, a: u64, b: u64) -> u8 {
    match compare(mxcsr, if is_double { Float::Double } else { Float::Single }, a, b) {
        Some(Ordering::Less) => 0b1,
        Some(Ordering::Equal) => 0b100_0000,
        Some(Ordering::Greater) => 0,
        None => 0b100_0101,
    }
}

fn compare(mxcsr: u32, float: Float, a: u64, b: u64) -> Option<Ordering> {
    let environment = Environment::from_mxcsr(mxcsr);
    environment.unpack(float, a).compare(environment.unpack(float, b))
}

/// Bit 3 of the predicate inverts the result for NaNs, and bit 4 changes only the exceptions.
fn matches_predicate(predicate: u8, order: Option<Ordering>) -> bool {
    let holds = match predicate & 3 {
        0 => order == Some(Ordering::Equal),
        1 => order == Some(Ordering::Less),
        2 => matches!(order, Some(Ordering::Less | Ordering::Equal)),
        _ => order.is_none(),
    };
    let is_inverted = (predicate & 4 != 0) != (predicate & 8 != 0 && order.is_none());
    holds != is_inverted
}

/// Get an element of a vector.
fn get(vector: u128, size: usize, index: usize) -> u64 {
    (vector >> (8 * size * index)) as u64 & u64::MAX >> (64 - 8 * size)
}

fn get_signed(vector: u128, size: usize, index: usize) -> i64 {
    let shift = 64 - 8 * size;
    ((get(vector, size, index) << shift) as i64) >> shift
}

/// Make a vector from its elements.
fn build(size: usize, elements: impl IntoIterator<Item = u64>) -> u128 {
    let mask = u64::MAX >> (64 - 8 * size);
    elements
        .into_iter()
        .enumerate()
        .fold(0, |vector, (i, element)| vector | ((element & mask) as u128) << (8 * size * i))
}

fn saturate(value: i64, size: usize, is_signed: bool) -> u64 {
    let bits = 8 * size;
    let (low, high) =
        if is_signed { (-1 << (bits - 1), (1 << (bits - 1)) - 1) } else { (0, (1 << bits) - 1) };
    value.clamp(low, high) as u64
}

fn to_integer(environment: Environment, float: Float, bits: u64, size: u8, truncates: bool) -> u64 {
    let rounding = if truncates { Rounding::Zero } else { environment.rounding };
    let bits = environment.unpack(float, bits).to_integer(8 * size as u32, rounding);
    bits.unwrap_or(i64::MIN >> (64 - 8 * size as u32)) as u64
}

fn round_float(environment: Environment, float: Float, bits: u64, control: u8) -> u64 {
    if float.is_nan(bits) {
        return bits | float.quiet_bit();
    }
    let rounding = if control & 4 != 0 { environment.rounding } else { Rounding::from_bits(control as u32) };
    environment.pack(float, environment.unpack(float, bits).round(rounding))
}

fn convert_float(environment: Environment, to: Float, from: Float, bits: u64) -> u64 {
    environment.pack(to, environment.unpack(from, bits))
}

fn sum_differences(a: u128, b: u128, start_a: usize, start_b: usize, count: usize) -> u64 {
    (0..count).map(|i| get(a, 1, start_a + i).abs_diff(get(b, 1, start_b + i))).sum()
}

/// The inputs of an operation.
#[derive(Clone, Copy, Debug)]
pub struct Inputs {
    pub destination: u128,
    pub source: u128,
    pub immediate: u8,
    pub mxcsr: u32,
    /// The mask of the variable blend instructions.
    pub mask: u128,
}

/// Get the immediate operand from the result of `VectorInstruction::pack`.
pub fn unpack_immediate(packed: u64) -> u8 {
    (packed >> 16) as u8
}

impl VectorInstruction {
    /// Pack the fields of an instruction that `decode_vector` uses, and the immediate operand.
    pub fn pack(decoded: &Decoded) -> u64 {
        let map = match decoded.map {
            OpcodeMap::OneByte => 0,
            OpcodeMap::TwoByte => 1,
            OpcodeMap::Map38 => 2,
            OpcodeMap::Map3A => 3,
        };
        let bytes = [decoded.opcode, decoded.modrm.unwrap_or(0), decoded.immediate as u8, map];
        u32::from_le_bytes(bytes) as u64
            | (decoded.repeat.unwrap_or(0) as u64) << 32
            | (decoded.operand_size as u64) << 40
            | (decoded.has_operand_prefix as u64) << 48
    }

    pub fn unpack(packed: u64) -> Option<Self> {
        let [opcode, modrm, _, map, repeat, operand_size, has_operand_prefix, _] = packed.to_le_bytes();
        decode_vector(&Decoded {
            opcode,
            operand_size,
            map: [OpcodeMap::OneByte, OpcodeMap::TwoByte, OpcodeMap::Map38, OpcodeMap::Map3A][map as usize],
            repeat: (repeat != 0).then_some(repeat),
            has_operand_prefix: has_operand_prefix != 0,
            modrm: Some(modrm),
            memory: (modrm < 0xC0).then(MemoryOperand::default),
            ..Default::default()
        })
    }

    /// Compute the new value of the destination.
    pub fn run(&self, inputs: &Inputs) -> u128 {
        use Operation::*;

        let Inputs { destination: a, source: b, immediate, mask, .. } = *inputs;
        let environment = Environment::from_mxcsr(inputs.mxcsr);
        let total = self.size as usize;
        let floats = |float: Float, operation: &dyn Fn(u64, u64) -> u64| {
            let size = float.size();
            build(size, (0..total / size).map(|i| operation(get(a, size, i), get(b, size, i))))
        };
        let unsigned = |size: u8, operation: &dyn Fn(u64, u64) -> u64| {
            let size = size as usize;
            build(size, (0..total / size).map(|i| operation(get(a, size, i), get(b, size, i))))
        };
        let signed = |size: u8, operation: &dyn Fn(i64, i64) -> i64| {
            let size = size as usize;
            build(
                size,
                (0..total / size).map(|i| operation(get_signed(a, size, i), get_signed(b, size, i)) as u64),
            )
        };
        let integers = |size: u8, is_signed: bool, operation: &dyn Fn(i64, i64) -> i64| {
            if is_signed {
                signed(size, operation)
            } else {
                unsigned(size, &|a, b| operation(a as i64, b as i64) as u64)
            }
        };
        // Elements of the destination and then of the source, for the horizontal operations.
        let joined = |size: usize, index: usize| {
            let count = total / size;
            if index < count { get(a, size, index) } else { get(b, size, index - count) }
        };
        let shift_count = if self.is_immediate { immediate as u64 } else { b as u64 };
        match self.operation {
            Add(float) => floats(float, &|a, b| add_floats(environment, float, a, b, false)),
            Subtract(float) => floats(float, &|a, b| add_floats(environment, float, a, b, true)),
            Multiply(float) => floats(float, &|a, b| multiply_floats(environment, float, a, b)),
            Divide(float) => floats(float, &|a, b| divide_floats(environment, float, a, b)),
            Minimum(float) | Maximum(float) => {
                let wanted =
                    if matches!(self.operation, Minimum(_)) { Ordering::Less } else { Ordering::Greater };
                floats(float, &|a, b| {
                    let is_first = compare(inputs.mxcsr, float, a, b) == Some(wanted);
                    environment.read(float, if is_first { a } else { b })
                })
            }
            SquareRoot(float) => floats(float, &|_, b| take_square_root(environment, float, b)),
            Reciprocal => {
                floats(Float::Single, &|_, b| divide_floats(environment, Float::Single, 0x3F80_0000, b))
            }
            ReciprocalSquareRoot => floats(Float::Single, &|_, b| {
                let root = take_square_root(environment, Float::Single, b);
                divide_floats(environment, Float::Single, 0x3F80_0000, root)
            }),
            Compare(float) => floats(float, &|a, b| {
                if matches_predicate(immediate, compare(inputs.mxcsr, float, a, b)) { u64::MAX } else { 0 }
            }),
            HorizontalAdd(float) | HorizontalSubtract(float) => {
                let (size, is_subtraction) = (float.size(), matches!(self.operation, HorizontalSubtract(_)));
                build(
                    size,
                    (0..total / size).map(|i| {
                        let (a, b) = (joined(size, 2 * i), joined(size, 2 * i + 1));
                        add_floats(environment, float, a, b, is_subtraction)
                    }),
                )
            }
            AddSubtract(float) => {
                let size = float.size();
                build(
                    size,
                    (0..total / size).map(|i| {
                        add_floats(environment, float, get(a, size, i), get(b, size, i), i & 1 == 0)
                    }),
                )
            }
            DotProduct(float) => {
                let size = float.size();
                let count = 16 / size;
                let products: Vec<u64> = (0..count)
                    .map(|i| match immediate >> (4 + i) & 1 {
                        0 => 0,
                        _ => multiply_floats(environment, float, get(a, size, i), get(b, size, i)),
                    })
                    .collect();
                let sum = products
                    .chunks(2)
                    .map(|pair| add_floats(environment, float, pair[0], pair[1], false))
                    .reduce(|a, b| add_floats(environment, float, a, b, false))
                    .expect("a vector has elements");
                build(size, (0..count).map(|i| if immediate >> i & 1 != 0 { sum } else { 0 }))
            }
            Round(float) => floats(float, &|_, b| round_float(environment, float, b, immediate)),
            ConvertFloat(to, from) => {
                let count = (total / to.size()).min(self.source_size as usize / from.size());
                build(
                    to.size(),
                    (0..count).map(|i| convert_float(environment, to, from, get(b, from.size(), i))),
                )
            }
            ToInteger(float, size, truncates) => {
                let count = self.source_size as usize / float.size();
                build(
                    size as usize,
                    (0..count)
                        .map(|i| to_integer(environment, float, get(b, float.size(), i), size, truncates)),
                )
            }
            FromInteger(float, size) => {
                let size = size as usize;
                build(
                    float.size(),
                    (0..self.source_size as usize / size)
                        .take(total / float.size())
                        .map(|i| environment.pack(float, Value::from_i64(get_signed(b, size, i)))),
                )
            }

            UnpackLow(size) | UnpackHigh(size) => {
                let size = size as usize;
                let start = if matches!(self.operation, UnpackHigh(_)) { total / size / 2 } else { 0 };
                build(
                    size,
                    (0..total / size).map(|i| get(if i & 1 == 0 { a } else { b }, size, start + i / 2)),
                )
            }
            Pack(size, is_signed) => {
                let size = size as usize;
                build(
                    size / 2,
                    (0..2 * total / size).map(|i| {
                        let shift = 64 - 8 * size;
                        saturate(((joined(size, i) << shift) as i64) >> shift, size / 2, is_signed)
                    }),
                )
            }
            IntegerAdd(size) => unsigned(size, &|a, b| a.wrapping_add(b)),
            IntegerSubtract(size) => unsigned(size, &|a, b| a.wrapping_sub(b)),
            AddSaturated(size, is_signed) => {
                integers(size, is_signed, &|a, b| saturate(a + b, size as usize, is_signed) as i64)
            }
            SubtractSaturated(size, is_signed) => {
                integers(size, is_signed, &|a, b| saturate(a - b, size as usize, is_signed) as i64)
            }
            Average(size) => unsigned(size, &|a, b| (a + b + 1) >> 1),
            IntegerMinimum(size, is_signed) => integers(size, is_signed, &|a, b| a.min(b)),
            IntegerMaximum(size, is_signed) => integers(size, is_signed, &|a, b| a.max(b)),
            Equal(size) => unsigned(size, &|a, b| if a == b { u64::MAX } else { 0 }),
            Greater(size) => signed(size, &|a, b| if a > b { -1 } else { 0 }),
            Absolute(size) => signed(size, &|_, b| b.wrapping_abs()),
            Sign(size) => signed(size, &|a, b| a * b.signum()),
            MultiplyLow(size) => unsigned(size, &|a, b| a.wrapping_mul(b)),
            MultiplyHigh(is_signed) => integers(2, is_signed, &|a, b| (a * b) >> 16),
            MultiplyHighRounded => signed(2, &|a, b| (((a * b) >> 14) + 1) >> 1),
            MultiplyEven(is_signed) => build(
                8,
                (0..total / 8).map(|i| match is_signed {
                    true => (get_signed(a, 4, 2 * i) * get_signed(b, 4, 2 * i)) as u64,
                    false => get(a, 4, 2 * i) * get(b, 4, 2 * i),
                }),
            ),
            MultiplyAdd => build(
                4,
                (0..total / 4).map(|i| {
                    let product = |i| get_signed(a, 2, i) * get_signed(b, 2, i);
                    (product(2 * i) + product(2 * i + 1)) as u64
                }),
            ),
            MultiplyAddBytes => build(
                2,
                (0..total / 2).map(|i| {
                    let product = |i| get(a, 1, i) as i64 * get_signed(b, 1, i);
                    saturate(product(2 * i) + product(2 * i + 1), 2, true)
                }),
            ),
            SumDifferences => build(8, (0..total / 8).map(|i| sum_differences(a, b, 8 * i, 8 * i, 8))),
            MultipleSumDifferences => {
                let (start_a, start_b) = (4 * (immediate >> 2 & 1) as usize, 4 * (immediate & 3) as usize);
                build(2, (0..8).map(|i| sum_differences(a, b, start_a + i, start_b, 4)))
            }
            ShiftLeft(size) => {
                let is_zero = shift_count >= 8 * size as u64;
                unsigned(size, &|a, _| if is_zero { 0 } else { a << shift_count })
            }
            ShiftRight(size) => {
                let is_zero = shift_count >= 8 * size as u64;
                unsigned(size, &|a, _| if is_zero { 0 } else { a >> shift_count })
            }
            ShiftRightSigned(size) => signed(size, &|a, _| a >> shift_count.min(63)),
            ShiftBytesLeft => a.checked_shl(8 * immediate as u32).unwrap_or(0),
            ShiftBytesRight => a.checked_shr(8 * immediate as u32).unwrap_or(0),
            HorizontalAddInteger(size, saturates) | HorizontalSubtractInteger(size, saturates) => {
                let size = size as usize;
                let is_subtraction = matches!(self.operation, HorizontalSubtractInteger(..));
                let element = |i| {
                    let shift = 64 - 8 * size;
                    ((joined(size, i) << shift) as i64) >> shift
                };
                build(
                    size,
                    (0..total / size).map(|i| {
                        let (a, b) = (element(2 * i), element(2 * i + 1));
                        let value = if is_subtraction { a - b } else { a + b };
                        if saturates { saturate(value, size, true) } else { value as u64 }
                    }),
                )
            }
            Shuffle(size) => {
                let size = size as usize;
                build(size, (0..4).map(|i| get(b, size, (immediate >> (2 * i) & 3) as usize)))
            }
            ShuffleLowWords | ShuffleHighWords => {
                let start = if self.operation == ShuffleHighWords { 4 } else { 0 };
                build(
                    2,
                    (0..8).map(|i| match i ^ start {
                        k @ 0..4 => get(b, 2, start + (immediate >> (2 * k) & 3) as usize),
                        _ => get(b, 2, i),
                    }),
                )
            }
            ShuffleFloat(Float::Single) => build(
                4,
                (0..4).map(|i| get(if i < 2 { a } else { b }, 4, (immediate >> (2 * i) & 3) as usize)),
            ),
            ShuffleFloat(Float::Double) => {
                build(8, [get(a, 8, (immediate & 1) as usize), get(b, 8, (immediate >> 1 & 1) as usize)])
            }
            ShuffleBytes => build(
                1,
                (0..total).map(|i| match get(b, 1, i) {
                    index if index & 0x80 != 0 => 0,
                    index => get(a, 1, index as usize & (total - 1)),
                }),
            ),
            AlignRight => build(
                1,
                (0..total).map(|i| match i + immediate as usize {
                    k if k < total => get(b, 1, k),
                    k if k < 2 * total => get(a, 1, k - total),
                    _ => 0,
                }),
            ),
            Blend(size) => {
                let size = size as usize;
                build(size, (0..16 / size).map(|i| get(if immediate >> i & 1 != 0 { b } else { a }, size, i)))
            }
            BlendVariable(size) => {
                let size = size as usize;
                build(
                    size,
                    (0..16 / size).map(|i| get(if get_signed(mask, size, i) < 0 { b } else { a }, size, i)),
                )
            }
            Extend(from, to, is_signed) => {
                let (from, to) = (from as usize, to as usize);
                build(
                    to,
                    (0..16 / to)
                        .map(|i| if is_signed { get_signed(b, from, i) as u64 } else { get(b, from, i) }),
                )
            }
            MinimumPosition => {
                let (value, index) = (0..8).map(|i| (get(b, 2, i), i)).min().expect("a vector has elements");
                build(2, [value, index as u64])
            }
            InsertFloat => {
                let element = get(b, 4, if self.source_size == 4 { 0 } else { immediate as usize >> 6 });
                build(
                    4,
                    (0..4).map(|i| match i {
                        _ if immediate >> i & 1 != 0 => 0,
                        _ if i == immediate as usize >> 4 & 3 => element,
                        _ => get(a, 4, i),
                    }),
                )
            }
            Insert(size) => {
                let size = size as usize;
                let index = immediate as usize & (total / size - 1);
                build(
                    size,
                    (0..total / size).map(|i| if i == index { get(b, size, 0) } else { get(a, size, i) }),
                )
            }
            Move => b,
            Extract(size) => {
                let size = size as usize;
                get(b, size, immediate as usize & (self.source_size as usize / size - 1)) as u128
            }
            SignMask(size) => {
                let size = size as usize;
                (0..self.source_size as usize / size)
                    .fold(0, |mask, i| mask | ((get_signed(b, size, i) < 0) as u128) << i)
            }
        }
    }
}
