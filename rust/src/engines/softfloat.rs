//! Floating-point arithmetic in software, with the rounding modes and the NaN rules of x86.
//!
//! A finite value is `significand * 2^(exponent - 127)`, with the highest bit of the 128-bit significand set. An
//! operation computes the significand exactly, or with a sticky lowest bit, and rounds it once.
use std::cmp::Ordering;

/// The rounding control bits of the x87 control word and of MXCSR.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rounding {
    Nearest,
    Down,
    Up,
    Zero,
}

impl Rounding {
    pub fn from_bits(bits: u32) -> Self {
        match bits & 3 {
            0 => Self::Nearest,
            1 => Self::Down,
            2 => Self::Up,
            _ => Self::Zero,
        }
    }

    /// Whether to round the magnitude of a value up, from its lowest bit, the first bit after it, and the rest.
    pub fn rounds_up(self, sign: bool, is_odd: bool, half: bool, rest: bool) -> bool {
        match self {
            Self::Nearest => half && (rest || is_odd),
            Self::Down => sign && (half || rest),
            Self::Up => !sign && (half || rest),
            Self::Zero => false,
        }
    }
}

/// An unpacked value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class {
    Zero,
    Finite {
        exponent: i32,
        significand: u128,
    },
    Infinity,
    /// The payload has the quiet bit of the 64-bit significand of `F80` at bit 62.
    Nan {
        payload: u64,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Value {
    pub sign: bool,
    pub class: Class,
}

const QUIET: u64 = 1 << 62;
pub const DEFAULT_NAN: Value = Value { sign: true, class: Class::Nan { payload: QUIET } };

/// A 32-bit or 64-bit format.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Format {
    exponent_bits: u32,
    fraction_bits: u32,
}

pub const F32: Format = Format { exponent_bits: 8, fraction_bits: 23 };
pub const F64: Format = Format { exponent_bits: 11, fraction_bits: 52 };

/// The x87 format: the sign and the exponent in the high 16 bits, and a significand with an explicit integer bit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct F80(pub u128);

/// The rounding of x87 arithmetic.
#[derive(Clone, Copy, Debug)]
pub struct Control {
    pub rounding: Rounding,
    /// The number of bits of the significand: 24, 53 or 64.
    pub precision: u32,
}

/// Shift right, and keep in the lowest bit whether a bit that left was set.
fn shift_right_sticky(value: u128, count: u32) -> u128 {
    match count {
        0 => value,
        1..=127 => value >> count | (value << (128 - count) != 0) as u128,
        _ => (value != 0) as u128,
    }
}

impl Value {
    pub fn zero(sign: bool) -> Self {
        Self { sign, class: Class::Zero }
    }

    pub fn infinity(sign: bool) -> Self {
        Self { sign, class: Class::Infinity }
    }

    /// Get the value `significand * 2^(exponent - 127)`.
    pub fn normalized(sign: bool, exponent: i32, significand: u128) -> Self {
        if significand == 0 {
            return Self::zero(sign);
        }
        let shift = significand.leading_zeros();
        Self {
            sign,
            class: Class::Finite { exponent: exponent - shift as i32, significand: significand << shift },
        }
    }

    pub fn from_i64(value: i64) -> Self {
        Self::normalized(value < 0, 127, value.unsigned_abs() as u128)
    }

    pub fn is_nan(&self) -> bool {
        matches!(self.class, Class::Nan { .. })
    }

    pub fn is_zero(&self) -> bool {
        self.class == Class::Zero
    }

    pub fn is_finite(&self) -> bool {
        matches!(self.class, Class::Zero | Class::Finite { .. })
    }

    pub fn negated(self) -> Self {
        Self { sign: !self.sign, ..self }
    }

    /// Get the result of an x87 operation with a NaN operand: the quiet NaN if the other one signals, and otherwise the
    /// NaN with the larger significand.
    fn pick_nan(self, other: Self) -> Self {
        let (Class::Nan { payload: a }, Class::Nan { payload: b }) = (self.class, other.class) else {
            return if self.is_nan() { self } else { other };
        };
        let is_first = match (a & QUIET != 0, b & QUIET != 0) {
            (true, false) => true,
            (false, true) => false,
            _ => a > b || a == b && self.sign <= other.sign,
        };
        if is_first { self } else { other }
    }

    pub fn add(self, other: Self, rounding: Rounding) -> Self {
        use Class::*;
        let zero_sign = if self.sign == other.sign { self.sign } else { rounding == Rounding::Down };
        match (self.class, other.class) {
            (Nan { .. }, _) | (_, Nan { .. }) => self.pick_nan(other),
            (Infinity, Infinity) if self.sign != other.sign => DEFAULT_NAN,
            (Infinity, _) => self,
            (_, Infinity) => other,
            (Zero, Zero) => Self::zero(zero_sign),
            (Zero, _) => other,
            (_, Zero) => self,
            (Finite { exponent: ea, significand: a }, Finite { exponent: eb, significand: b }) => {
                let exponent = ea.max(eb);
                let a = shift_right_sticky(a, 2 + (exponent - ea) as u32);
                let b = shift_right_sticky(b, 2 + (exponent - eb) as u32);
                if self.sign == other.sign {
                    return Self::normalized(self.sign, exponent + 2, a + b);
                }
                match a.cmp(&b) {
                    Ordering::Equal => Self::zero(zero_sign),
                    Ordering::Greater => Self::normalized(self.sign, exponent + 2, a - b),
                    Ordering::Less => Self::normalized(other.sign, exponent + 2, b - a),
                }
            }
        }
    }

    pub fn sub(self, other: Self, rounding: Rounding) -> Self {
        if other.is_nan() { self.add(other, rounding) } else { self.add(other.negated(), rounding) }
    }

    pub fn mul(self, other: Self) -> Self {
        use Class::*;
        let sign = self.sign != other.sign;
        match (self.class, other.class) {
            (Nan { .. }, _) | (_, Nan { .. }) => self.pick_nan(other),
            (Infinity, Zero) | (Zero, Infinity) => DEFAULT_NAN,
            (Infinity, _) | (_, Infinity) => Self::infinity(sign),
            (Zero, _) | (_, Zero) => Self::zero(sign),
            (Finite { exponent: ea, significand: a }, Finite { exponent: eb, significand: b }) => {
                Self::normalized(sign, ea + eb + 1, (a >> 64) * (b >> 64))
            }
        }
    }

    pub fn div(self, other: Self) -> Self {
        use Class::*;
        let sign = self.sign != other.sign;
        match (self.class, other.class) {
            (Nan { .. }, _) | (_, Nan { .. }) => self.pick_nan(other),
            (Infinity, Infinity) | (Zero, Zero) => DEFAULT_NAN,
            (Infinity, _) | (_, Zero) => Self::infinity(sign),
            (Zero, _) | (_, Infinity) => Self::zero(sign),
            (Finite { exponent: ea, significand: a }, Finite { exponent: eb, significand: b }) => {
                let divisor = b >> 64;
                let high = a / divisor;
                let rest = a % divisor;
                let low = (rest << 63) / divisor;
                let is_inexact = (rest << 63) % divisor != 0;
                Self::normalized(sign, ea - eb, high << 63 | low).with_sticky(is_inexact)
            }
        }
    }

    pub fn sqrt(self) -> Self {
        match self.class {
            Class::Nan { .. } | Class::Zero => self,
            _ if self.sign => DEFAULT_NAN,
            Class::Infinity => self,
            Class::Finite { exponent, significand } => {
                // The value is `radicand * 2^(even - 126)`.
                let (even, radicand) = if exponent & 1 == 0 {
                    (exponent, significand >> 1)
                } else {
                    (exponent - 1, significand)
                };
                let root = radicand.isqrt();
                let rest = radicand - root * root;
                // The root has 64 bits. The next bit tells whether the rest is more than half of the lowest bit.
                let half = rest > root;
                Self::normalized(false, even / 2 + 63, root << 1 | half as u128).with_sticky(rest != 0)
            }
        }
    }

    fn with_sticky(self, is_inexact: bool) -> Self {
        match self.class {
            Class::Finite { exponent, significand } => Self {
                class: Class::Finite { exponent, significand: significand | is_inexact as u128 },
                ..self
            },
            _ => self,
        }
    }

    /// Compare two values. Return `None` if one is a NaN.
    pub fn compare(self, other: Self) -> Option<Ordering> {
        use Class::*;
        let rank = |value: Self| match value.class {
            Zero => (0, 0, 0),
            Finite { exponent, significand } => (1, exponent, significand),
            _ => (2, 0, 0),
        };
        if self.is_nan() || other.is_nan() {
            return None;
        }
        if self.is_zero() && other.is_zero() {
            return Some(Ordering::Equal);
        }
        Some(match (self.sign, other.sign) {
            (false, false) => rank(self).cmp(&rank(other)),
            (true, true) => rank(other).cmp(&rank(self)),
            (true, false) => Ordering::Less,
            (false, true) => Ordering::Greater,
        })
    }

    /// Round to an integral value.
    pub fn round(self, rounding: Rounding) -> Self {
        let Class::Finite { exponent, .. } = self.class else { return self };
        if exponent >= 127 {
            return self;
        }
        let magnitude = self.round_magnitude(rounding).expect("the exponent is less than 127");
        Self::normalized(self.sign, 127, magnitude)
    }

    /// Round the magnitude of a finite value to an integer. Return `None` if it does not fit.
    fn round_magnitude(self, rounding: Rounding) -> Option<u128> {
        match self.class {
            Class::Zero => Some(0),
            Class::Finite { exponent, .. } if exponent < -1 => {
                Some(rounding.rounds_up(self.sign, false, false, true) as u128)
            }
            Class::Finite { exponent, significand } if exponent < 127 => {
                let count = (127 - exponent) as u32;
                let whole = if count == 128 { 0 } else { significand >> count };
                let half = significand >> (count - 1) & 1 != 0;
                let rest = count > 1 && significand << (129 - count) != 0;
                Some(whole + rounding.rounds_up(self.sign, whole & 1 != 0, half, rest) as u128)
            }
            _ => None,
        }
    }

    /// Convert to a signed integer of `bits` bits. Return `None` if the value does not fit.
    pub fn to_integer(self, bits: u32, rounding: Rounding) -> Option<i64> {
        let magnitude = self.round_magnitude(rounding)?;
        let limit = 1_u128 << (bits - 1);
        match self.sign {
            true if magnitude <= limit => Some((magnitude as i128).wrapping_neg() as i64),
            false if magnitude < limit => Some(magnitude as i64),
            _ => None,
        }
    }

    /// Multiply by a power of two.
    pub fn scale(self, power: i32) -> Self {
        match self.class {
            Class::Finite { exponent, significand } => {
                Self { class: Class::Finite { exponent: exponent + power, significand }, ..self }
            }
            _ => self,
        }
    }
}

/// Round a significand to its `bits` highest bits. Return the bits, and whether they grew by one bit.
fn round_significand(significand: u128, bits: u32, sign: bool, rounding: Rounding) -> (u64, bool) {
    let kept = (significand >> (128 - bits)) as u64;
    let half = significand << bits >> 127 != 0;
    let rest = significand << (bits + 1) != 0;
    if !rounding.rounds_up(sign, kept & 1 != 0, half, rest) {
        return (kept, false);
    }
    let next = kept as u128 + 1;
    if next >> bits != 0 { ((next >> 1) as u64, true) } else { (next as u64, false) }
}

impl Format {
    fn bias(self) -> i32 {
        (1 << (self.exponent_bits - 1)) - 1
    }

    fn sign_shift(self) -> u32 {
        self.exponent_bits + self.fraction_bits
    }

    pub fn unpack(self, bits: u64) -> Value {
        let sign = bits >> self.sign_shift() & 1 != 0;
        let fraction = bits & ((1 << self.fraction_bits) - 1);
        let exponent = (bits >> self.fraction_bits) as i32 & ((1 << self.exponent_bits) - 1);
        let class = match exponent {
            0 if fraction == 0 => Class::Zero,
            0 => {
                return Value::normalized(
                    sign,
                    1 - self.bias(),
                    (fraction as u128) << (127 - self.fraction_bits),
                );
            }
            _ if exponent == (1 << self.exponent_bits) - 1 => match fraction {
                0 => Class::Infinity,
                _ => Class::Nan { payload: fraction << (63 - self.fraction_bits) },
            },
            _ => Class::Finite {
                exponent: exponent - self.bias(),
                significand: 1 << 127 | (fraction as u128) << (127 - self.fraction_bits),
            },
        };
        Value { sign, class }
    }

    pub fn is_denormal(self, bits: u64) -> bool {
        let magnitude = bits & ((1 << self.sign_shift()) - 1);
        magnitude != 0 && magnitude >> self.fraction_bits == 0
    }

    pub fn is_signaling(self, bits: u64) -> bool {
        self.unpack(bits).is_nan() && bits >> (self.fraction_bits - 1) & 1 == 0
    }

    /// Round and pack a value. A NaN becomes quiet. `flushes` replaces a result that is too small for a normal number with zero.
    pub fn pack(self, value: Value, rounding: Rounding, flushes: bool) -> u64 {
        let sign = (value.sign as u64) << self.sign_shift();
        let infinity = ((1_u64 << self.exponent_bits) - 1) << self.fraction_bits;
        let (exponent, significand) = match value.class {
            Class::Zero => return sign,
            Class::Infinity => return sign | infinity,
            Class::Nan { payload } => {
                return sign | infinity | (payload | QUIET) >> (63 - self.fraction_bits);
            }
            Class::Finite { exponent, significand } => (exponent + self.bias(), significand),
        };
        if exponent <= 0 {
            if flushes {
                return sign;
            }
            let shifted = shift_right_sticky(significand, 1 + exponent.unsigned_abs());
            // A value that grows to a normal number sets the lowest bit of the exponent.
            return sign | round_significand(shifted, self.fraction_bits + 1, value.sign, rounding).0;
        }
        let (kept, has_grown) = round_significand(significand, self.fraction_bits + 1, value.sign, rounding);
        let exponent = exponent as i64 + has_grown as i64;
        if exponent >= (1 << self.exponent_bits) - 1 {
            let is_infinite = rounding.rounds_up(value.sign, true, true, true);
            return sign | if is_infinite { infinity } else { infinity - 1 };
        }
        sign | (exponent as u64) << self.fraction_bits | kept & ((1 << self.fraction_bits) - 1)
    }
}

impl F80 {
    pub const ZERO: Self = Self(0);
    pub const ONE: Self = Self::new(0x3FFF, 1 << 63);
    pub const DEFAULT_NAN: Self = Self::new(0xFFFF, 3 << 62);

    pub const fn new(high: u16, significand: u64) -> Self {
        Self((high as u128) << 64 | significand as u128)
    }

    pub fn high(self) -> u16 {
        (self.0 >> 64) as u16
    }

    pub fn significand(self) -> u64 {
        self.0 as u64
    }

    pub fn exponent(self) -> i32 {
        (self.high() & 0x7FFF) as i32
    }

    pub fn sign(self) -> bool {
        self.high() & 0x8000 != 0
    }

    pub fn is_nan(self) -> bool {
        self.unpack().is_nan()
    }

    pub fn is_signaling(self) -> bool {
        self.is_unsupported() || self.is_nan() && self.significand() & QUIET == 0
    }

    pub fn is_denormal(self) -> bool {
        self.exponent() == 0 && self.significand() != 0
    }

    /// Whether the integer bit does not agree with the exponent. The processor handles the value like a NaN.
    pub fn is_unsupported(self) -> bool {
        self.exponent() != 0 && self.significand() >> 63 == 0
    }

    pub fn unpack(self) -> Value {
        let (sign, significand) = (self.sign(), self.significand());
        if self.is_unsupported() {
            return DEFAULT_NAN;
        }
        let class = match self.exponent() {
            0 => return Value::normalized(sign, 1 - 0x3FFF, (significand as u128) << 64),
            0x7FFF if significand << 1 == 0 => Class::Infinity,
            0x7FFF => Class::Nan { payload: significand & ((1 << 63) - 1) },
            exponent => {
                Class::Finite { exponent: exponent - 0x3FFF, significand: (significand as u128) << 64 }
            }
        };
        Value { sign, class }
    }

    /// Round and pack a value. A NaN becomes quiet. The precision does not limit the exponent.
    pub fn pack(value: Value, control: Control) -> Self {
        let pack =
            |exponent: u16, significand: u64| Self::new((value.sign as u16) << 15 | exponent, significand);
        let (exponent, significand) = match value.class {
            Class::Zero => return pack(0, 0),
            Class::Infinity => return pack(0x7FFF, 1 << 63),
            Class::Nan { payload } => return pack(0x7FFF, 1 << 63 | QUIET | payload),
            Class::Finite { exponent, significand } => (exponent + 0x3FFF, significand),
        };
        let shift = 64 - control.precision;
        if exponent <= 0 {
            let shifted = shift_right_sticky(significand, 1 + exponent.unsigned_abs());
            let kept = round_significand(shifted, control.precision, value.sign, control.rounding).0 << shift;
            return pack((kept >> 63) as u16, kept);
        }
        let (kept, has_grown) =
            round_significand(significand, control.precision, value.sign, control.rounding);
        let exponent = exponent + has_grown as i32;
        if exponent >= 0x7FFF {
            return if control.rounding.rounds_up(value.sign, true, true, true) {
                pack(0x7FFF, 1 << 63)
            } else {
                pack(0x7FFE, u64::MAX << shift)
            };
        }
        pack(exponent as u16, kept << shift)
    }

    /// Pack a value that fits.
    pub fn from_value(value: Value) -> Self {
        Self::pack(value, Control { rounding: Rounding::Nearest, precision: 64 })
    }

    pub fn from_f64(value: f64) -> Self {
        Self::from_value(F64.unpack(value.to_bits()))
    }

    pub fn to_f64(self, rounding: Rounding) -> f64 {
        f64::from_bits(F64.pack(self.unpack(), rounding, false))
    }
}
