//! The types of report values: machine words as hex strings, and enums with string values.
use std::fmt;

use serde::{Deserialize, Deserializer, Serialize, Serializer, de};

/// Define an enum whose variants have a string value: `pub enum Color { Red = "red" }`.
///
/// The enum gets `ALL`, `as_str`, `Display`, `FromStr`, and a serde form that is the string value.
#[macro_export]
macro_rules! string_enum {
    ($(#[$meta:meta])* pub enum $name:ident { $($variant:ident = $value:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($variant),+ }

        impl $name {
            pub const ALL: &'static [Self] = &[$(Self::$variant),+];

            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $value),+ }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = $crate::errors::EmuError;

            fn from_str(value: &str) -> $crate::errors::Result<Self> {
                match value {
                    $($value => Ok(Self::$variant),)+
                    _ => $crate::bail!(Value, "'{value}' is not a valid {}", stringify!($name)),
                }
            }
        }

        impl serde::Serialize for $name {
            fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(self.as_str())
            }
        }

        impl<'de> serde::Deserialize<'de> for $name {
            fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let value = std::borrow::Cow::<str>::deserialize(deserializer)?;
                value.parse().map_err(serde::de::Error::custom)
            }
        }
    };
}

/// Write a report value as JSON. With `indent`, each level has this number of spaces, else the JSON is compact.
pub fn model_dump_json<T: Serialize>(value: &T, indent: Option<usize>) -> String {
    let mut out = Vec::new();
    let result = match indent {
        None => value.serialize(&mut serde_json::Serializer::new(&mut out)),
        Some(width) => {
            let spaces = " ".repeat(width);
            let formatter = serde_json::ser::PrettyFormatter::with_indent(spaces.as_bytes());
            value.serialize(&mut serde_json::Serializer::with_formatter(&mut out, formatter))
        }
    };
    result.expect("a report model has only string keys");
    String::from_utf8(out).expect("JSON is UTF-8")
}

/// An unsigned integer without a size limit, for the raw value of an API argument.
///
/// A struct that x86 code passes by value uses more than one argument slot, and the value has all of them.
#[derive(Clone, Debug, PartialEq, Eq, Hash, Default)]
pub struct WideInt {
    low: u64,
    /// The words above `low`, from the lowest. The last one is not 0.
    high: Vec<u64>,
}

impl WideInt {
    /// Join argument slots of `ptr_size` bytes, the lowest slot first.
    pub fn from_slots(slots: &[u64], ptr_size: usize) -> Self {
        let words: Vec<u64> = match ptr_size {
            4 => slots
                .chunks(2)
                .map(|pair| (pair[0] & 0xFFFF_FFFF) | (pair.get(1).copied().unwrap_or(0) << 32))
                .collect(),
            _ => slots.to_vec(),
        };
        Self::from_words(words)
    }

    fn from_words(mut words: Vec<u64>) -> Self {
        while words.last() == Some(&0) {
            words.pop();
        }
        if words.is_empty() {
            return Self::default();
        }
        let low = words.remove(0);
        Self { low, high: words }
    }

    /// The low 64 bits.
    pub fn low_u64(&self) -> u64 {
        self.low
    }

    /// The value, or `None` if it has more than 64 bits.
    pub fn to_u64(&self) -> Option<u64> {
        self.high.is_empty().then_some(self.low)
    }

    /// Parse an integer literal: `0x`, `0o` or `0b` and the digits, or a decimal number without a leading zero.
    pub fn parse(text: &str) -> Option<Self> {
        let text = text.trim();
        let text = text.strip_prefix('+').unwrap_or(text);
        let (digits, base) = match text.get(..2).map(str::to_ascii_lowercase).as_deref() {
            Some("0x") => (&text[2..], 16),
            Some("0o") => (&text[2..], 8),
            Some("0b") => (&text[2..], 2),
            _ => (text, 10),
        };
        let digits = if base == 10 { digits } else { digits.strip_prefix('_').unwrap_or(digits) };
        if digits.split('_').any(str::is_empty) {
            return None;
        }
        if base == 10 && digits.starts_with('0') && digits.bytes().any(|c| c != b'0' && c != b'_') {
            return None;
        }
        let mut words = vec![0u64];
        for c in digits.chars().filter(|&c| c != '_') {
            let mut carry = u128::from(c.to_digit(base)?);
            for word in &mut words {
                let sum = u128::from(*word) * u128::from(base) + carry;
                *word = sum as u64;
                carry = sum >> 64;
            }
            if carry != 0 {
                words.push(carry as u64);
            }
        }
        Some(Self::from_words(words))
    }
}

impl From<u64> for WideInt {
    fn from(value: u64) -> Self {
        Self { low: value, high: Vec::new() }
    }
}

/// `{:x}` and `{:#x}`, for example `0x1f`.
impl fmt::LowerHex for WideInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut words = self.high.iter().rev().chain([&self.low]);
        let first = words.next().copied().unwrap_or(0);
        let prefix = if f.alternate() { "0x" } else { "" };
        write!(f, "{prefix}{first:x}")?;
        words.try_for_each(|word| write!(f, "{word:016x}"))
    }
}

impl Serialize for WideInt {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.to_u64() {
            Some(value) => hex_int::serialize(&value, serializer),
            None => serializer.collect_str(&format_args!("{self:#x}")),
        }
    }
}

impl<'de> Deserialize<'de> for WideInt {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct Visitor;

        impl de::Visitor<'_> for Visitor {
            type Value = WideInt;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an unsigned integer or a string such as \"0x1f\"")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<WideInt, E> {
                let is_hex = value.get(..2).is_some_and(|prefix| prefix.eq_ignore_ascii_case("0x"));
                let number = if is_hex { WideInt::parse(value) } else { None };
                number.ok_or_else(|| E::invalid_value(de::Unexpected::Str(value), &self))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<WideInt, E> {
                Ok(value.into())
            }
        }

        deserializer.deserialize_any(Visitor)
    }
}

/// A machine word, such as an address, a pointer, a handle or a register value, as a `0x`-prefixed hex string.
///
/// A 64-bit word can be above 2**53 or 2**63. JavaScript, Go `interface{}`, jq and int64 stores such as SQLite lose
/// such a value as a JSON number, and they give no error.
pub mod hex_int {
    use super::*;

    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        let mut buffer = [0u8; 18];
        let mut start = buffer.len();
        let mut rest = *value;
        loop {
            start -= 1;
            buffer[start] = b"0123456789abcdef"[(rest & 0xF) as usize];
            rest >>= 4;
            if rest == 0 {
                break;
            }
        }
        start -= 2;
        buffer[start..start + 2].copy_from_slice(b"0x");
        serializer.serialize_str(std::str::from_utf8(&buffer[start..]).expect("hex digits are ASCII"))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let value = WideInt::deserialize(deserializer)?;
        value.to_u64().ok_or_else(|| de::Error::custom(format_args!("{value:#x} has more than 64 bits")))
    }
}

/// A [`hex_int`] value inside a container.
#[derive(Serialize, Deserialize)]
#[serde(transparent)]
struct HexInt(#[serde(with = "hex_int")] u64);

pub mod hex_int_optional {
    use super::*;

    pub fn serialize<S: Serializer>(value: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        value.map(HexInt).serialize(serializer)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<u64>, D::Error> {
        Ok(Option::<HexInt>::deserialize(deserializer)?.map(|value| value.0))
    }
}

pub mod hex_int_list {
    use super::*;

    pub fn serialize<S: Serializer>(values: &[u64], serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(values.iter().map(|&value| HexInt(value)))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<u64>, D::Error> {
        Ok(Vec::<HexInt>::deserialize(deserializer)?.into_iter().map(|value| value.0).collect())
    }
}

pub mod hex_int_list_optional {
    use super::*;

    pub fn serialize<S: Serializer>(values: &Option<Vec<u64>>, serializer: S) -> Result<S::Ok, S::Error> {
        match values {
            Some(values) => hex_int_list::serialize(values, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<Vec<u64>>, D::Error> {
        let values = Option::<Vec<HexInt>>::deserialize(deserializer)?;
        Ok(values.map(|values| values.into_iter().map(|value| value.0).collect()))
    }
}

pub mod hex_int_map {
    use indexmap::IndexMap;

    use super::*;

    pub fn serialize<S: Serializer>(
        values: &IndexMap<String, u64>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_map(values.iter().map(|(name, &value)| (name, HexInt(value))))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<IndexMap<String, u64>, D::Error> {
        let values = IndexMap::<String, HexInt>::deserialize(deserializer)?;
        Ok(values.into_iter().map(|(name, value)| (name, value.0)).collect())
    }
}

pub mod hex_int_map_optional {
    use indexmap::IndexMap;

    use super::*;

    pub fn serialize<S: Serializer>(
        values: &Option<IndexMap<String, u64>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        match values {
            Some(values) => hex_int_map::serialize(values, serializer),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<IndexMap<String, u64>>, D::Error> {
        let values = Option::<IndexMap<String, HexInt>>::deserialize(deserializer)?;
        Ok(values.map(|values| values.into_iter().map(|(name, value)| (name, value.0)).collect()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wide_int_joins_the_argument_slots() {
        let hex = |slots: &[u64], ptr_size| format!("{:#x}", WideInt::from_slots(slots, ptr_size));
        assert_eq!(hex(&[1, 2, 3], 4), "0x30000000200000001");
        assert_eq!(hex(&[0xFFFF_FFFF_0000_0001, 0, 0, 0], 4), "0x1");
        assert_eq!(hex(&[1, 0xF000_0000_0000_0000], 8), "0xf0000000000000000000000000000001");
        assert_eq!(hex(&[], 4), "0x0");
    }

    #[test]
    fn wide_int_parses_integer_literals() {
        let parse = |text| WideInt::parse(text).and_then(|value| value.to_u64());
        assert_eq!(parse("0x1F"), Some(0x1F));
        assert_eq!(parse(" 0x_1f "), Some(0x1F));
        assert_eq!(parse("0B11"), Some(3));
        assert_eq!(parse("1_0"), Some(10));
        assert_eq!(parse("00"), Some(0));
        for text in ["", "0x", "010", "1__0", "_1", "1_", "-1", "0x-1", "é"] {
            assert_eq!(WideInt::parse(text), None, "{text}");
        }
        let wide = "0x123456789abcdef0000000000000000123456789abcdef";
        assert_eq!(format!("{:#x}", WideInt::parse(wide).unwrap()), wide);
    }
}
