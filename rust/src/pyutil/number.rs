use std::sync::LazyLock;

use num_bigint::BigInt;
use regex::Regex;

use super::repr::repr_str;
use crate::{bail, errors::Result};

/// The largest number of decimal digits that `int` converts.
const MAX_DIGITS: usize = 4300;

static DECIMAL_DIGIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\p{Nd}").expect("the pattern is valid"));

/// Get the value of a decimal digit of any script. Each script has its ten digits in one run that starts with 0.
pub fn to_decimal(c: char) -> Option<u32> {
    if c.is_ascii() {
        return c.to_digit(10);
    }
    let is_digit = |c: char| DECIMAL_DIGIT.is_match(c.encode_utf8(&mut [0; 4]));
    if !is_digit(c) {
        return None;
    }
    let before = (0..u32::from(c)).rev().map_while(char::from_u32).take_while(|&c| is_digit(c));
    Some(before.count() as u32 % 10)
}

/// Remove the underscores between digits. Return `None` if an underscore is not between two digits.
fn remove_underscores(text: &str, is_digit: impl Fn(char) -> bool) -> Option<String> {
    let mut out = String::with_capacity(text.len());
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        if c != '_' {
            out.push(c);
        } else if !out.ends_with(&is_digit) || !chars.peek().is_some_and(|&next| is_digit(next)) {
            return None;
        }
    }
    Some(out)
}

fn to_digit(c: char, base: u32) -> Option<u32> {
    if c.is_ascii() { c.to_digit(base) } else { to_decimal(c).filter(|&digit| digit < base) }
}

fn parse(text: &str, base: u32) -> Option<BigInt> {
    let text = text.trim();
    let (negative, digits) = match text.strip_prefix('-') {
        Some(digits) => (true, digits),
        None => (false, text.strip_prefix('+').unwrap_or(text)),
    };
    let prefix = digits.get(..2).map(str::to_ascii_lowercase);
    let prefix_base = match prefix.as_deref() {
        Some("0x") => 16,
        Some("0o") => 8,
        Some("0b") => 2,
        _ => 0,
    };
    let (digits, actual_base) = match base {
        // One underscore can follow the prefix.
        _ if prefix_base != 0 && (base == 0 || base == prefix_base) => {
            (digits[2..].strip_prefix('_').unwrap_or(&digits[2..]), prefix_base)
        }
        0 => (digits, 10),
        _ => (digits, base),
    };
    let digits = remove_underscores(digits, |c| to_digit(c, actual_base).is_some())?;
    let digits: String = digits
        .chars()
        .map(|c| char::from_digit(to_digit(c, actual_base)?, actual_base))
        .collect::<Option<_>>()?;
    let has_leading_zero = digits.starts_with('0') && digits.contains(|c| c != '0');
    if base == 0 && actual_base == 10 && has_leading_zero {
        return None;
    }
    let value = BigInt::parse_bytes(digits.as_bytes(), actual_base)?;
    Some(if negative { -value } else { value })
}

/// Parse an integer: `int(text, base)`. The base is 2 to 36.
///
/// # Errors
/// `EmuError::Value` if the text is not a number, or a decimal number has more than 4300 digits.
pub fn parse_int(text: &str, base: u32) -> Result<BigInt> {
    parse_with_message(text, base)
}

/// Parse an integer with the base of its prefix `0x`, `0o` or `0b`, else 10: `int(text, 0)`.
///
/// # Errors
/// As for [`parse_int`]. A decimal number that starts with 0 is also not valid.
pub fn parse_int_with_prefix(text: &str) -> Result<BigInt> {
    parse_with_message(text, 0)
}

fn parse_with_message(text: &str, base: u32) -> Result<BigInt> {
    let digits = text.chars().filter(|&c| to_digit(c, 10).is_some()).count();
    let Some(value) = parse(text, base) else {
        bail!(Value, "invalid literal for int() with base {base}: {}", repr_str(text));
    };
    let has_prefix = text.contains(['x', 'X', 'o', 'O', 'b', 'B']);
    if digits > MAX_DIGITS && !has_prefix && !base.max(1).is_power_of_two()
        || digits > MAX_DIGITS && base == 0 && !has_prefix
    {
        bail!(
            Value,
            "Exceeds the limit (4300 digits) for integer string conversion: value has {digits} digits; use \
             sys.set_int_max_str_digits() to increase the limit"
        );
    }
    Ok(value)
}

/// Parse a float: `float(text)`.
///
/// # Errors
/// `EmuError::Value` if the text is not a number.
pub fn parse_float(text: &str) -> Result<f64> {
    let ascii: String = text
        .trim()
        .chars()
        .map(|c| to_decimal(c).and_then(|digit| char::from_digit(digit, 10)).unwrap_or(c))
        .collect();
    match remove_underscores(&ascii, |c| c.is_ascii_digit()).and_then(|text| text.parse().ok()) {
        Some(value) => Ok(value),
        None => bail!(Value, "could not convert string to float: {}", repr_str(text)),
    }
}
