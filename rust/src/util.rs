//! Helpers for paths, URLs, command lines, wildcards and text.
pub mod command_line;
pub mod printf;
pub mod text;
pub mod url;
pub mod wildcard;
pub mod winpath;

use crate::report_types::WideInt;

/// Parse a 64-bit integer with an optional sign: a decimal number, or digits after the prefix `0x`, `0o` or `0b`.
pub fn parse_integer(text: &str) -> Option<i128> {
    let text = text.trim();
    let (sign, digits) = text.strip_prefix('-').map_or((1, text), |digits| (-1, digits));
    Some(sign * i128::from(WideInt::parse(digits)?.to_u64()?))
}
