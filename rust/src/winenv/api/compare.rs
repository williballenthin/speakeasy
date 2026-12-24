//! Order two guest strings the way the Windows and C runtime compare functions do.
//!
//! The compare functions differ in how they fold case, and the direction is important. The C locale folds `A` to `Z`
//! to lower case, so `_stricmp("_", "A")` is less than 0, because `_` (0x5F) is less than `a` (0x61). A fold to upper
//! case gives a result that is greater than 0.
use std::{cmp::Ordering, sync::LazyLock};

use crate::winenv::codepage::{DECODING_TABLE, get_ansi_byte};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fold {
    /// strcmp, wcscmp, CompareStringOrdinal
    None,
    /// _stricmp, _wcsicmp, _wcsnicmp: the C locale
    AsciiLower,
    /// CompareStringOrdinal(bIgnoreCase), RtlCompareUnicodeString(CaseInSensitive)
    Upper,
    /// lstrcmp, CompareString
    Linguistic,
    /// lstrcmpi, CompareString(NORM_IGNORECASE)
    LinguisticIgnoreCase,
}

/// Characters that have a case mapping only since Unicode 16. The case tables of Windows do not have them.
fn has_new_case_mapping(c: char) -> bool {
    matches!(c,
        '\u{19b}' | '\u{264}' | '\u{1c89}'..='\u{1c8a}' | '\u{a7cb}'..='\u{a7cf}' | '\u{a7d2}'..='\u{a7d5}'
        | '\u{a7da}'..='\u{a7dc}' | '\u{10d50}'..='\u{10d85}' | '\u{16ea0}'..='\u{16ed3}')
}

pub fn fold_upper(c: char) -> char {
    // Windows folds each UTF-16 code unit to one code unit, so it does not change "ß" or a character
    // outside the BMP.
    let mut upper = c.to_uppercase();
    match (upper.next(), upper.next()) {
        (Some(upper), None) if u32::from(c) < 0x10000 && !has_new_case_mapping(c) => upper,
        _ => c,
    }
}

/// RtlUpperChar folds a byte in the ANSI code page. If the upper case of a byte is not in the code page,
/// RtlUpperChar does not change the byte.
pub static ANSI_UPPER_TABLE: LazyLock<[u8; 256]> = LazyLock::new(|| {
    std::array::from_fn(|byte| get_ansi_byte(fold_upper(DECODING_TABLE[byte])).unwrap_or(byte as u8))
});

/// Fold the case of a string with the full case folding of Unicode.
fn casefold(s: &str) -> String {
    let mut folded = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            // The Cherokee syllables fold to upper case.
            '\u{13a0}'..='\u{13fd}' | '\u{ab70}'..='\u{abbf}' => folded.extend(c.to_uppercase()),
            'ẞ' => folded.push_str("ss"),
            'ı' => folded.push(c),
            _ if has_new_case_mapping(c) => folded.push(c),
            _ => folded.extend(c.to_uppercase().flat_map(char::to_lowercase)),
        }
    }
    folded
}

fn swapcase(s: &str) -> String {
    // The lower case of the whole string, because the lower case of a capital sigma depends on its position
    let lower = s.to_lowercase();
    let mut lower_end = 0;
    let mut swapped = String::with_capacity(s.len());
    for c in s.chars() {
        let lower_start = lower_end;
        lower_end += c.to_lowercase().map(char::len_utf8).sum::<usize>();
        if has_new_case_mapping(c) {
            swapped.push(c);
        } else if c.is_uppercase() {
            swapped.push_str(&lower[lower_start..lower_end]);
        } else if c.is_lowercase() {
            swapped.extend(c.to_uppercase());
        } else {
            swapped.push(c);
        }
    }
    swapped
}

fn compare_code_units(s1: &str, s2: &str, fold: impl Fn(char) -> char) -> Ordering {
    let fold_string = |s: &str| -> String { s.chars().map(&fold).collect() };
    fold_string(s1).encode_utf16().cmp(fold_string(s2).encode_utf16())
}

/// Get -1 if `s1` sorts before `s2`, 0 if they are equal, and 1 if `s1` sorts after `s2`.
///
/// The linguistic folds approximate the CompareString sort: they compare the case folded strings first, and do not
/// use the Windows weights for punctuation and symbols. The other folds compare UTF-16 code units. To compare bytes in
/// byte order, decode them as Latin-1.
pub fn get_string_order(s1: &str, s2: &str, fold: Fold) -> i32 {
    let order = match fold {
        Fold::None => compare_code_units(s1, s2, |c| c),
        Fold::AsciiLower => compare_code_units(s1, s2, |c| c.to_ascii_lowercase()),
        Fold::Upper => compare_code_units(s1, s2, fold_upper),
        // Case is only a tie breaker in a linguistic sort, and lower case sorts first.
        Fold::Linguistic => casefold(s1).cmp(&casefold(s2)).then_with(|| swapcase(s1).cmp(&swapcase(s2))),
        Fold::LinguisticIgnoreCase => casefold(s1).cmp(&casefold(s2)),
    };
    order as i32
}
