//! The `%` operator of Python strings.

/// A conversion: `%`, the flags, the width and the precision.
#[derive(Clone, Copy, Debug, Default)]
pub struct Conversion<'a> {
    pub flags: &'a str,
    pub width: usize,
    pub precision: Option<usize>,
}

/// The digits after the decimal point that a double can have.
const MAX_FRACTION_DIGITS: usize = 1100;

impl Conversion<'_> {
    fn has(&self, flag: char) -> bool {
        self.flags.contains(flag)
    }

    /// Add the sign and the prefix, and pad to the width. `text` starts with the sign of a negative number.
    fn pad(&self, text: &str, is_number: bool, prefix: &str) -> String {
        let (sign, body) = match text.strip_prefix('-') {
            Some(body) if is_number => ("-", body),
            _ if is_number && self.has('+') => ("+", text),
            _ if is_number && self.has(' ') => (" ", text),
            _ => ("", text),
        };
        let length = sign.len() + prefix.len() + body.chars().count();
        let padding = self.width.saturating_sub(length);
        if self.has('-') {
            format!("{sign}{prefix}{body}{}", " ".repeat(padding))
        } else if is_number && self.has('0') {
            format!("{sign}{prefix}{}{body}", "0".repeat(padding))
        } else {
            format!("{}{sign}{prefix}{body}", " ".repeat(padding))
        }
    }

    fn pad_digits(&self, digits: String) -> String {
        let count = self.precision.unwrap_or(0).saturating_sub(digits.len());
        "0".repeat(count) + &digits
    }

    /// `%d`.
    pub fn format_int(&self, value: i128) -> String {
        let digits = self.pad_digits(value.unsigned_abs().to_string());
        self.pad(&if value < 0 { format!("-{digits}") } else { digits }, true, "")
    }

    /// `%o`, `%x` and `%X`.
    pub fn format_unsigned(&self, value: u64, conversion: char) -> String {
        let (digits, prefix) = match conversion {
            'o' => (format!("{value:o}"), "0o"),
            'X' => (format!("{value:X}"), "0X"),
            _ => (format!("{value:x}"), "0x"),
        };
        self.pad(&self.pad_digits(digits), true, if self.has('#') { prefix } else { "" })
    }

    /// `%s` and `%c`. `%c` ignores the precision.
    pub fn format_str(&self, text: &str) -> String {
        match self.precision {
            Some(precision) => self.pad(&text.chars().take(precision).collect::<String>(), false, ""),
            None => self.pad(text, false, ""),
        }
    }

    /// `%e`, `%f`, `%g` and their uppercase forms.
    pub fn format_float(&self, value: f64, conversion: char) -> String {
        let precision = self.precision.unwrap_or(6);
        let is_alternate = self.has('#');
        let magnitude = value.abs();
        let text = if value.is_nan() {
            "nan".to_owned()
        } else if value.is_infinite() {
            "inf".to_owned()
        } else {
            match conversion.to_ascii_lowercase() {
                'e' => format_exponent(magnitude, precision, is_alternate),
                'f' => format_fixed(magnitude, precision, is_alternate),
                _ => format_general(magnitude, precision.max(1), is_alternate),
            }
        };
        let text = if value.is_sign_negative() && !value.is_nan() { format!("-{text}") } else { text };
        let text = if conversion.is_ascii_uppercase() { text.to_ascii_uppercase() } else { text };
        self.pad(&text, true, "")
    }
}

fn format_fixed(value: f64, precision: usize, is_alternate: bool) -> String {
    let digits = precision.min(MAX_FRACTION_DIGITS);
    let mut text = format!("{value:.digits$}");
    if precision == 0 && is_alternate {
        text.push('.');
    }
    text + &"0".repeat(precision - digits)
}

fn split_exponent(value: f64, digits: usize) -> (String, i32) {
    let text = format!("{value:.digits$e}");
    let (mantissa, exponent) = text.split_once('e').expect("the format has an exponent");
    (mantissa.to_owned(), exponent.parse().expect("the exponent is an integer"))
}

fn join_exponent(mantissa: &str, exponent: i32) -> String {
    let sign = if exponent < 0 { '-' } else { '+' };
    format!("{mantissa}e{sign}{:02}", exponent.unsigned_abs())
}

fn format_exponent(value: f64, precision: usize, is_alternate: bool) -> String {
    let digits = precision.min(MAX_FRACTION_DIGITS);
    let (mut mantissa, exponent) = split_exponent(value, digits);
    if precision == 0 && is_alternate {
        mantissa.push('.');
    }
    mantissa += &"0".repeat(precision - digits);
    join_exponent(&mantissa, exponent)
}

fn format_general(value: f64, precision: usize, is_alternate: bool) -> String {
    let (mantissa, exponent) = split_exponent(value, (precision - 1).min(MAX_FRACTION_DIGITS));
    let is_fixed = (-4..precision as i64).contains(&(exponent as i64));
    let mut text = if is_fixed {
        format_fixed(value, (precision as i64 - 1 - exponent as i64) as usize, false)
    } else {
        mantissa
    };
    if is_alternate {
        if !text.contains('.') {
            text.push('.');
        }
    } else if text.contains('.') {
        text.truncate(text.trim_end_matches('0').trim_end_matches('.').len());
    }
    if is_fixed { text } else { join_exponent(&text, exponent) }
}

/// `float.hex`.
pub fn float_hex(value: f64) -> String {
    if value.is_nan() {
        return "nan".to_owned();
    }
    let sign = if value.is_sign_negative() { "-" } else { "" };
    if value.is_infinite() {
        return format!("{sign}inf");
    }
    let bits = value.to_bits();
    let fraction = bits & ((1 << 52) - 1);
    let exponent = (bits >> 52 & 0x7FF) as i32;
    match (exponent, fraction) {
        (0, 0) => format!("{sign}0x0.0p+0"),
        (0, _) => format!("{sign}0x0.{fraction:013x}p-1022"),
        _ => format!("{sign}0x1.{fraction:013x}p{:+}", exponent - 1023),
    }
}
