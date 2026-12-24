//! `json`: read and write JSON text with the results and the error messages of the Python module.
use indexmap::IndexMap;

use super::{Value, repr_float};

/// The nesting of lists and objects at which Python stops with a `RecursionError`.
const MAX_DEPTH: usize = 5000;

/// JSON text that is not valid.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{msg}: line {lineno} column {colno} (char {pos})")]
pub struct JsonDecodeError {
    pub msg: String,
    /// The index of the character at which the error is.
    pub pos: usize,
    pub lineno: usize,
    pub colno: usize,
}

struct Decoder {
    text: Vec<char>,
}

type Result<T> = std::result::Result<T, JsonDecodeError>;

/// Parse JSON text: `json.loads`. The last one of two equal keys of an object gives the value.
///
/// # Errors
/// If the text is not valid JSON. `NaN`, `Infinity` and `-Infinity` are valid.
pub fn loads(text: &str) -> Result<Value> {
    let decoder = Decoder { text: text.chars().collect() };
    if decoder.text.first() == Some(&'\u{feff}') {
        return Err(decoder.get_error("Unexpected UTF-8 BOM (decode using utf-8-sig)", 0));
    }
    let start = decoder.skip_whitespace(0);
    let (value, end) = decoder.read_value(start, 0)?;
    let end = decoder.skip_whitespace(end);
    if end != decoder.text.len() {
        return Err(decoder.get_error("Extra data", end));
    }
    Ok(value)
}

impl Decoder {
    fn get_error(&self, msg: &str, pos: usize) -> JsonDecodeError {
        let before = &self.text[..pos.min(self.text.len())];
        let lineno = before.iter().filter(|&&c| c == '\n').count() + 1;
        let colno = match before.iter().rposition(|&c| c == '\n') {
            Some(newline) => pos - newline,
            None => pos + 1,
        };
        JsonDecodeError { msg: msg.to_string(), pos, lineno, colno }
    }

    fn get(&self, at: usize) -> Option<char> {
        self.text.get(at).copied()
    }

    fn skip_whitespace(&self, mut at: usize) -> usize {
        while matches!(self.get(at), Some(' ' | '\t' | '\n' | '\r')) {
            at += 1;
        }
        at
    }

    fn starts_with(&self, at: usize, word: &str) -> bool {
        word.chars().enumerate().all(|(i, c)| self.get(at + i) == Some(c))
    }

    fn read_value(&self, at: usize, depth: usize) -> Result<(Value, usize)> {
        if depth > MAX_DEPTH {
            return Err(self.get_error("maximum recursion depth exceeded", at));
        }
        let words = [
            ("null", Value::None),
            ("true", Value::Bool(true)),
            ("false", Value::Bool(false)),
            ("NaN", Value::Float(f64::NAN)),
            ("Infinity", Value::Float(f64::INFINITY)),
            ("-Infinity", Value::Float(f64::NEG_INFINITY)),
        ];
        match self.get(at) {
            Some('"') => self.read_string(at + 1).map(|(text, end)| (Value::Str(text), end)),
            Some('{') => self.read_object(at + 1, depth),
            Some('[') => self.read_array(at + 1, depth),
            _ => match words.into_iter().find(|(word, _)| self.starts_with(at, word)) {
                Some((word, value)) => Ok((value, at + word.len())),
                None => self.read_number(at),
            },
        }
    }

    fn read_number(&self, start: usize) -> Result<(Value, usize)> {
        let skip_digits = |mut at: usize| {
            while self.get(at).is_some_and(|c| c.is_ascii_digit()) {
                at += 1;
            }
            at
        };
        let first = start + usize::from(self.get(start) == Some('-'));
        let mut end = match self.get(first) {
            Some('0') => first + 1,
            Some('1'..='9') => skip_digits(first),
            _ => return Err(self.get_error("Expecting value", start)),
        };
        let mut is_float = false;
        if self.get(end) == Some('.') && skip_digits(end + 1) > end + 1 {
            end = skip_digits(end + 1);
            is_float = true;
        }
        if matches!(self.get(end), Some('e' | 'E')) {
            let digits = end + 1 + usize::from(matches!(self.get(end + 1), Some('+' | '-')));
            if skip_digits(digits) > digits {
                end = skip_digits(digits);
                is_float = true;
            }
        }
        let text: String = self.text[start..end].iter().collect();
        let value = if is_float {
            Value::Float(text.parse().expect("the text is a float"))
        } else {
            let number =
                super::parse_int(&text, 10).map_err(|error| self.get_error(&error.to_string(), start))?;
            Value::Int(number)
        };
        Ok((value, end))
    }

    fn read_hex(&self, at: usize) -> Result<u32> {
        let digits = self.text.get(at..at + 4).unwrap_or_default();
        let value = digits.iter().try_fold(0, |value, c| Some(value << 4 | c.to_digit(16)?));
        value.filter(|_| digits.len() == 4).ok_or_else(|| self.get_error("Invalid \\uXXXX escape", at - 1))
    }

    /// Read a string whose first character is at `start`, and get the position after its end quote.
    fn read_string(&self, start: usize) -> Result<(String, usize)> {
        let mut out = String::new();
        let mut at = start;
        loop {
            let c =
                self.get(at).ok_or_else(|| self.get_error("Unterminated string starting at", start - 1))?;
            at += 1;
            match c {
                '"' => return Ok((out, at)),
                '\\' => {}
                '\0'..='\x1f' => return Err(self.get_error("Invalid control character at", at - 1)),
                _ => {
                    out.push(c);
                    continue;
                }
            }
            let escape =
                self.get(at).ok_or_else(|| self.get_error("Unterminated string starting at", start - 1))?;
            at += 1;
            out.push(match escape {
                '"' | '\\' | '/' => escape,
                'b' => '\x08',
                'f' => '\x0c',
                'n' => '\n',
                'r' => '\r',
                't' => '\t',
                'u' => {
                    let mut code = self.read_hex(at)?;
                    at += 4;
                    if (0xD800..0xDC00).contains(&code) && self.starts_with(at, "\\u") {
                        let low = self.read_hex(at + 2)?;
                        if (0xDC00..0xE000).contains(&low) {
                            code = 0x10000 + ((code - 0xD800) << 10 | (low - 0xDC00));
                            at += 6;
                        }
                    }
                    char::from_u32(code).unwrap_or(char::REPLACEMENT_CHARACTER)
                }
                _ => return Err(self.get_error("Invalid \\escape", at - 2)),
            });
        }
    }

    fn read_object(&self, start: usize, depth: usize) -> Result<(Value, usize)> {
        let mut items = IndexMap::new();
        let mut at = self.skip_whitespace(start);
        if self.get(at) == Some('}') {
            return Ok((Value::Dict(items), at + 1));
        }
        loop {
            if self.get(at) != Some('"') {
                return Err(self.get_error("Expecting property name enclosed in double quotes", at));
            }
            let (key, end) = self.read_string(at + 1)?;
            at = self.skip_whitespace(end);
            if self.get(at) != Some(':') {
                return Err(self.get_error("Expecting ':' delimiter", at));
            }
            let (value, end) = self.read_value(self.skip_whitespace(at + 1), depth + 1)?;
            items.insert(key, value);
            at = self.skip_whitespace(end);
            match self.get(at) {
                Some('}') => return Ok((Value::Dict(items), at + 1)),
                Some(',') => {}
                _ => return Err(self.get_error("Expecting ',' delimiter", at)),
            }
            let comma = at;
            at = self.skip_whitespace(at + 1);
            if self.get(at) == Some('}') {
                return Err(self.get_error("Illegal trailing comma before end of object", comma));
            }
        }
    }

    fn read_array(&self, start: usize, depth: usize) -> Result<(Value, usize)> {
        let mut items = Vec::new();
        let mut at = self.skip_whitespace(start);
        if self.get(at) == Some(']') {
            return Ok((Value::List(items), at + 1));
        }
        loop {
            let (value, end) = self.read_value(at, depth + 1)?;
            items.push(value);
            at = self.skip_whitespace(end);
            match self.get(at) {
                Some(']') => return Ok((Value::List(items), at + 1)),
                Some(',') => {}
                _ => return Err(self.get_error("Expecting ',' delimiter", at)),
            }
            let comma = at;
            at = self.skip_whitespace(at + 1);
            if self.get(at) == Some(']') {
                return Err(self.get_error("Illegal trailing comma before end of array", comma));
            }
        }
    }
}

/// Write a value as JSON text with ASCII characters only: `json.dumps(value, indent=indent, sort_keys=sort_keys)`.
pub fn dumps(value: &Value, indent: Option<usize>, sort_keys: bool) -> String {
    let mut out = String::new();
    write_value(&mut out, value, indent, sort_keys, 0);
    out
}

fn write_value(out: &mut String, value: &Value, indent: Option<usize>, sort_keys: bool, level: usize) {
    match value {
        Value::None => out.push_str("null"),
        Value::Bool(value) => out.push_str(if *value { "true" } else { "false" }),
        Value::Int(value) => out.push_str(&value.to_string()),
        Value::Float(value) if value.is_nan() => out.push_str("NaN"),
        Value::Float(value) if value.is_infinite() => {
            out.push_str(if *value < 0.0 { "-Infinity" } else { "Infinity" })
        }
        Value::Float(value) => out.push_str(&repr_float(*value)),
        Value::Str(text) => write_string(out, text),
        Value::List(items) if items.is_empty() => out.push_str("[]"),
        Value::List(items) => {
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                write_separator(out, i, indent, level + 1);
                write_value(out, item, indent, sort_keys, level + 1);
            }
            write_end(out, indent, level);
            out.push(']');
        }
        Value::Dict(items) if items.is_empty() => out.push_str("{}"),
        Value::Dict(items) => {
            let mut items: Vec<_> = items.iter().collect();
            if sort_keys {
                items.sort_by_key(|(key, _)| *key);
            }
            out.push('{');
            for (i, (key, item)) in items.into_iter().enumerate() {
                write_separator(out, i, indent, level + 1);
                write_string(out, key);
                out.push_str(": ");
                write_value(out, item, indent, sort_keys, level + 1);
            }
            write_end(out, indent, level);
            out.push('}');
        }
    }
}

fn write_separator(out: &mut String, index: usize, indent: Option<usize>, level: usize) {
    if index > 0 {
        out.push_str(if indent.is_some() { "," } else { ", " });
    }
    write_end(out, indent, level);
}

fn write_end(out: &mut String, indent: Option<usize>, level: usize) {
    if let Some(indent) = indent {
        out.push('\n');
        out.extend(std::iter::repeat_n(' ', indent * level));
    }
}

fn write_string(out: &mut String, text: &str) {
    out.push('"');
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\x08' => out.push_str("\\b"),
            '\x0c' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => c.encode_utf16(&mut [0; 2]).iter().for_each(|unit| out.push_str(&format!("\\u{unit:04x}"))),
        }
    }
    out.push('"');
}
