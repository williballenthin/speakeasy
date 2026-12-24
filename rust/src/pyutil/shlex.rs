//! `shlex`: split a command line with the rules of a POSIX shell.
use crate::{bail, errors::Result};

/// Split a command line into its arguments. A backslash outside of single quotes escapes the next character.
///
/// # Errors
/// `EmuError::Value` if a quote has no end or no character follows a backslash.
pub fn split(text: &str) -> Result<Vec<String>> {
    let mut tokens = Vec::new();
    let mut token = String::new();
    // A pair of quotes makes a token also when nothing is in it.
    let mut has_token = false;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' | '\t' | '\r' | '\n' => {
                if has_token {
                    tokens.push(std::mem::take(&mut token));
                }
                has_token = false;
            }
            '\\' => {
                let Some(escaped) = chars.next() else {
                    bail!(Value, "No escaped character");
                };
                token.push(escaped);
                has_token = true;
            }
            '\'' | '"' => {
                has_token = true;
                loop {
                    match chars.next() {
                        None => bail!(Value, "No closing quotation"),
                        Some(end) if end == c => break,
                        Some('\\') if c == '"' => match chars.next() {
                            None => bail!(Value, "No escaped character"),
                            Some(escaped @ ('\\' | '"')) => token.push(escaped),
                            Some(other) => token.extend(['\\', other]),
                        },
                        Some(other) => token.push(other),
                    }
                }
            }
            _ => {
                token.push(c);
                has_token = true;
            }
        }
    }
    if has_token {
        tokens.push(token);
    }
    Ok(tokens)
}
