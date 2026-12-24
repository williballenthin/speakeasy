use crate::{bail, errors::Result};

/// Split a command line of the host into its arguments, with the rules of a POSIX shell for quotes and backslashes.
///
/// # Errors
/// `EmuError::Value` if a quote has no end or no character follows a backslash.
pub fn split_posix(text: &str) -> Result<Vec<String>> {
    let mut args = Vec::new();
    // A pair of quotes makes an argument also when nothing is in it.
    let mut arg: Option<String> = None;
    let mut quote = None;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        match c {
            _ if quote == Some(c) => quote = None,
            '\\' if quote != Some('\'') => {
                let Some(escaped) = chars.next() else { bail!(Value, "no character after a backslash") };
                let arg = arg.get_or_insert_default();
                if quote.is_some() && !matches!(escaped, '\\' | '"') {
                    arg.push('\\');
                }
                arg.push(escaped);
            }
            '\'' | '"' if quote.is_none() => {
                quote = Some(c);
                arg.get_or_insert_default();
            }
            ' ' | '\t' | '\r' | '\n' if quote.is_none() => args.extend(arg.take()),
            _ => arg.get_or_insert_default().push(c),
        }
    }
    if quote.is_some() {
        bail!(Value, "no closing quotation mark");
    }
    args.extend(arg);
    Ok(args)
}

/// Join arguments to one command line with the quoting rules of the Microsoft C runtime.
pub fn join_windows<S: AsRef<str>>(args: &[S]) -> String {
    let quote = |arg: &S| {
        let arg = arg.as_ref();
        let mut text = String::new();
        let mut backslashes = 0;
        for c in arg.chars() {
            if c == '"' {
                text.push_str(&"\\".repeat(backslashes + 1));
            }
            backslashes = if c == '\\' { backslashes + 1 } else { 0 };
            text.push(c);
        }
        if arg.is_empty() || arg.contains([' ', '\t']) {
            format!("\"{text}{}\"", "\\".repeat(backslashes))
        } else {
            text
        }
    };
    args.iter().map(quote).collect::<Vec<_>>().join(" ")
}
