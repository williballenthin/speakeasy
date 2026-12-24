//! The API handlers of shell32.dll.

/// Split a command line with the rules of CommandLineToArgvW.
///
/// The program name ends at the next quote or whitespace, without escapes. In later arguments, 2n backslashes and a quote
/// give n backslashes and toggle quoting, 2n+1 backslashes and a quote give n backslashes and a literal quote, and other
/// backslashes are literal. In a run of quotes, every third quote is a literal quote, as in Wine CommandLineToArgvW.
pub fn split_command_line(command_line: &str) -> Vec<String> {
    let is_blank = |c: char| c == ' ' || c == '\t';
    let (program, rest) = match command_line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
        None => command_line.split_at(command_line.find(is_blank).unwrap_or(command_line.len())),
    };
    let mut args = vec![program.to_owned()];
    let mut arg = String::new();
    let mut is_started = false;
    let (mut quotes, mut backslashes) = (0, 0);
    let push_backslashes = |arg: &mut String, count| arg.extend(std::iter::repeat_n('\\', count));
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                backslashes += 1;
                is_started = true;
                continue;
            }
            '"' => {
                push_backslashes(&mut arg, backslashes / 2);
                if backslashes % 2 == 1 {
                    arg.push('"');
                } else {
                    quotes += 1;
                }
                while chars.next_if_eq(&'"').is_some() {
                    quotes += 1;
                    if quotes == 3 {
                        arg.push('"');
                        quotes = 0;
                    }
                }
                if quotes == 2 {
                    quotes = 0;
                }
                is_started = true;
            }
            c if is_blank(c) && quotes == 0 => {
                push_backslashes(&mut arg, backslashes);
                let arg = std::mem::take(&mut arg);
                if is_started {
                    args.push(arg);
                }
                is_started = false;
            }
            c => {
                push_backslashes(&mut arg, backslashes);
                arg.push(c);
                is_started = true;
            }
        }
        backslashes = 0;
    }
    if is_started {
        push_backslashes(&mut arg, backslashes);
        args.push(arg);
    }
    args
}
