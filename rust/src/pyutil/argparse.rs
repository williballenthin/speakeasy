//! `argparse.ArgumentParser` for a command line that has only options and no abbreviations of them.
use super::{repr_str, textwrap};

const MAX_HELP_POSITION: usize = 24;
const INDENT: usize = 2;

/// What an option does.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    /// The option takes one value.
    Store,
    /// The option takes no value.
    Flag,
    /// The option takes no value, and has a `--no-` form.
    BooleanOptional,
    /// Print the help and exit.
    Help,
    /// Print the version and exit.
    Version,
}

/// The definition of an option.
#[derive(Clone, Debug)]
pub struct Argument {
    pub option_strings: Vec<String>,
    pub action: Action,
    /// The name of the value in the help, for an option that takes a value.
    pub metavar: String,
    pub help: String,
}

impl Argument {
    pub fn new(option_strings: &[&str], action: Action, metavar: &str, help: &str) -> Self {
        Self {
            option_strings: option_strings.iter().map(ToString::to_string).collect(),
            action,
            metavar: metavar.to_owned(),
            help: help.to_owned(),
        }
    }

    fn takes_value(&self) -> bool {
        self.action == Action::Store
    }

    fn render_usage(&self) -> String {
        match self.action {
            Action::Store => format!("[{} {}]", self.option_strings[0], self.metavar),
            Action::BooleanOptional => format!("[{}]", self.option_strings.join(" | ")),
            _ => format!("[{}]", self.option_strings[0]),
        }
    }

    fn render_invocation(&self) -> String {
        let options = self.option_strings.join(", ");
        if self.takes_value() { format!("{options} {}", self.metavar) } else { options }
    }
}

/// An option on the command line.
#[derive(Clone, Copy, Debug)]
pub struct Match<'a> {
    /// The index of the option in the definitions.
    pub index: usize,
    /// The form of the option that the command line has.
    pub option: &'a str,
    pub value: Option<&'a str>,
}

/// The reason why the program does not continue after the parse.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Exit {
    /// The user asked for this text.
    Output(String),
    /// The command line is not valid.
    Error(String),
}

pub struct ArgumentParser {
    pub prog: String,
    pub description: String,
    pub version: String,
    pub arguments: Vec<Argument>,
    /// The width of the terminal in characters.
    pub columns: usize,
}

/// The interpretation of a string that looks like an option.
struct OptionTuple<'a> {
    /// The index of the definition, or `None` for an unknown option.
    index: Option<usize>,
    option: String,
    /// The value after `=`, or the characters after a short option.
    explicit: Option<&'a str>,
    has_separator: bool,
}

fn is_negative_number(text: &str) -> bool {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let Some(number) = text.strip_prefix('-') else { return false };
    let is_digits = |text: &str| text.chars().all(|c| super::to_decimal(c).is_some());
    match number.split_once('.') {
        Some((whole, fraction)) => is_digits(whole) && !fraction.is_empty() && is_digits(fraction),
        None => !number.is_empty() && is_digits(number),
    }
}

impl ArgumentParser {
    fn find_option(&self, option: &str) -> Option<usize> {
        self.arguments.iter().position(|argument| argument.option_strings.iter().any(|name| name == option))
    }

    /// Get the interpretation of a string as an option, or `None` if it is a value.
    fn parse_optional<'a>(&self, text: &'a str) -> Option<OptionTuple<'a>> {
        let mut chars = text.chars();
        if chars.next() != Some('-') {
            return None;
        }
        let make = |index, option: &str, explicit, has_separator| {
            Some(OptionTuple { index, option: option.to_owned(), explicit, has_separator })
        };
        if let Some(index) = self.find_option(text) {
            return make(Some(index), text, None, false);
        }
        let second = chars.next()?;
        if let Some((option, value)) = text.split_once('=')
            && let Some(index) = self.find_option(option)
        {
            return make(Some(index), option, Some(value), true);
        }
        if second != '-' {
            let (option, value) = text.split_at(1 + second.len_utf8());
            if let Some(index) = self.find_option(option) {
                return make(Some(index), option, Some(value), false);
            }
        }
        if is_negative_number(text) || text.contains(' ') {
            return None;
        }
        make(None, text, None, false)
    }

    fn get_error(&self, index: usize, message: &str) -> Exit {
        Exit::Error(format!("argument {}: {message}", self.arguments[index].option_strings.join("/")))
    }

    /// Parse the command line. Call `store` for each option in their order.
    ///
    /// `store` returns the message of the error if the value of the option is not valid.
    ///
    /// # Errors
    /// The result is an `Exit` if the program must exit.
    pub fn parse_args(
        &self,
        args: &[String],
        mut store: impl FnMut(Match) -> Result<(), String>,
    ) -> Result<(), Exit> {
        let end = args.iter().position(|arg| arg == "--").unwrap_or(args.len());
        let options: Vec<_> = args[..end].iter().map(|arg| self.parse_optional(arg)).collect();
        let mut extras: Vec<String> = Vec::new();
        let mut position = 0;
        while position < args.len() {
            let Some(tuple) = options.get(position).and_then(Option::as_ref) else {
                extras.push(args[position].clone());
                position += 1;
                continue;
            };
            let value =
                options.get(position + 1).filter(|option| option.is_none()).map(|_| &*args[position + 1]);
            position += 1;
            let (matches, takes_next) = self.consume_optional(tuple, value, &mut extras)?;
            position += usize::from(takes_next);
            for (index, option, value) in matches {
                match self.arguments[index].action {
                    Action::Help => return Err(Exit::Output(self.render_help())),
                    Action::Version => return Err(Exit::Output(format!("{}\n", self.render_version()))),
                    _ => {}
                }
                let result = store(Match { index, option: &option, value });
                result.map_err(|message| self.get_error(index, &message))?;
            }
        }
        if !extras.is_empty() {
            return Err(Exit::Error(format!("unrecognized arguments: {}", extras.join(" "))));
        }
        Ok(())
    }

    /// Get the options in one string, because short options without a value can share one, as in `-vk`.
    ///
    /// `next` is the string after it, if that is a value. Return the options, and whether the last one uses `next`.
    #[allow(clippy::type_complexity)]
    fn consume_optional<'a>(
        &self,
        tuple: &OptionTuple<'a>,
        next: Option<&'a str>,
        extras: &mut Vec<String>,
    ) -> Result<(Vec<(usize, String, Option<&'a str>)>, bool), Exit> {
        let Some(mut index) = tuple.index else {
            extras.push(tuple.option.clone());
            return Ok((Vec::new(), false));
        };
        let mut option = tuple.option.clone();
        let mut explicit = tuple.explicit;
        let mut has_separator = tuple.has_separator;
        let mut matches = Vec::new();
        loop {
            let takes_value = self.arguments[index].takes_value();
            let Some(text) = explicit else {
                if takes_value && next.is_none() {
                    return Err(self.get_error(index, "expected one argument"));
                }
                matches.push((index, option, next.filter(|_| takes_value)));
                return Ok((matches, takes_value));
            };
            if takes_value {
                matches.push((index, option, Some(text)));
                return Ok((matches, false));
            }
            let first =
                text.chars().next().filter(|c| *c != '-' && !has_separator && !option.starts_with("--"));
            let Some(first) = first else {
                return Err(self.get_error(index, &format!("ignored explicit argument {}", repr_str(text))));
            };
            matches.push((index, option, None));
            option = format!("-{first}");
            let Some(found) = self.find_option(&option) else {
                extras.push(format!("-{text}"));
                return Ok((matches, false));
            };
            index = found;
            let rest = &text[first.len_utf8()..];
            has_separator = rest.starts_with('=');
            explicit =
                if has_separator { Some(&rest[1..]) } else { Some(rest).filter(|rest| !rest.is_empty()) };
        }
    }

    fn render_version(&self) -> String {
        textwrap::wrap(&self.version, self.get_text_width()).join("\n")
    }

    fn get_width(&self) -> i64 {
        self.columns as i64 - 2
    }

    fn get_text_width(&self) -> usize {
        self.get_width().max(11) as usize
    }

    /// Get the usage with a line end.
    pub fn render_usage(&self) -> String {
        const PREFIX: &str = "usage: ";
        let parts: Vec<String> = self.arguments.iter().map(Argument::render_usage).collect();
        let usage = format!("{} {}", self.prog, parts.join(" "));
        let text_width = self.get_width();
        let prog_width = (PREFIX.len() + self.prog.chars().count()) as i64;
        if (PREFIX.len() + usage.chars().count()) as i64 <= text_width {
            return format!("{PREFIX}{usage}\n");
        }

        let is_prog_short = prog_width as f64 <= 0.75 * text_width as f64;
        let indent = if is_prog_short { prog_width as usize + 1 } else { PREFIX.len() };
        let mut lines = Vec::new();
        let mut line = String::new();
        let mut width = indent as i64 - 1;
        if is_prog_short {
            line.clone_from(&self.prog);
            width = prog_width;
        } else {
            lines.push(self.prog.clone());
        }
        for part in parts {
            let part_width = part.chars().count() as i64;
            if width + 1 + part_width > text_width && !line.is_empty() {
                lines.push(std::mem::take(&mut line));
                width = indent as i64 - 1;
            }
            if !line.is_empty() {
                line.push(' ');
            }
            line.push_str(&part);
            width += part_width + 1;
        }
        lines.push(line);
        format!("{PREFIX}{}\n", lines.join(&format!("\n{:indent$}", "")))
    }

    /// Get the help: the usage, the description and the options.
    pub fn render_help(&self) -> String {
        let width = self.get_width();
        let invocations: Vec<String> = self.arguments.iter().map(Argument::render_invocation).collect();
        let longest = invocations.iter().map(|text| text.chars().count() + INDENT).max().unwrap_or(0);
        let max_position = MAX_HELP_POSITION.min((width - 20).max(INDENT as i64 * 2) as usize);
        let help_position = max_position.min(longest + 2);
        let help_width = (width - help_position as i64).max(11) as usize;
        let action_width = help_position - INDENT - 2;

        let description = textwrap::wrap(&self.description, self.get_text_width()).join("\n");
        let mut help = format!("{}\n{description}\n\noptions:\n", self.render_usage());
        for (argument, invocation) in self.arguments.iter().zip(invocations) {
            let is_short = invocation.chars().count() <= action_width;
            let text = argument.help.replace("%%", "%");
            let text = text.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
            let mut lines = textwrap::wrap(&text, help_width).into_iter();
            if is_short {
                let first = lines.next().unwrap_or_default();
                help.push_str(&format!("{:INDENT$}{invocation:action_width$}  {first}\n", ""));
            } else {
                help.push_str(&format!("{:INDENT$}{invocation}\n", ""));
            }
            for line in lines {
                help.push_str(&format!("{:help_position$}{line}\n", ""));
            }
        }
        help
    }

    /// Get the output of an error: the usage and the message.
    pub fn render_error(&self, message: &str) -> String {
        format!("{}{}: error: {message}\n", self.render_usage(), self.prog)
    }
}
