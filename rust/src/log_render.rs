//! The log output of the command line.
//!
//! Each record is its message, without a time or a level. On a terminal, the output wraps at the width of the terminal and
//! highlights the values in the message. Otherwise, each record is one line.
use std::{
    io::{IsTerminal, Write},
    sync::LazyLock,
};

use fancy_regex::Regex;
use log::{LevelFilter, Log, Metadata, Record};
use unicode_width::UnicodeWidthChar;

/// The logger configures only the records of this crate.
const ROOT: &str = "speakeasy";
const DEFAULT_WIDTH: usize = 80;
const TAB_SIZE: usize = 8;

const KEYWORDS: &str = "GET|POST|HEAD|PUT|DELETE|OPTIONS|TRACE|PATCH";

/// The patterns of the values to highlight. The name of a group is the name of its style.
static HIGHLIGHTS: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    const VALUES: &[&str] = &[
        r"(?P<ipv4>[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})",
        r"(?P<ipv6>([A-Fa-f0-9]{1,4}::?){1,7}[A-Fa-f0-9]{1,4})",
        r"(?P<eui64>(?:[0-9A-Fa-f]{1,2}-){7}[0-9A-Fa-f]{1,2}|(?:[0-9A-Fa-f]{1,2}:){7}[0-9A-Fa-f]{1,2}|(?:[0-9A-Fa-f]{4}\.){3}[0-9A-Fa-f]{4})",
        r"(?P<eui48>(?:[0-9A-Fa-f]{1,2}-){5}[0-9A-Fa-f]{1,2}|(?:[0-9A-Fa-f]{1,2}:){5}[0-9A-Fa-f]{1,2}|(?:[0-9A-Fa-f]{4}\.){2}[0-9A-Fa-f]{4})",
        r"(?P<uuid>[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12})",
        r"(?P<call>[\w.]*?)\(",
        r"\b(?P<bool_true>True)\b|\b(?P<bool_false>False)\b|\b(?P<none>None)\b",
        r"(?P<ellipsis>\.\.\.)",
        r"(?P<number_complex>(?<!\w)(?:\-?[0-9]+\.?[0-9]*(?:e[-+]?\d+?)?)(?:[-+](?:[0-9]+\.?[0-9]*(?:e[-+]?\d+)?))?j)",
        r"(?P<number>(?<!\w)\-?[0-9]+\.?[0-9]*(e[-+]?\d+?)?\b|0x[0-9a-fA-F]*)",
        r"(?P<path>\B(/[-\w._+]+)*\/)(?P<filename>[-\w._+]*)?",
        r#"(?<![\\\w])(?P<str>b?'''.*?(?<!\\)'''|b?'.*?(?<!\\)'|b?""".*?(?<!\\)"""|b?".*?(?<!\\)")"#,
        r"(?P<url>(file|https|http|ws|wss)://[-0-9a-zA-Z$_+!`(),.?/;:&=%#~@]*)",
    ];
    let patterns = [
        r"(?P<tag_start><)(?P<tag_name>[-\w.:|]*)(?P<tag_contents>[\w\W]*)(?P<tag_end>>)".to_owned(),
        r#"(?P<attrib_name>[\w_]{1,50})=(?P<attrib_value>"?[\w_]+"?)?"#.to_owned(),
        r"(?P<brace>[\]\[{}()])".to_owned(),
        VALUES.join("|"),
        format!("(?P<keyword>{KEYWORDS})"),
    ];
    patterns.iter().map(|pattern| Regex::new(pattern).expect("the pattern is valid")).collect()
});

/// The style of a character. A part that is `None` keeps the style below it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Style {
    bold: Option<bool>,
    italic: Option<bool>,
    underline: Option<bool>,
    /// The code of the foreground color.
    color: Option<u8>,
}

const GREEN: u8 = 32;
const YELLOW: u8 = 33;
const MAGENTA: u8 = 35;
const CYAN: u8 = 36;
const DEFAULT_COLOR: u8 = 39;
const BRIGHT_RED: u8 = 91;
const BRIGHT_GREEN: u8 = 92;
const BRIGHT_YELLOW: u8 = 93;
const BRIGHT_BLUE: u8 = 94;
const BRIGHT_MAGENTA: u8 = 95;

impl Style {
    fn get(name: &str) -> Self {
        let color = |color| Self { color: Some(color), ..Self::default() };
        let bold = |style: Self| Self { bold: Some(true), ..style };
        let italic = |is_italic, style: Self| Self { italic: Some(is_italic), ..style };
        let plain = |style: Self| Self { bold: Some(false), italic: Some(false), ..style };
        match name {
            "keyword" => bold(color(YELLOW)),
            "ellipsis" => color(YELLOW),
            "str" => plain(color(GREEN)),
            "brace" | "tag_start" | "tag_end" => bold(Self::default()),
            "ipv4" | "ipv6" | "eui48" | "eui64" => bold(color(BRIGHT_GREEN)),
            "tag_name" => bold(color(BRIGHT_MAGENTA)),
            "tag_contents" => color(DEFAULT_COLOR),
            "attrib_name" => italic(false, color(YELLOW)),
            "attrib_value" => italic(false, color(MAGENTA)),
            "number" | "number_complex" => bold(italic(false, color(CYAN))),
            "bool_true" => italic(true, color(BRIGHT_GREEN)),
            "bool_false" => italic(true, color(BRIGHT_RED)),
            "none" => italic(true, color(MAGENTA)),
            "url" => Self { underline: Some(true), ..plain(color(BRIGHT_BLUE)) },
            "uuid" => Self { bold: Some(false), ..color(BRIGHT_YELLOW) },
            "call" => bold(color(MAGENTA)),
            "path" => color(MAGENTA),
            "filename" => color(BRIGHT_MAGENTA),
            _ => Self::default(),
        }
    }

    fn apply(&mut self, style: Self) {
        self.bold = style.bold.or(self.bold);
        self.italic = style.italic.or(self.italic);
        self.underline = style.underline.or(self.underline);
        self.color = style.color.or(self.color);
    }

    fn render(&self, text: &str) -> String {
        let is_set = |part: Option<bool>| part == Some(true);
        let codes = [
            is_set(self.bold).then_some(1),
            is_set(self.italic).then_some(3),
            is_set(self.underline).then_some(4),
            self.color,
        ];
        let codes: Vec<String> = codes.iter().flatten().map(ToString::to_string).collect();
        if codes.is_empty() { text.to_owned() } else { format!("\x1b[{}m{text}\x1b[0m", codes.join(";")) }
    }
}

/// How the terminal shows the log.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TerminalStyle {
    pub width: usize,
    /// Highlight values with bold, italic and underlined text.
    pub has_styles: bool,
    /// Highlight values with colors also.
    pub has_colors: bool,
}

impl TerminalStyle {
    /// Get the style for a terminal from the environment variables that `get_variable` reads.
    pub fn from_environment(
        get_variable: impl Fn(&str) -> Option<String>,
        terminal_width: Option<usize>,
    ) -> Self {
        let get = |name: &str| get_variable(name).unwrap_or_default();
        let is_compatible = match get("TTY_COMPATIBLE").as_str() {
            "0" => false,
            "1" => true,
            _ => get_variable("FORCE_COLOR").is_none_or(|value| !value.is_empty()),
        };
        let is_dumb = is_compatible && ["dumb", "unknown"].contains(&get("TERM").to_lowercase().as_str());
        let columns = get("COLUMNS");
        let columns =
            Some(columns).filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_digit()));
        let width = columns.and_then(|text| text.parse().ok()).or(terminal_width).filter(|width| *width > 0);
        let has_styles = is_compatible && !is_dumb;
        Self {
            width: if is_dumb { DEFAULT_WIDTH } else { width.unwrap_or(DEFAULT_WIDTH) },
            has_styles,
            has_colors: has_styles && get("NO_COLOR").is_empty(),
        }
    }

    /// Wrap and highlight a message. Each line has the width of the terminal and a line end.
    pub fn render(&self, message: &str) -> String {
        let message: String =
            message.chars().filter(|c| !matches!(c, '\x07' | '\x08' | '\x0b'..='\r')).collect();
        let styles = self.get_styles(&message);
        let chars: Vec<(char, Style)> = message.chars().zip(styles).collect();
        let mut output = String::new();
        for line in chars.split(|(c, _)| *c == '\n') {
            for line in wrap(&expand_tabs(line), self.width) {
                self.render_line(&line, &mut output);
            }
        }
        output
    }

    /// Get the style of each character.
    fn get_styles(&self, message: &str) -> Vec<Style> {
        let mut styles = vec![Style::default(); message.len()];
        if self.has_styles {
            for pattern in HIGHLIGHTS.iter() {
                for captures in pattern.captures_iter(message).flatten() {
                    for name in pattern.capture_names().flatten() {
                        let Some(group) = captures.name(name) else { continue };
                        let style = Style::get(name);
                        styles[group.range()].iter_mut().for_each(|other| other.apply(style));
                    }
                }
            }
        }
        if !self.has_colors {
            styles.iter_mut().for_each(|style| style.color = None);
        }
        message.char_indices().map(|(index, _)| styles[index]).collect()
    }

    fn render_line(&self, line: &[(char, Style)], output: &mut String) {
        for part in line.chunk_by(|a, b| a.1 == b.1) {
            let text: String = part.iter().map(|(c, _)| c).collect();
            output.push_str(&part[0].1.render(&text));
        }
        let padding = self.width.saturating_sub(get_width(line));
        output.push_str(&format!("{:padding$}\n", ""));
    }
}

fn get_width(text: &[(char, Style)]) -> usize {
    text.iter().map(|(c, _)| c.width().unwrap_or(0)).sum()
}

fn expand_tabs(line: &[(char, Style)]) -> Vec<(char, Style)> {
    let mut result = Vec::new();
    let mut column = 0;
    for (c, style) in line {
        if *c == '\t' {
            let size = TAB_SIZE - column % TAB_SIZE;
            result.extend(std::iter::repeat_n((' ', *style), size));
            column += size;
        } else {
            result.push((*c, *style));
            column += c.width().unwrap_or(0);
        }
    }
    result
}

/// Wrap a line at the words. A word that is longer than a line continues on the next lines.
fn wrap(line: &[(char, Style)], width: usize) -> Vec<Vec<(char, Style)>> {
    let mut breaks = Vec::new();
    let mut column = 0;
    let mut start = 0;
    while line[start..].iter().any(|(c, _)| !c.is_whitespace()) {
        // The first word includes the space before it, and each word includes the space after it.
        let is_space = |index: &usize| line[*index].0.is_whitespace();
        let first = (start..line.len()).find(|index| !is_space(index)).unwrap_or(line.len());
        let last = (first..line.len()).find(is_space).unwrap_or(line.len());
        let end = (last..line.len()).find(|index| !is_space(index)).unwrap_or(line.len());
        let word_width = get_width(&line[start..last]);
        if width.saturating_sub(column) >= word_width {
            column += get_width(&line[start..end]);
        } else if word_width > width {
            if start != 0 {
                breaks.push(start);
            }
            column = 0;
            for index in start..end {
                let size = get_width(&line[index..=index]);
                if column + size > width && column > 0 {
                    breaks.push(index);
                    column = 0;
                }
                column += size;
            }
        } else if column != 0 && start != 0 {
            breaks.push(start);
            column = get_width(&line[start..end]);
        }
        start = end;
    }
    let mut lines = Vec::new();
    let mut start = 0;
    for end in breaks.into_iter().chain([line.len()]) {
        let mut part = line[start..end].to_vec();
        while get_width(&part) > width && part.pop().is_some() {}
        lines.push(part);
        start = end;
    }
    lines
}

struct Logger {
    terminal: Option<TerminalStyle>,
}

impl Log for Logger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.target().split("::").next() == Some(ROOT)
    }

    fn log(&self, record: &Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let message = record.args().to_string();
        let text = match &self.terminal {
            Some(terminal) => terminal.render(&message),
            None => format!("{message}\n"),
        };
        // The program continues if the reader of the log closed it.
        let _ = std::io::stderr().lock().write_all(text.as_bytes());
    }

    fn flush(&self) {}
}

/// Write the log records to standard error, at the debug level if `verbose` is set, else at the info level.
///
/// A second call changes only the level.
pub fn setup_logging(verbose: bool) {
    static LOGGER: LazyLock<Logger> = LazyLock::new(|| {
        let is_terminal = std::io::stderr().is_terminal();
        let get_style =
            || TerminalStyle::from_environment(|name| std::env::var(name).ok(), get_terminal_width());
        Logger { terminal: is_terminal.then(get_style) }
    });
    // Another logger of the program stays in place.
    let _ = log::set_logger(&*LOGGER);
    log::set_max_level(if verbose { LevelFilter::Debug } else { LevelFilter::Info });
}

/// Get the width of the terminal that one of the standard streams is connected to.
fn get_terminal_width() -> Option<usize> {
    let size = terminal_size::terminal_size_of(std::io::stdin())
        .or_else(|| terminal_size::terminal_size_of(std::io::stdout()))
        .or_else(|| terminal_size::terminal_size_of(std::io::stderr()));
    size.map(|(width, _)| usize::from(width.0))
}
