//! `textwrap.wrap`.
use std::sync::LazyLock;

use fancy_regex::Regex;

/// The parts of a text that a line break does not split: whitespace, words, and the parts of a word after a hyphen.
static CHUNK: LazyLock<Regex> = LazyLock::new(|| {
    const PATTERN: &str = r#"(?x)
        [\t\n\x0b\x0c\r\ ]+
        | (?<=[\w!"'&.,?]) -{2,} (?=\w)
        | [^\t\n\x0b\x0c\r\ ]+? (?:
            -(?: (?<=[^\d\W]{2}-) | (?<=[^\d\W]-[^\d\W]-)) (?= [^\d\W] -? [^\d\W])
            | (?=[\t\n\x0b\x0c\r\ ]|\z)
            | (?<=[\w!"'&.,?]) (?=-{2,}\w)
        )"#;
    Regex::new(PATTERN).expect("the pattern is valid")
});

fn split(text: &str) -> Vec<Vec<char>> {
    let mut chunks = Vec::new();
    let mut end = 0;
    for found in CHUNK.find_iter(text).flatten() {
        chunks.push(&text[end..found.start()]);
        chunks.push(found.as_str());
        end = found.end();
    }
    chunks.push(&text[end..]);
    chunks.into_iter().filter(|chunk| !chunk.is_empty()).map(|chunk| chunk.chars().collect()).collect()
}

fn is_blank(chunk: &[char]) -> bool {
    chunk.iter().all(|c| c.is_whitespace())
}

/// Get the number of characters of a word that is too long for a line to put in `space` characters.
fn get_break(chunk: &[char], space: usize) -> usize {
    let hyphen = chunk[..space].iter().rposition(|c| *c == '-');
    match hyphen {
        Some(hyphen) if chunk[..hyphen].iter().any(|c| *c != '-') => hyphen + 1,
        _ => space,
    }
}

/// Wrap a text with single spaces between the words into lines of at most `width` characters.
pub fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut chunks = split(text);
    chunks.reverse();
    let mut lines: Vec<String> = Vec::new();
    while !chunks.is_empty() {
        if !lines.is_empty() && chunks.last().is_some_and(|chunk| is_blank(chunk)) {
            chunks.pop();
        }
        let mut line: Vec<Vec<char>> = Vec::new();
        let mut length = 0;
        while let Some(chunk) = chunks.pop_if(|chunk| length + chunk.len() <= width) {
            length += chunk.len();
            line.push(chunk);
        }
        if let Some(chunk) = chunks.last_mut().filter(|chunk| chunk.len() > width) {
            let space = if width < 1 { 1 } else { width - length };
            if space > 0 {
                let rest = chunk.split_off(get_break(chunk, space));
                line.push(std::mem::replace(chunk, rest));
            }
        }
        line.pop_if(|chunk| is_blank(chunk));
        if !line.is_empty() {
            lines.push(line.concat().into_iter().collect());
        }
    }
    lines
}
