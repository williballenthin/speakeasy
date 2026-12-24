//! `fnmatch`: match a name against a shell pattern.

#[derive(Debug)]
enum Part {
    Star,
    Any,
    Char(char),
    Set { negated: bool, ranges: Vec<(char, char)> },
}

impl Part {
    fn matches(&self, c: char) -> bool {
        match self {
            Self::Star => false,
            Self::Any => true,
            Self::Char(expected) => *expected == c,
            Self::Set { negated, ranges } => {
                ranges.iter().any(|(low, high)| (*low..=*high).contains(&c)) != *negated
            }
        }
    }
}

/// Parse the text between the brackets of a set, such as `a-z_`.
fn parse_set(set: &[char]) -> Part {
    // The parts between the hyphens that make a range. The last character of a part and the first character of the
    // next part are the ends of the range.
    let mut chunks: Vec<Vec<char>> = Vec::new();
    let (mut start, mut at) = (0, if set[0] == '!' { 2 } else { 1 });
    while let Some(hyphen) = (at..set.len()).find(|&i| set[i] == '-') {
        chunks.push(set[start..hyphen].to_vec());
        start = hyphen + 1;
        at = hyphen + 3;
    }
    let last = set[start..].to_vec();
    match chunks.last_mut() {
        Some(chunk) if last.is_empty() => chunk.push('-'),
        _ => chunks.push(last),
    }
    // Remove the ranges whose start is after their end.
    for k in (1..chunks.len()).rev() {
        if let (Some(low), Some(high)) = (chunks[k - 1].last(), chunks[k].first())
            && low > high
        {
            let next = chunks.remove(k);
            chunks[k - 1].pop();
            chunks[k - 1].extend(&next[1..]);
        }
    }
    // `None` is a hyphen between two parts.
    let mut items: Vec<Option<char>> = Vec::new();
    for (k, chunk) in chunks.into_iter().enumerate() {
        if k > 0 {
            items.push(None);
        }
        items.extend(chunk.into_iter().map(Some));
    }
    if items == [Some('!')] {
        return Part::Any;
    }
    let negated = items.first() == Some(&Some('!'));
    let mut items = &items[usize::from(negated)..];
    let mut ranges = Vec::new();
    while let Some((&low, rest)) = items.split_first() {
        let low = low.unwrap_or('-');
        if let [None, high, rest @ ..] = rest {
            ranges.push((low, high.unwrap_or('-')));
            items = rest;
        } else {
            ranges.push((low, low));
            items = rest;
        }
    }
    Part::Set { negated, ranges }
}

fn parse_pattern(pattern: &str) -> Vec<Part> {
    let pattern: Vec<char> = pattern.chars().collect();
    let mut parts = Vec::new();
    let mut i = 0;
    while i < pattern.len() {
        let c = pattern[i];
        i += 1;
        match c {
            '*' if matches!(parts.last(), Some(Part::Star)) => {}
            '*' => parts.push(Part::Star),
            '?' => parts.push(Part::Any),
            '[' => {
                let mut end = i;
                if pattern.get(end) == Some(&'!') {
                    end += 1;
                }
                if pattern.get(end) == Some(&']') {
                    end += 1;
                }
                while end < pattern.len() && pattern[end] != ']' {
                    end += 1;
                }
                if end >= pattern.len() {
                    parts.push(Part::Char('['));
                } else {
                    parts.push(parse_set(&pattern[i..end]));
                    i = end + 1;
                }
            }
            _ => parts.push(Part::Char(c)),
        }
    }
    parts
}

/// Test if a name matches a pattern with `*`, `?`, `[seq]` and `[!seq]`. The test is case-sensitive.
pub fn fnmatch(name: &str, pattern: &str) -> bool {
    let name: Vec<char> = name.chars().collect();
    let parts = parse_pattern(pattern);
    let (mut n, mut p) = (0, 0);
    // The last star, and the position in the name at which the parts after it start.
    let mut retry: Option<(usize, usize)> = None;
    loop {
        if matches!(parts.get(p), Some(Part::Star)) {
            retry = Some((p + 1, n));
            p += 1;
        } else if n < name.len() && parts.get(p).is_some_and(|part| part.matches(name[n])) {
            n += 1;
            p += 1;
        } else if n == name.len() && p == parts.len() {
            return true;
        } else {
            match retry {
                Some((after_star, start)) if start < name.len() => {
                    retry = Some((after_star, start + 1));
                    (p, n) = (after_star, start + 1);
                }
                _ => return false,
            }
        }
    }
}
