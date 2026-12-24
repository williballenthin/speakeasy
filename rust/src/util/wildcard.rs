/// Test if a name matches a pattern, in which `*` is any text and `?` is any character. The test is case-sensitive.
pub fn matches_wildcard(name: &str, pattern: &str) -> bool {
    let (mut name, mut pattern) = (name.chars(), pattern.chars());
    // The pattern after the last star, and the text that this star does not cover yet.
    let mut retry = None;
    loop {
        let rest = name.clone();
        match (pattern.next(), name.next()) {
            (Some('*'), _) => {
                name = rest;
                retry = Some((pattern.clone(), name.clone()));
            }
            (Some('?'), Some(_)) => {}
            (Some(expected), Some(c)) if expected == c => {}
            (None, None) => return true,
            _ => {
                let Some((after_star, uncovered)) = &mut retry else { return false };
                if uncovered.next().is_none() {
                    return false;
                }
                (pattern, name) = (after_star.clone(), uncovered.clone());
            }
        }
    }
}
