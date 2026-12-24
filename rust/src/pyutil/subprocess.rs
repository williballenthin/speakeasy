/// Join arguments to one command line with the quoting rules of the Microsoft C runtime: `subprocess.list2cmdline`.
pub fn list2cmdline<S: AsRef<str>>(args: &[S]) -> String {
    let mut line = String::new();
    for arg in args.iter().map(AsRef::as_ref) {
        if !line.is_empty() {
            line.push(' ');
        }
        let needs_quotes = arg.is_empty() || arg.contains([' ', '\t']);
        if needs_quotes {
            line.push('"');
        }
        let mut backslashes = 0;
        for c in arg.chars() {
            match c {
                '\\' => backslashes += 1,
                '"' => {
                    line.extend(std::iter::repeat_n('\\', backslashes * 2));
                    backslashes = 0;
                    line.push_str("\\\"");
                }
                c => {
                    line.extend(std::iter::repeat_n('\\', backslashes));
                    backslashes = 0;
                    line.push(c);
                }
            }
        }
        line.extend(std::iter::repeat_n('\\', backslashes));
        if needs_quotes {
            line.extend(std::iter::repeat_n('\\', backslashes));
            line.push('"');
        }
    }
    line
}
