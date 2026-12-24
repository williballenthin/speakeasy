use speakeasy::util::{
    command_line::{join_windows, split_posix},
    printf::Conversion,
    text,
    url::{Url, combine},
    wildcard::matches_wildcard,
    winpath,
};

#[test]
fn a_path_joins_to_the_current_directory_as_in_windows() {
    let resolve = |path| winpath::resolve(r"C:\Users\me", path);
    assert_eq!(resolve("a.txt"), r"C:\Users\me\a.txt");
    assert_eq!(resolve(r"..\.\you//b.txt"), r"C:\Users\you\b.txt");
    assert_eq!(resolve(r"..\..\..\x"), r"C:\x");
    assert_eq!(resolve(r"\Windows"), r"C:\Windows");
    assert_eq!(resolve(r"c:temp"), r"C:\Users\me\temp");
    assert_eq!(resolve(r"D:\x\"), r"D:\x");
    assert_eq!(resolve(r"\\server\share\a\..\b"), r"\\server\share\b");
    assert_eq!(resolve(r"\\?\UNC\server\share\..\b"), r"\\?\UNC\server\share\b");
    assert_eq!(resolve(r"\\.\pipe\x"), r"\\.\pipe\x");
}

#[test]
fn a_path_splits_into_its_parts() {
    assert_eq!(winpath::dirname(r"C:\a.b\c.tar.gz"), r"C:\a.b");
    assert_eq!(winpath::dirname(r"C:\a"), r"C:\");
    assert_eq!(winpath::basename(r"C:\dir/é.exe"), "é.exe");
    assert_eq!(winpath::basename(r"C:\dir\"), "");
    assert_eq!(winpath::file_stem(r"C:\a.b\c.tar.gz"), "c.tar");
    assert_eq!(winpath::split_extension(r"C:\a.b\c"), (r"C:\a.b\c", ""));
    assert_eq!(winpath::split_extension(".profile"), (".profile", ""));
    assert_eq!(winpath::get_drive(r"\\server\share\x"), r"\\server\share");
    assert_eq!(winpath::get_drive(r"é:\x"), "");
    assert!(winpath::is_absolute(r"C:\x") && winpath::is_absolute(r"\\.\nul"));
    assert!(!winpath::is_absolute(r"C:x") && !winpath::is_absolute(r"\x"));
}

#[test]
fn a_url_keeps_its_text() {
    let url = Url::parse("HTTP://user:pw@EVIL.example:8080/A b/%41.php?q=1#x");
    assert_eq!(url.scheme, "HTTP");
    assert_eq!(url.host, "EVIL.example");
    assert_eq!(url.get_port(), Some(8080));
    assert_eq!((url.user, url.password), (Some("user"), Some("pw")));
    assert_eq!(url.path, "/A b/%41.php");
    assert_eq!(url.extra_info, "?q=1#x");
}

#[test]
fn a_url_can_have_no_path_or_an_unusual_host() {
    let get_parts = |url| {
        let url = Url::parse(url);
        (url.host, url.get_port().or(url.get_default_port()), url.path, url.extra_info)
    };
    assert_eq!(get_parts("http://host"), ("host", Some(80), "", ""));
    assert_eq!(get_parts("https://host?x"), ("host", Some(443), "", "?x"));
    assert_eq!(get_parts("http://under_score:99999/"), ("under_score", Some(80), "/", ""));
    assert_eq!(get_parts("http://[::1]:81/"), ("[::1]", Some(81), "/", ""));
    assert_eq!(get_parts("http://[::1]/"), ("[::1]", Some(80), "/", ""));
    assert_eq!(get_parts("http://[::1"), ("[::1", Some(80), "", ""));
    assert_eq!(get_parts(" ftp://0x7f.1/a\r\n"), ("0x7f.1", Some(21), "/a", ""));
    assert_eq!(get_parts(r"C:\dir\x"), ("", None, r"C:\dir\x", ""));
    assert_eq!(get_parts("/index.php?u=http://x"), ("", None, "/index.php", "?u=http://x"));
}

#[test]
fn a_relative_url_combines_with_its_base() {
    let base = "http://Host:80/a/b.php?q#f";
    assert_eq!(combine(base, "c d.exe"), "http://Host:80/a/c d.exe");
    assert_eq!(combine(base, "/c?x"), "http://Host:80/c?x");
    assert_eq!(combine(base, "../../c/./d/.."), "http://Host:80/c/");
    assert_eq!(combine(base, "?x"), "http://Host:80/a/b.php?x");
    assert_eq!(combine(base, "#g"), "http://Host:80/a/b.php?q#g");
    assert_eq!(combine(base, "//other/x"), "http://other/x");
    assert_eq!(combine(base, "ftp://other/x"), "ftp://other/x");
    assert_eq!(combine(base, ""), base);
    assert_eq!(combine("http://host", "x"), "http://host/x");
    assert_eq!(combine(r"C:\a\b", "c"), "c");
    assert_eq!(combine("mailto:a@host", "c"), "c");
}

#[test]
fn a_wildcard_matches_names() {
    assert!(matches_wildcard("kernel32", "*"));
    assert!(matches_wildcard("createfilea", "create*a"));
    assert!(matches_wildcard("aabab", "*ab"));
    assert!(matches_wildcard("é.txt", "?.t?t"));
    assert!(matches_wildcard("", "**"));
    assert!(!matches_wildcard("createfilew", "create*a"));
    assert!(!matches_wildcard("ab", "?"));
    assert!(matches_wildcard(r"c:\[1]\a.txt", r"c:\[1]\*.txt"));
}

#[test]
fn a_command_line_splits_and_joins() {
    assert_eq!(
        split_posix(r#"a "b \"c" 'd\e' '' f\ g #h"#).unwrap(),
        ["a", "b \"c", r"d\e", "", "f g", "#h"]
    );
    assert_eq!(split_posix(r#""C:\dir\x""#).unwrap(), [r"C:\dir\x"]);
    assert!(split_posix("'a").is_err());
    assert!(split_posix(r"a\").is_err());
    assert_eq!(join_windows(&["a b", r#"c"d"#, r"e\", r"f g\", ""]), r#""a b" c\"d e\ "f g\\" """#);
}

#[test]
fn printf_conversions_follow_the_c_runtime() {
    let get = |flags, width, precision| Conversion { flags, width, precision };
    assert_eq!(get("0", 5, None).format_signed(-42), "-0042");
    assert_eq!(get("0", 5, Some(3)).format_signed(-42), " -042");
    assert_eq!(get("+", 0, None).format_signed(7), "+7");
    assert_eq!(get("+", 0, None).format_unsigned(7, 'u'), "7");
    assert_eq!(get("-", 5, None).format_unsigned(u64::MAX >> 56, 'x'), "ff   ");
    assert_eq!(get("#0", 8, None).format_unsigned(0xAB, 'X'), "0X0000AB");
    assert_eq!(get("#", 0, None).format_unsigned(8, 'o'), "010");
    assert_eq!(get("#", 0, None).format_unsigned(0, 'x'), "0");
    assert_eq!(get("+", 3, Some(0)).format_signed(0), "  +");
    assert_eq!(get("", 0, Some(0)).format_unsigned(0, 'x'), "");
    assert_eq!(get("", 6, Some(2)).format_str("héllo"), "    hé");
    assert_eq!(get("", 0, None).format_float(1234.5, 'e'), "1.234500e+03");
    assert_eq!(get("", 0, None).format_float(1e-5, 'g'), "1e-05");
    assert_eq!(get("0", 8, Some(2)).format_float(-1.005, 'f'), "-0001.00");
    // The largest precision that a format can have.
    assert!(get("#", 0, Some(0x8000)).format_float(1e-4, 'g').starts_with("0.0001"));
}

#[test]
fn report_text_shows_quotes_escapes_and_floats() {
    assert_eq!(text::quote("it's\r\n\0"), r#""it's\r\n\x00""#);
    assert_eq!(text::quote(r#"a'"\é"#), r#"'a\'"\\é'"#);
    assert_eq!(text::format_float(1.0), "1.0");
    assert_eq!(text::format_float(1e-5), "1e-05");
    assert_eq!(text::format_float(-2.5e100), "-2.5e+100");
}
