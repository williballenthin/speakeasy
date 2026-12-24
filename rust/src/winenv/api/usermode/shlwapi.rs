//! The API handlers of shlwapi.dll.
use crate::{
    errors::Result,
    util::{url, winpath},
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext},
            usermode::shell32::write_dll_version,
        },
        arch,
        defs::{
            lookup::get_value,
            windows::{com as comdefs, kernel32 as k32defs, windows as windefs},
        },
    },
};

const OS_NT: u64 = 1;
const OS_NT4ORGREATER: u64 = 3;
const OS_WIN2000ORGREATER_ALT: u64 = 4;
const OS_WIN2000ORGREATER: u64 = 7;
const OS_XPORGREATER: u64 = 18;
const OS_PROFESSIONAL: u64 = 20;
const OS_FASTUSERSWITCHING: u64 = 26;
const OS_WELCOMELOGONUI: u64 = 27;

/// The first Windows version for which IsOS returns TRUE.
const OS_MINIMUM_VERSIONS: &[(u64, (i64, i64))] = &[
    (OS_NT, (0, 0)),
    (OS_NT4ORGREATER, (4, 0)),
    (OS_WIN2000ORGREATER_ALT, (5, 0)),
    (OS_WIN2000ORGREATER, (5, 0)),
    (OS_XPORGREATER, (5, 1)),
    (OS_PROFESSIONAL, (0, 0)),
    (OS_FASTUSERSWITCHING, (5, 1)),
    (OS_WELCOMELOGONUI, (5, 1)),
];

fn get_length(text: &str) -> usize {
    text.chars().count()
}

/// Remove the last element of a path as PathRemoveFileSpec does. Return `None` when nothing is removed.
pub fn get_path_without_file_spec(path: &str) -> Option<String> {
    let chars: Vec<char> = path.chars().collect();
    let mut i = chars.iter().take(2).take_while(|c| **c == '\\').count();
    let mut cut = i;
    while i < chars.len() {
        if chars[i] == '\\' {
            cut = i;
        } else if chars[i] == ':' {
            i += 1;
            cut = if chars.get(i) == Some(&'\\') { i + 1 } else { i };
        }
        i += 1;
    }
    if cut >= chars.len() { None } else { Some(chars[..cut].iter().collect()) }
}

/// Get the root of a path as PathStripToRoot does: a drive, a UNC share, a single backslash, or an empty string for a
/// relative path.
pub fn get_path_root(path: &str) -> String {
    let chars: Vec<char> = path.chars().take(3).collect();
    if chars.get(1) == Some(&':') {
        let length = if chars.get(2) == Some(&'\\') { 3 } else { 2 };
        return chars[..length].iter().collect();
    }
    if path.starts_with("\\\\") {
        return path.split('\\').take(4).collect::<Vec<_>>().join("\\");
    }
    if path.starts_with('\\') { "\\".to_owned() } else { String::new() }
}

/// Remove the "." and ".." elements of a path as PathCanonicalize does. A ".." element at the root is dropped.
pub fn get_canonical_path(path: &str) -> String {
    let chars: Vec<char> = path.chars().take(3).collect();
    let root_length = if chars.get(1..3) == Some(&[':', '\\']) {
        chars.iter().map(|c| c.len_utf8()).sum()
    } else {
        chars.iter().take(2).take_while(|c| **c == '\\').count()
    };
    let (root, rest) = path.split_at(root_length);
    let mut parts = Vec::new();
    for part in rest.split('\\') {
        match part {
            ".." => {
                parts.pop();
            }
            "." => {}
            part => parts.push(part),
        }
    }
    root.to_owned() + &parts.join("\\")
}

/// Join two paths with a backslash. A second path that starts with a separator replaces the first one.
fn join_windows_path(path: &str, more: &str) -> String {
    let path = path.replace('\\', "/");
    let more = more.replace('\\', "/");
    let joined = if more.starts_with('/') {
        more
    } else if path.is_empty() || path.ends_with('/') {
        path + &more
    } else {
        format!("{path}/{more}")
    };
    joined.replace('/', "\\")
}

/// Read the string of an argument and show it as the display of the argument.
fn read_string_arg(emu: &mut WindowsEmulator, ctx: &ApiContext, arg: &str, address: u64) -> Result<String> {
    let text = emu.read_mem_string(address, ctx.get_char_width(), 0)?;
    ctx.arg(arg).set_display(&text);
    Ok(text)
}

/// Get the character index of the first occurrence of `needle`.
fn find(text: &str, needle: &str) -> Option<usize> {
    text.find(needle).map(|index| get_length(&text[..index]))
}

/// Get the character index of the last occurrence of `c`.
fn rfind(text: &str, c: char) -> Option<usize> {
    text.rfind(c).map(|index| get_length(&text[..index]))
}

fn truncate(text: &str, count: u64) -> String {
    text.chars().take(count as usize).collect()
}

/// Find a string in a string for StrStr and StrStrI. Return the address of the match, or 0.
fn find_string(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, ignore_case: bool) -> Result<u64> {
    let &[pszFirst, pszSrch] = argv else { unreachable!() };
    let mut read = |address: u64, arg: &str| -> Result<String> {
        if address == 0 {
            return Ok(String::new());
        }
        let text = read_string_arg(emu, ctx, arg, address)?;
        Ok(if ignore_case { text.to_lowercase() } else { text })
    };
    let hay = read(pszFirst, "pszFirst")?;
    let needle = read(pszSrch, "pszSrch")?;
    if pszFirst == 0 || needle.is_empty() {
        return Ok(0);
    }
    let index = find(&hay, &needle);
    Ok(index.map_or(0, |index| pszFirst.wrapping_add((index * ctx.get_char_width()) as u64)))
}

struct CharSearch {
    character: u64,
    width: usize,
    ignore_case: bool,
    last: bool,
}

/// Get the lower case of a character. A surrogate has none.
fn get_lower_case(unit: u16) -> Vec<u32> {
    match char::from_u32(unit.into()) {
        Some(c) => c.to_lowercase().map(u32::from).collect(),
        None => vec![unit.into()],
    }
}

/// Return the address of the first or last match in `start..end`, or 0. An `end` of 0 sets no end.
fn find_char(emu: &mut WindowsEmulator, start: u64, end: u64, search: &CharSearch) -> Result<u64> {
    if start == 0 {
        return Ok(0);
    }
    let target = if search.width == 2 { search.character as u16 } else { u16::from(search.character as u8) };
    let lower_match = get_lower_case(target);
    let mut found = 0;
    let mut address = start;
    while end == 0 || address < end {
        let unit = if search.width == 2 {
            u16::from_le_bytes(emu.mem_read_array(address)?)
        } else {
            u8::from_le_bytes(emu.mem_read_array(address)?).into()
        };
        if unit == 0 {
            break;
        }
        if unit == target || search.ignore_case && get_lower_case(unit) == lower_match {
            found = address;
            if !search.last {
                break;
            }
        }
        address = address.wrapping_add(search.width as u64);
    }
    Ok(found)
}

fn compare_strings(
    emu: &mut WindowsEmulator,
    argv: &[u64],
    ctx: &ApiContext,
    ignore_case: bool,
) -> Result<i32> {
    let &[psz1, psz2] = argv else { unreachable!() };
    let cw = ctx.get_char_width();
    let mut s1 = emu.read_mem_string(psz1, cw, 0)?;
    let mut s2 = emu.read_mem_string(psz2, cw, 0)?;

    ctx.args.at(0).set_display(&s1);
    ctx.args.at(1).set_display(&s2);

    if ignore_case {
        s1 = s1.to_lowercase();
        s2 = s2.to_lowercase();
    }
    Ok(s1.cmp(&s2) as i32)
}

/// Get the character index of the dot of the file name extension.
fn find_extension(path: &str) -> Option<usize> {
    let name = path.rfind('\\').map_or(0, |index| index + 1);
    let dot = path[name..].rfind('.')?;
    Some(get_length(&path[..name + dot]))
}

/// Write the text of a printf call to a buffer of `size` characters, and return the text in the buffer.
///
/// A size of 0 writes nothing.
fn write_format_output(
    emu: &mut WindowsEmulator,
    text: &str,
    buffer: u64,
    size: u64,
    width: usize,
) -> Result<String> {
    let out = truncate(text, size.saturating_sub(1));
    if size > 0 {
        emu.write_mem_string(&out, buffer, width)?;
    }
    Ok(out)
}

/// Get the return value of a printf call: the length of the text, or -1 if the buffer is too small.
fn get_format_result(text: &str, size: u64) -> i64 {
    let length = get_length(text);
    if (length as u64) < size { length as i64 } else { -1 }
}

pub struct Shlwapi;

#[speakeasy_macros::api_handler("shlwapi")]
impl Shlwapi {
    #[apihook("PathIsRelative", argc = 1)]
    fn PathIsRelative(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pszPath] = argv else { unreachable!() };
        if pszPath == 0 {
            return Ok(true);
        }
        let pn = read_string_arg(emu, ctx, "pszPath", pszPath)?;
        Ok(!(pn.starts_with('\\') || pn.chars().nth(1) == Some(':')))
    }

    #[apihook("PathFileExists", argc = 1)]
    fn PathFileExists(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pszPath] = argv else { unreachable!() };
        let path = if pszPath != 0 { read_string_arg(emu, ctx, "pszPath", pszPath)? } else { String::new() };
        if !path.is_empty() && (emu.fileman.is_directory(&path) || emu.does_file_exist(&path)) {
            return Ok(true);
        }
        emu.set_last_error(windefs::ERROR_FILE_NOT_FOUND)?;
        Ok(false)
    }

    #[apihook("StrStr", argc = 2)]
    fn StrStr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        find_string(emu, argv, ctx, false)
    }

    #[apihook("StrStrI", argc = 2)]
    fn StrStrI(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        find_string(emu, argv, ctx, true)
    }

    #[apihook("StrChr", argc = 2)]
    fn StrChr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszStart, wMatch] = argv else { unreachable!() };
        let search =
            CharSearch { character: wMatch, width: ctx.get_char_width(), ignore_case: false, last: false };
        find_char(emu, pszStart, 0, &search)
    }

    #[apihook("StrChrI", argc = 2)]
    fn StrChrI(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszStart, wMatch] = argv else { unreachable!() };
        let search =
            CharSearch { character: wMatch, width: ctx.get_char_width(), ignore_case: true, last: false };
        find_char(emu, pszStart, 0, &search)
    }

    #[apihook("StrRChr", argc = 3)]
    fn StrRChr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszStart, pszEnd, wMatch] = argv else { unreachable!() };
        let search =
            CharSearch { character: wMatch, width: ctx.get_char_width(), ignore_case: false, last: true };
        find_char(emu, pszStart, pszEnd, &search)
    }

    #[apihook("StrRChrI", argc = 3)]
    fn StrRChrI(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszStart, pszEnd, wMatch] = argv else { unreachable!() };
        let search =
            CharSearch { character: wMatch, width: ctx.get_char_width(), ignore_case: true, last: true };
        find_char(emu, pszStart, pszEnd, &search)
    }

    #[apihook("PathFindExtension", argc = 1)]
    fn PathFindExtension(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszPath] = argv else { unreachable!() };
        if pszPath == 0 {
            return Ok(0);
        }
        let s = read_string_arg(emu, ctx, "pszPath", pszPath)?;
        let index = find_extension(&s);
        if let Some(index) = index {
            ctx.arg("pszPath").set_display(s.chars().skip(index).collect::<String>());
        }
        let index = index.unwrap_or_else(|| get_length(&s));
        Ok(pszPath.wrapping_add((index * ctx.get_char_width()) as u64))
    }

    #[apihook("StrCmpI", argc = 2)]
    fn StrCmpI(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_strings(emu, argv, ctx, true)
    }

    #[apihook("StrCmpIC", argc = 2)]
    fn StrCmpIC(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_strings(emu, argv, ctx, true)
    }

    #[apihook("StrCmpC", argc = 2)]
    fn StrCmpC(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        compare_strings(emu, argv, ctx, false)
    }

    #[apihook("PathFindFileName", argc = 1)]
    fn PathFindFileName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszPath] = argv else { unreachable!() };
        let s = read_string_arg(emu, ctx, "pszPath", pszPath)?;
        let Some(index) = rfind(&s, '\\') else { return Ok(pszPath) };
        ctx.arg("pszPath").set_display(s.chars().skip(index + 1).collect::<String>());
        Ok(pszPath.wrapping_add(((index + 1) * ctx.get_char_width()) as u64))
    }

    #[apihook("PathRemoveExtension", argc = 1)]
    fn PathRemoveExtension(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszPath] = argv else { unreachable!() };
        let s = read_string_arg(emu, ctx, "pszPath", pszPath)?;
        if let Some(index) = find_extension(&s) {
            let s = truncate(&s, index as u64);
            ctx.arg("pszPath").set_display(&s);
            emu.write_mem_string(&s, pszPath, ctx.get_char_width())?;
        }
        Ok(pszPath)
    }

    #[apihook("PathStripPath", argc = 1)]
    fn PathStripPath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[pszPath] = argv else { unreachable!() };
        let s = read_string_arg(emu, ctx, "pszPath", pszPath)?;
        let mod_name = format!("{}\0", winpath::basename(&s));
        api::mem_write(emu, pszPath, &api::encode_string(&mod_name, ctx.get_char_width())?)
    }

    #[apihook("wvnsprintfA", argc = 4)]
    fn wvnsprintfA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[pszDest, cchDest, pszFmt, arglist] = argv else { unreachable!() };

        let fmt_str = emu.read_mem_string(pszFmt, 1, 0)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);
        let vargs = api::va_args(emu, arglist, fmt_cnt)?;

        let fin = api::do_str_format(emu, &fmt_str, &vargs, false)?;
        let out = write_format_output(emu, &fin, pszDest, cchDest, 1)?;
        ctx.arg("pszDest").set_display(out);
        ctx.arg("pszFmt").set_display(fmt_str);

        Ok(get_format_result(&fin, cchDest))
    }

    #[apihook("wnsprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn wnsprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 3)?;
        let &[pszDest, cchDest, pszFmt] = &args[..] else { unreachable!() };
        let cw = ctx.get_char_width();

        let fmt_str = emu.read_mem_string(pszFmt, cw, 0)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 3 + fmt_cnt)?;
        let fin = api::do_str_format(emu, &fmt_str, &args[3..], cw == 2)?;

        let out = write_format_output(emu, &fin, pszDest, cchDest, cw)?;
        ctx.args.clear();
        ctx.args.append(&out);

        Ok(get_format_result(&fin, cchDest))
    }

    #[apihook("PathAppend", argc = 2)]
    fn PathAppend(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszPath, pszMore] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let path = emu.read_mem_string(pszPath, cw, 0)?;
        let more = emu.read_mem_string(pszMore, cw, 0)?;
        ctx.arg("pszPath").set_display(&path);
        ctx.arg("pszMore").set_display(&more);
        let more = if more.starts_with("\\\\") { &*more } else { more.trim_start_matches('\\') };
        emu.write_mem_string(&join_windows_path(&path, more), pszPath, cw)?;
        Ok(1)
    }

    #[apihook("PathCombine", argc = 3)]
    fn PathCombine(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszDest, pszDir, pszFile] = argv else { unreachable!() };
        if pszDest == 0 {
            return Ok(0);
        }
        let cw = ctx.get_char_width();
        let mut read = |address: u64| {
            if address == 0 { Ok(String::new()) } else { emu.read_mem_string(address, cw, 0) }
        };
        let mut directory = read(pszDir)?;
        let file = read(pszFile)?;
        let path = if pszDir == 0 && pszFile == 0 {
            None
        } else if file.is_empty() {
            Some(directory)
        } else if directory.is_empty() || file.chars().nth(1) == Some(':') || file.starts_with("\\\\") {
            Some(file)
        } else {
            let file = match file.strip_prefix('\\') {
                Some(file) => {
                    directory = get_path_root(&directory);
                    file
                }
                None => &file,
            };
            if !directory.is_empty() && !directory.ends_with('\\') {
                directory.push('\\');
            }
            Some(directory + file)
        };
        let Some(path) = path.filter(|path| get_length(path) < k32defs::MAX_PATH) else {
            emu.write_mem_string("\0", pszDest, cw)?;
            return Ok(0);
        };
        emu.write_mem_string(&(get_canonical_path(&path) + "\0"), pszDest, cw)?;
        Ok(pszDest)
    }

    /// Copy the path without a change.
    #[apihook("PathCanonicalize", argc = 2)]
    fn PathCanonicalize(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszBuf, pszPath] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let path = emu.read_mem_string(pszPath, cw, 0)?;
        emu.write_mem_string(&path, pszBuf, cw)?;
        Ok(1)
    }

    #[apihook("PathRemoveFileSpec", argc = 1)]
    fn PathRemoveFileSpec(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pszPath] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let Some(s) = get_path_without_file_spec(&emu.read_mem_string(pszPath, cw, 0)?) else {
            return Ok(false);
        };
        emu.write_mem_string(&s, pszPath, cw)?;
        Ok(true)
    }

    #[apihook("UrlCombine", argc = 5)]
    fn UrlCombine(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszBase, pszRelative, pszCombined, pcchCombined, _dwFlags] = argv else { unreachable!() };
        if pszBase == 0 || pszRelative == 0 || pcchCombined == 0 {
            return Ok(windefs::E_INVALIDARG);
        }
        let cw = ctx.get_char_width();
        let base = emu.read_mem_string(pszBase, cw, 0)?;
        let relative = emu.read_mem_string(pszRelative, cw, 0)?;
        ctx.args.at(0).set_display(&base);
        ctx.args.at(1).set_display(&relative);
        let combined = url::combine(&base, &relative);
        let length = get_length(&combined);
        let size = emu.read_u32(pcchCombined)?;
        if pszCombined == 0 || size as usize <= length {
            api::write_dword(emu, pcchCombined, length as u32 + 1)?;
            return Ok(comdefs::E_POINTER);
        }
        emu.write_mem_string(&(combined + "\0"), pszCombined, cw)?;
        api::write_dword(emu, pcchCombined, length as u32)?;
        Ok(windefs::S_OK)
    }

    #[apihook("PathAddBackslash", argc = 1)]
    fn PathAddBackslash(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszPath] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let mut s = emu.read_mem_string(pszPath, cw, 0)?;
        if !s.ends_with('\\') {
            s.push('\\');
            if get_length(&s) > k32defs::MAX_PATH {
                return Ok(0);
            }
        }
        emu.write_mem_string(&s, pszPath, cw)?;
        Ok(pszPath.wrapping_add((get_length(&s) * cw) as u64))
    }

    #[apihook("PathRenameExtension", argc = 2)]
    fn PathRenameExtension(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pszPath, pszExt] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let mut path = emu.read_mem_string(pszPath, cw, 0)?;
        let ext = emu.read_mem_string(pszExt, cw, 0)?;
        if !ext.starts_with('.') {
            return Ok(false);
        }

        if let Some(index) = path.rfind('.').filter(|index| path.rfind('\\').is_none_or(|name| name < *index))
        {
            path.truncate(index);
        }
        path += &ext;

        if get_length(&path) > k32defs::MAX_PATH {
            return Ok(false);
        }
        emu.write_mem_string(&path, pszPath, cw)?;
        Ok(true)
    }

    #[apihook("DllGetVersion", argc = 1)]
    fn DllGetVersion(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let config = emu.config.clone();
        let ver = &config.system.os_ver;
        let (major, minor, build) = (ver.major.unwrap_or(0), ver.minor.unwrap_or(0), ver.build.unwrap_or(0));
        write_dll_version(emu, argv[0], major, minor, build)
    }

    /// The emulated system is a native NT workstation of the configured version, not a server and not a WOW64 process.
    #[apihook("IsOS", argc = 1)]
    fn IsOS(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let ver = &emu.config.system.os_ver;
        let version = (ver.major.unwrap_or(0), ver.minor.unwrap_or(0));
        Ok(get_value(OS_MINIMUM_VERSIONS, argv[0]).is_some_and(|minimum| version >= minimum))
    }
}
