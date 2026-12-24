//! The API handlers of the C runtime: msvcrt.dll, the UCRT and the MSVC C++ library.
//!
//! The names of these DLLs all lead to the handlers in this file.
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

use num_bigint::BigInt;
use num_traits::{Signed, ToPrimitive, Zero};
use regex::{Regex as TextRegex, bytes::Regex};
use speakeasy_macros::api_handler;

use super::kernel32;
use crate::{
    bail,
    common::InvalidAccess,
    errors::{EmuError, Result},
    pyutil::{SEEK_CUR, SEEK_END, SEEK_SET, datetime::DateTime, ntpath},
    shared::Shared,
    windows::{
        common::FILETIME_UNIX_EPOCH,
        fileman::{File, FileManager, OpenOptions},
        guest_callbacks::{Coroutine, HandlerResult},
        seh::{self, EXCEPTION_NONCONTINUABLE},
        seh32,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext, HandlerArg, ReturnValue},
            compare::{Fold, get_string_order},
            exception_apis,
            state::{ModuleState, get_state},
        },
        arch::{self, Register},
        codepage::{decode_ansi, encode_ansi, encode_utf16},
        defs::windows::windows as windefs,
    },
};

const ENOENT: u32 = 2;
const EBADF: u32 = 9;
const EAGAIN: u32 = 11;
const EEXIST: u32 = 17;
const EINVAL: u32 = 22;
const EDOM: u32 = 33;
const ERANGE: u32 = 34;
const EILSEQ: u32 = 42;
const THRD_SUCCESS: u32 = 0;
const THRD_TIMEDOUT: u32 = 2;
/// Size of the _Cnd_internal_imp_t that _Cnd_init allocates, on x64.
const CND_SIZE: u64 = 0x48;
/// The C locale block has the __crt_locale_pointers at offset 0, then the locale data and the multibyte data, each with
/// room for the full UCRT struct on x64.
const C_LOCALE_LOCINFO: u64 = 0x10;
const C_LOCALE_MBCINFO: u64 = 0x400;
const C_LOCALE_SIZE: u64 = 0x1000;
/// The exception code and first parameter of a C++ throw, from ehdata.h of the MSVC runtime.
const EH_EXCEPTION_NUMBER: u32 = 0xE06D_7363;
const EH_MAGIC_NUMBER1: u64 = 0x1993_0520;
const O_APPEND: u64 = 0x8;
const O_CREAT: u64 = 0x100;
const O_TRUNC: u64 = 0x200;
const O_EXCL: u64 = 0x400;
const O_TEXT: u32 = 0x4000;
const O_BINARY: u32 = 0x8000;
const ENABLE_PER_THREAD_LOCALE: u64 = 1;
const DISABLE_PER_THREAD_LOCALE: u64 = 2;
const STRUNCATE: u32 = 80;
const CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION: u64 = 1;
const CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR: u64 = 2;
const CRT_INTERNAL_SCANF_SECURECRT: u64 = 1;

// ios_base::iostate, fmtflags and openmode bits of the MSVC C++ library
const IOS_GOODBIT: u32 = 0x0;
const IOS_BADBIT: u32 = 0x4;
const IOS_STATMASK: u32 = 0x17;
const IOS_UNITBUF: u32 = 0x2;
const IOS_UPPERCASE: u32 = 0x4;
const IOS_SHOWBASE: u32 = 0x8;
const IOS_LEFT: u32 = 0x40;
const IOS_INTERNAL: u32 = 0x100;
const IOS_ADJUSTFIELD: u32 = 0x1C0;
const IOS_OCT: u32 = 0x400;
const IOS_HEX: u32 = 0x800;
const IOS_BASEFIELD: u32 = 0xE00;
const IOS_IN: u64 = 0x1;
const IOS_OUT: u64 = 0x2;
const IOS_ATE: u64 = 0x4;
const IOS_APP: u64 = 0x8;
const IOS_TRUNC: u64 = 0x10;
const IOS_BINARY: u64 = 0x20;
const IOS_NOCREATE: u64 = 0x40;
const IOS_NOREPLACE: u64 = 0x80;

// x64 layout of the MSVC basic_ios<char>, with its ios_base:
//
//   struct basic_ios {
//       void *vftable;                  // 0x00
//       size_t _Stdstr;                 // 0x08
//       int _Mystate;                   // 0x10
//       int _Except;                    // 0x14
//       int _Fmtfl;                     // 0x18
//       int64_t _Prec;                  // 0x20
//       int64_t _Wide;                  // 0x28
//       _Iosarray *_Arr;                // 0x30
//       _Fnarray *_Calls;               // 0x38
//       locale *_Ploc;                  // 0x40
//       basic_streambuf *_Mystrbuf;     // 0x48
//       basic_ostream *_Tiestr;         // 0x50
//       char _Fillch;                   // 0x58
//   };                                  // 0x60
const IOS64_OFFSET_MYSTATE: u64 = 0x10;
const IOS64_OFFSET_FMTFL: u64 = 0x18;
const IOS64_OFFSET_WIDE: u64 = 0x28;
const IOS64_OFFSET_MYSTRBUF: u64 = 0x48;
const IOS64_OFFSET_TIESTR: u64 = 0x50;
const IOS64_OFFSET_FILLCH: u64 = 0x58;
const IOS64_SIZE: u64 = 0x60;

// x64 layout of the MSVC basic_streambuf<char>:
//
//   struct basic_streambuf {
//       void *vftable;                  // 0x00
//       char *_Gfirst;                  // 0x08
//       char *_Pfirst;                  // 0x10
//       char **_IGfirst;                // 0x18
//       char **_IPfirst;                // 0x20
//       char *_Gnext;                   // 0x28
//       char *_Pnext;                   // 0x30
//       char **_IGnext;                 // 0x38
//       char **_IPnext;                 // 0x40
//       int _Gcount;                    // 0x48
//       int _Pcount;                    // 0x4C
//       int *_IGcount;                  // 0x50
//       int *_IPcount;                  // 0x58
//       locale *_Plocale;               // 0x60
//   };                                  // 0x68
const STREAMBUF64_OFFSET_IPNEXT: u64 = 0x40;
const STREAMBUF64_OFFSET_IPCOUNT: u64 = 0x58;
const STREAMBUF64_OFFSET_PLOCALE: u64 = 0x60;
const STREAMBUF64_SIZE: u64 = 0x68;

/// A basic_ostream starts with a vbptr. Its vbtable holds the offset of the basic_ios virtual base at +4. In std::cout
/// the basic_ios follows the vbptr.
const VBTABLE_OFFSET_VBASE: u64 = 4;

// virtual function slots of basic_streambuf: ~basic_streambuf, _Lock, _Unlock, overflow, pbackfail, showmanyc,
// underflow, uflow, xsgetn, xsputn, seekoff, seekpos, setbuf, sync, imbue
const STREAMBUF_VTABLE_LOCK: usize = 1;
const STREAMBUF_VTABLE_UNLOCK: usize = 2;
const STREAMBUF_VTABLE_OVERFLOW: usize = 3;
const STREAMBUF_VTABLE_XSPUTN: usize = 9;
const STREAMBUF_VTABLE_SYNC: usize = 13;
const STREAMBUF_VTABLE_SLOTS: usize = 15;

/// char_traits<char>::eof() as an unsigned 32-bit value.
const CHAR_TRAITS_EOF: u32 = 0xFFFF_FFFF;

/// The fopen mode that _Fiopen uses for each open mode, without ate and binary.
const IOS_FOPEN_MODES: [(u64, &str); 9] = [
    (IOS_IN, "r"),
    (IOS_OUT, "w"),
    (IOS_OUT | IOS_TRUNC, "w"),
    (IOS_OUT | IOS_APP, "a"),
    (IOS_APP, "a"),
    (IOS_IN | IOS_OUT, "r+"),
    (IOS_IN | IOS_OUT | IOS_TRUNC, "w+"),
    (IOS_IN | IOS_OUT | IOS_APP, "a+"),
    (IOS_IN | IOS_APP, "a+"),
];

/// std::locale::all of the MSVC C++ library.
const LOCALE_ALL: u32 = 0x7E;

const TIME_BASE: i32 = 1_576_292_568;
const S_IFREG_RW: u16 = 0x81B6;
const A_SUBDIR: u32 = 0x10;
const DRIVE_C: u32 = 2;
const RAND_BASE: u64 = 0;
/// 1 day in milliseconds.
const TICK_BASE: u64 = 86_400_000;
const PERF_COUNTER_BASE: u64 = 0x5F_D27D_571F;

// Signal types
const SIGINT: u32 = 2;
const SIGILL: u32 = 4;
const SIGFPE: u32 = 8;
const SIGSEGV: u32 = 11;
const SIGTERM: u32 = 15;
const SIGBREAK: u32 = 21;
const SIGABRT: u32 = 22;
const SIGNALS: [u32; 7] = [SIGINT, SIGILL, SIGFPE, SIGSEGV, SIGTERM, SIGBREAK, SIGABRT];
/// The _FPE_* code that raise passes to a SIGFPE handler.
const FPE_EXPLICITGEN: u64 = 0x8C;

// Signal action codes
const SIG_DFL: u64 = 0;
const SIG_IGN: u64 = 1;
/// The error value of signal.
const SIG_ERR: i64 = -1;

fn get_signal(value: u64) -> Option<u32> {
    u32::try_from(value).ok().filter(|signal| SIGNALS.contains(signal))
}

/// Get the signal that the CRT exception filter maps an exception to, and the _FPE_* code for a SIGFPE handler.
fn get_exception_signal(code: u64) -> Option<(u32, u64)> {
    Some(match code {
        0xC000_0005 => (SIGSEGV, 0),   // STATUS_ACCESS_VIOLATION
        0xC000_001D => (SIGILL, 0),    // STATUS_ILLEGAL_INSTRUCTION
        0xC000_0096 => (SIGILL, 0),    // STATUS_PRIVILEGED_INSTRUCTION
        0xC000_008D => (SIGFPE, 0x82), // STATUS_FLOAT_DENORMAL_OPERAND
        0xC000_008E => (SIGFPE, 0x83), // STATUS_FLOAT_DIVIDE_BY_ZERO
        0xC000_008F => (SIGFPE, 0x86), // STATUS_FLOAT_INEXACT_RESULT
        0xC000_0090 => (SIGFPE, 0x81), // STATUS_FLOAT_INVALID_OPERATION
        0xC000_0091 => (SIGFPE, 0x84), // STATUS_FLOAT_OVERFLOW
        0xC000_0092 => (SIGFPE, 0x8A), // STATUS_FLOAT_STACK_CHECK
        0xC000_0093 => (SIGFPE, 0x85), // STATUS_FLOAT_UNDERFLOW
        0xC000_02B4 => (SIGFPE, 0x8D), // STATUS_FLOAT_MULTIPLE_FAULTS
        0xC000_02B5 => (SIGFPE, 0x8E), // STATUS_FLOAT_MULTIPLE_TRAPS
        _ => return None,
    })
}

/// Messages of the errno values 0 to 42, in _sys_errlist order.
const SYS_ERRLIST: [&str; 43] = [
    "No error",
    "Operation not permitted",
    "No such file or directory",
    "No such process",
    "Interrupted function call",
    "Input/output error",
    "No such device or address",
    "Arg list too long",
    "Exec format error",
    "Bad file descriptor",
    "No child processes",
    "Resource temporarily unavailable",
    "Not enough space",
    "Permission denied",
    "Bad address",
    "Unknown error",
    "Resource device",
    "File exists",
    "Improper link",
    "No such device",
    "Not a directory",
    "Is a directory",
    "Invalid argument",
    "Too many open files in system",
    "Too many open files",
    "Inappropriate I/O control operation",
    "Unknown error",
    "File too large",
    "No space left on device",
    "Invalid seek",
    "Read-only file system",
    "Too many links",
    "Broken pipe",
    "Domain error",
    "Result too large",
    "Unknown error",
    "Resource deadlock avoided",
    "Unknown error",
    "Filename too long",
    "No locks available",
    "Function not implemented",
    "Directory not empty",
    "Illegal byte sequence",
];

fn get_digit(text: &[u8], index: usize, base: u64) -> Option<u32> {
    char::from(*text.get(index)?).to_digit(36).filter(|digit| u64::from(*digit) < base)
}

/// Parse an integer as strtol does. Return the value and the number of bytes used. With no digits, the number of bytes
/// used is 0.
fn parse_c_integer(text: &[u8], base: u64) -> (BigInt, usize) {
    let mut base = base;
    let mut i = text.len() - trim_scanf_space(text).len();
    let is_negative = text.get(i) == Some(&b'-');
    i += usize::from(matches!(text.get(i), Some(b'+' | b'-')));
    if matches!(base, 0 | 16)
        && text.get(i) == Some(&b'0')
        && matches!(text.get(i + 1), Some(b'x' | b'X'))
        && get_digit(text, i + 2, 16).is_some()
    {
        (base, i) = (16, i + 2);
    } else if base == 0 {
        base = if text.get(i) == Some(&b'0') { 8 } else { 10 };
    }
    let start = i;
    let mut value = BigInt::zero();
    while let Some(digit) = get_digit(text, i, base) {
        value = value * base + digit;
        i += 1;
    }
    if i == start {
        return (BigInt::zero(), 0);
    }
    (if is_negative { -value } else { value }, i)
}

/// Get the low 64 bits of an integer in two's complement.
fn get_low_bits(value: &BigInt) -> u64 {
    let mask = BigInt::from(u64::MAX);
    (value & mask).to_u64().expect("the mask leaves 64 bits")
}

static SCANF_SPEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"(?s-u)%(\*?)([0-9]*)(hh|h|ll|l|L|I64|I32|I|j|z|t)?",
        r"([%diouxXpneEfgGaAcs]|\[\^?\]?[^\]]*\])",
    ))
    .expect("the pattern is valid")
});
static SCANF_FLOAT: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?-u)^[+-]?([0-9]+\.?[0-9]*|\.[0-9]+)([eE][+-]?[0-9]+)?").expect("the pattern is valid")
});
const SCANF_SPACE: &[u8] = b" \t\n\x0b\x0c\r";

fn trim_scanf_space(text: &[u8]) -> &[u8] {
    let start = text.iter().position(|c| !SCANF_SPACE.contains(c)).unwrap_or(text.len());
    &text[start..]
}

const UPPER: u16 = 0x1;
const LOWER: u16 = 0x2;
const DIGIT: u16 = 0x4;
const SPACE: u16 = 0x8;
const PUNCT: u16 = 0x10;
const CONTROL: u16 = 0x20;
const BLANK: u16 = 0x40;
const HEX: u16 = 0x80;
const ALPHA: u16 = 0x100;

/// Get the _pctype flags of a character in the C locale.
fn get_c_locale_ctype(c: u8) -> u16 {
    if c >= 0x80 {
        return 0;
    }
    [
        (c.is_ascii_uppercase(), UPPER | ALPHA),
        (c.is_ascii_lowercase(), LOWER | ALPHA),
        (c.is_ascii_digit(), DIGIT),
        (c.is_ascii_hexdigit(), HEX),
        (SCANF_SPACE.contains(&c), SPACE),
        (c.is_ascii_control(), CONTROL),
        (matches!(c, b' ' | b'\t'), BLANK),
        (c.is_ascii_punctuation(), PUNCT),
    ]
    .iter()
    .filter(|(applies, _)| *applies)
    .fold(0, |flags, (_, flag)| flags | flag)
}

// The character classes of the towctrans family, for the characters that Unicode 15.1 assigns
static WIDE_ALPHA: LazyLock<TextRegex> = LazyLock::new(|| get_wide_class(r"\p{L}"));
static WIDE_ALNUM: LazyLock<TextRegex> = LazyLock::new(|| get_wide_class(r"\p{L}\p{N}"));
/// Decimal digits, and the superscript, subscript, circled and Ethiopic digits.
static WIDE_DIGIT: LazyLock<TextRegex> = LazyLock::new(|| {
    get_wide_class(concat!(
        r"\p{Nd}\u{B2}\u{B3}\u{B9}\u{1369}-\u{1371}\u{19DA}\u{2070}\u{2074}-\u{2079}\u{2080}-\u{2089}",
        r"\u{2460}-\u{2468}\u{2474}-\u{247C}\u{2488}-\u{2490}\u{24EA}\u{24F5}-\u{24FD}\u{24FF}",
        r"\u{2776}-\u{277E}\u{2780}-\u{2788}\u{278A}-\u{2792}",
    ))
});
static WIDE_UPPER: LazyLock<TextRegex> = LazyLock::new(|| get_wide_class(r"\p{Uppercase}"));
static WIDE_LOWER: LazyLock<TextRegex> = LazyLock::new(|| get_wide_class(r"\p{Lowercase}"));

fn get_wide_class(members: &str) -> TextRegex {
    TextRegex::new(&format!(r"^[[{members}]&&\p{{age:15.1}}]$")).expect("the pattern is valid")
}

/// Check the low 16 bits of a wide character. A surrogate is in no class.
fn is_in_class(class: &TextRegex, c: u64) -> bool {
    char::from_u32((c & 0xFFFF) as u32).is_some_and(|c| class.is_match(c.encode_utf8(&mut [0; 4])))
}

/// Remove the sign of a zero, because the result of a rounding is an integer first.
fn drop_zero_sign(x: f64) -> f64 {
    if x == 0.0 { 0.0 } else { x }
}

fn is_integer(x: f64) -> bool {
    x.is_finite() && x.fract() == 0.0
}

/// Get the bytes of a %[...] set, and whether the set is negated.
fn get_scanf_set(spec: &[u8]) -> ([bool; 256], bool) {
    let is_negated = spec.starts_with(b"[^");
    let body = &spec[if is_negated { 2 } else { 1 }..spec.len() - 1];
    let mut chars = [false; 256];
    let mut i = 0;
    while i < body.len() {
        if i + 2 < body.len() && body[i + 1] == b'-' {
            let (low, high) = (body[i].min(body[i + 2]), body[i].max(body[i + 2]));
            chars[usize::from(low)..=usize::from(high)].fill(true);
            i += 3;
        } else {
            chars[usize::from(body[i])] = true;
            i += 1;
        }
    }
    (chars, is_negated)
}

/// Convert a double to the bytes of a float.
///
/// # Errors
/// `Value`: if a finite value is too large.
fn pack_float(value: f64) -> Result<[u8; 4]> {
    let single = value as f32;
    if single.is_infinite() && value.is_finite() {
        bail!(Value, "float too large to pack with f format");
    }
    Ok(single.to_le_bytes())
}

/// Match `text` against a narrow scanf format. Return the bytes to store for each conversion that takes a pointer, in
/// argument order, and the scanf return value.
///
/// The integer, float, %s, %c, %[...] and %n conversions are supported, with widths, %* and length modifiers.
fn scan_c_format(text: &[u8], format: &[u8], ptr_size: usize) -> Result<(Vec<Vec<u8>>, i32)> {
    let mut out = Vec::new();
    let (mut pos, mut i, mut assigned) = (0, 0, 0);
    let skip_space = |pos: usize| text.len() - trim_scanf_space(&text[pos..]).len();
    let at_end = |assigned: i32| if assigned == 0 { -1 } else { assigned };
    while i < format.len() {
        if SCANF_SPACE.contains(&format[i]) {
            pos = skip_space(pos);
            i += 1;
            continue;
        }
        let spec = SCANF_SPEC
            .captures_at(format, i)
            .filter(|spec| spec.get(0).is_some_and(|m| m.start() == i) && &spec[4] != b"%");
        let Some(spec) = spec else {
            let percent = SCANF_SPEC.find_at(format, i).filter(|percent| percent.start() == i);
            if percent.is_some() {
                pos = skip_space(pos);
            }
            if pos >= text.len() {
                return Ok((out, at_end(assigned)));
            }
            let literal = if percent.is_some() { format[i + 1] } else { format[i] };
            if text[pos] != literal {
                break;
            }
            pos += 1;
            i += percent.map_or(1, |percent| percent.len());
            continue;
        };
        i += spec[0].len();
        let width = spec[2]
            .iter()
            .fold(0usize, |width, digit| width.saturating_mul(10).saturating_add((digit - b'0').into()));
        let modifier = spec.get(3).map_or(&b""[..], |modifier| modifier.as_bytes());
        let conversion = &spec[4];
        let size = match modifier {
            b"hh" => 1,
            b"h" => 2,
            b"ll" | b"I64" | b"j" => 8,
            b"I" | b"z" | b"t" => ptr_size,
            _ => 4,
        };
        if conversion == b"n" {
            out.push((pos as u64).to_le_bytes()[..size].to_vec());
            continue;
        }
        if !matches!(conversion[0], b'c' | b'[') {
            pos = skip_space(pos);
        }
        if pos >= text.len() {
            return Ok((out, at_end(assigned)));
        }
        let mut rest = &text[pos..];
        if width != 0 {
            rest = &rest[..width.min(rest.len())];
        }
        let (used, data) = match conversion[0] {
            b'd' | b'i' | b'o' | b'u' | b'x' | b'X' | b'p' => {
                let base = match conversion[0] {
                    b'd' | b'u' => 10,
                    b'i' => 0,
                    b'o' => 8,
                    _ => 16,
                };
                let (value, used) = parse_c_integer(rest, base);
                let size = if conversion == b"p" { ptr_size } else { size };
                (used, get_low_bits(&value).to_le_bytes()[..size].to_vec())
            }
            b'e' | b'E' | b'f' | b'g' | b'G' | b'a' | b'A' => match SCANF_FLOAT.find(rest) {
                Some(number) => {
                    let number = String::from_utf8_lossy(number.as_bytes()).into_owned();
                    let value: f64 = number.parse().expect("the pattern matches only a number");
                    let is_double = matches!(modifier, b"l" | b"L");
                    let data =
                        if is_double { value.to_le_bytes().to_vec() } else { pack_float(value)?.to_vec() };
                    (number.len(), data)
                }
                None => (0, Vec::new()),
            },
            b'c' => {
                let used = width.max(1);
                if rest.len() < used {
                    break;
                }
                (used, rest[..used].to_vec())
            }
            _ => {
                let (chars, is_negated) = if conversion == b"s" {
                    (std::array::from_fn(|c| SCANF_SPACE.contains(&(c as u8))), true)
                } else {
                    get_scanf_set(conversion)
                };
                let used =
                    rest.iter().position(|c| chars[usize::from(*c)] == is_negated).unwrap_or(rest.len());
                (used, [&rest[..used], b"\0"].concat())
            }
        };
        if used == 0 {
            break;
        }
        pos += used;
        if spec[1].is_empty() {
            out.push(data);
            assigned += 1;
        }
    }
    Ok((out, assigned))
}

/// Get the part of a command line that the CRT passes to WinMain, after the program name.
fn get_winmain_command_line(command_line: &str) -> &str {
    let end = match command_line.strip_prefix('"') {
        Some(rest) => rest.find('"').map(|end| end + 2),
        None => command_line.find([' ', '\t']),
    };
    command_line[end.unwrap_or(command_line.len())..].trim_start_matches([' ', '\t'])
}

/// Resolve a path against a current directory, as the CRT _fullpath does.
fn get_full_path(cwd: &str, path: &str) -> String {
    let (drive, rest) = ntpath::splitdrive(path);
    if !drive.is_empty() {
        return ntpath::normpath(path);
    }
    ntpath::normpath(&if rest.starts_with(['\\', '/']) {
        ntpath::join(&format!("{}\\", ntpath::splitdrive(cwd).0), rest)
    } else {
        ntpath::join(cwd, path)
    })
}

/// Join the parts of a path as the CRT _makepath does. An empty part is left out.
fn get_made_path(drive: &str, directory: &str, name: &str, extension: &str) -> String {
    let mut path = String::new();
    if let Some(drive) = drive.chars().next() {
        path.push(drive);
        path.push(':');
    }
    path += directory;
    if !directory.is_empty() && !directory.ends_with(['\\', '/']) {
        path.push('\\');
    }
    path += name;
    if !extension.is_empty() && !extension.starts_with('.') {
        path.push('.');
    }
    path + extension
}

/// Split a path into drive, directory, file name and extension, as the CRT _splitpath does.
fn get_split_path(path: &str) -> [&str; 4] {
    let mut chars = path.char_indices().skip(1);
    let (drive, rest) = match chars.next() {
        Some((at, ':')) => path.split_at(at + 1),
        _ => ("", path),
    };
    let (directory, name) = rest.split_at(rest.rfind(['\\', '/']).map_or(0, |at| at + 1));
    let (name, extension) = name.split_at(name.rfind('.').unwrap_or(name.len()));
    [drive, directory, name, extension]
}

/// Get a time in UTC, or `None` if a field is out of range.
fn get_date_time(date: [i64; 3], time: [i64; 3]) -> Option<DateTime> {
    let [year, month, day, hour, minute, second] =
        [date[0], date[1], date[2], time[0], time[1], time[2]].map(|field| u32::try_from(field).ok());
    DateTime::new([year?, month?, day?], [hour?, minute?, second?], 0).ok()
}

/// Get the day of the year. January 1 is 1.
fn get_day_of_year(t: &DateTime) -> u32 {
    const DAY: i64 = 86_400_000_000;
    let start = DateTime::new([t.year(), 1, 1], [0; 3], 0).expect("the year of a time is valid");
    ((t.get_unix_micros() - start.get_unix_micros()) / DAY) as u32 + 1
}

/// Encode a time as a C struct tm.
fn get_struct_tm(t: &DateTime) -> Vec<u8> {
    let fields = [
        t.second(),
        t.minute(),
        t.hour(),
        t.day(),
        t.month() - 1,
        t.year().wrapping_sub(1900),
        (t.weekday() + 1) % 7,
        get_day_of_year(t) - 1,
        0,
    ];
    fields.iter().flat_map(|field| field.to_le_bytes()).collect()
}

/// Encode a struct _stat* for a regular file of `size` bytes.
///
/// The variants differ in the width of st_size and of the three time fields. st_size and the times follow 4 bytes of
/// padding when they are 64-bit.
fn render_stat(size: u64, is_size64: bool, is_time64: bool) -> Result<Vec<u8>> {
    let mut data = Vec::new();
    data.extend(DRIVE_C.to_le_bytes()); // st_dev
    data.extend(0u16.to_le_bytes()); // st_ino
    data.extend(S_IFREG_RW.to_le_bytes()); // st_mode
    data.extend(1u16.to_le_bytes()); // st_nlink
    data.extend([0; 6]); // st_uid, st_gid, padding
    data.extend(DRIVE_C.to_le_bytes()); // st_rdev
    if is_size64 {
        data.extend([0; 4]);
        data.extend(size.to_le_bytes());
    } else {
        let Ok(size) = i32::try_from(size) else {
            bail!(Value, "'i' format requires -2147483648 <= number <= 2147483647");
        };
        data.extend(size.to_le_bytes());
    }
    data.extend(render_file_times(is_time64));
    if is_size64 || is_time64 {
        data.resize(data.len().next_multiple_of(8), 0);
    }
    Ok(data)
}

fn render_file_times(is_time64: bool) -> Vec<u8> {
    let time = if is_time64 {
        i64::from(TIME_BASE).to_le_bytes().to_vec()
    } else {
        TIME_BASE.to_le_bytes().to_vec()
    };
    time.repeat(3)
}

/// Build the msvcrt.dll struct _finddata_t for one search result. With 64-bit times, the struct has 4 bytes of padding
/// before the time fields.
fn render_finddata(name: &str, is_dir: bool, is_time64: bool) -> Vec<u8> {
    let mut data = if is_dir { A_SUBDIR } else { 0 }.to_le_bytes().to_vec();
    if is_time64 {
        data.extend([0; 4]);
    }
    data.extend(render_file_times(is_time64));
    data.extend([0; 4]);
    let mut name = encode_ansi(name);
    name.truncate(259);
    name.resize(260, 0);
    data.extend(name);
    if is_time64 {
        data.resize(data.len().next_multiple_of(8), 0);
    }
    data
}

/// Format one field of a time in the C locale, with the emulated time zone (UTC).
fn render_time_field(spec: char, t: &DateTime) -> String {
    const DAYS: [&str; 7] = ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday", "Saturday", "Sunday"];
    const MONTHS: [&str; 12] = [
        "January",
        "February",
        "March",
        "April",
        "May",
        "June",
        "July",
        "August",
        "September",
        "October",
        "November",
        "December",
    ];
    let weekday = t.weekday();
    let day_of_year = get_day_of_year(t);
    let day_name = DAYS[weekday as usize];
    let month_name = MONTHS[t.month() as usize - 1];
    match spec {
        'a' => day_name[..3].to_owned(),
        'A' => day_name.to_owned(),
        'b' => month_name[..3].to_owned(),
        'B' => month_name.to_owned(),
        'd' => format!("{:02}", t.day()),
        'H' => format!("{:02}", t.hour()),
        'I' => format!("{:02}", (t.hour() + 11) % 12 + 1),
        'j' => format!("{day_of_year:03}"),
        'm' => format!("{:02}", t.month()),
        'M' => format!("{:02}", t.minute()),
        'p' => if t.hour() < 12 { "AM" } else { "PM" }.to_owned(),
        'S' => format!("{:02}", t.second()),
        'U' => format!("{:02}", (day_of_year + 6 - (weekday + 1) % 7) / 7),
        'w' => ((weekday + 1) % 7).to_string(),
        'W' => format!("{:02}", (day_of_year + 6 - weekday) / 7),
        'y' => format!("{:02}", t.year() % 100),
        'Y' => t.year().to_string(),
        'c' => ['x', ' ', 'X']
            .iter()
            .map(|&spec| if spec == ' ' { " ".to_owned() } else { render_time_field(spec, t) })
            .collect(),
        'x' => format!("{:02}/{:02}/{:02}", t.month(), t.day(), t.year() % 100),
        'X' => format!("{:02}:{:02}:{:02}", t.hour(), t.minute(), t.second()),
        'z' => "+0000".to_owned(),
        'Z' => "UTC".to_owned(),
        '%' => "%".to_owned(),
        _ => String::new(),
    }
}

/// Format a time as strftime does in the C locale. The # flag removes leading zeros.
fn render_strftime(format: &str, t: &DateTime) -> String {
    let mut out = String::new();
    let mut chars = format.chars();
    while let Some(c) = chars.next() {
        let Some(mut spec) = chars.clone().next().filter(|_| c == '%') else {
            out.push(c);
            continue;
        };
        chars.next();
        let mut is_stripped = false;
        if spec == '#'
            && let Some(next) = chars.clone().next()
        {
            chars.next();
            (spec, is_stripped) = (next, true);
        }
        let text = render_time_field(spec, t);
        if is_stripped && !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit()) {
            let digits = text.trim_start_matches('0');
            out += if digits.is_empty() { "0" } else { digits };
        } else {
            out += &text;
        }
    }
    out
}

/// Find the first occurrence of `needle`.
fn find_bytes(text: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() {
        return Some(0);
    }
    text.windows(needle.len()).position(|window| window == needle)
}

/// Get a set of characters as sorted bytes.
fn get_charset(chars: &[u8]) -> Vec<u8> {
    let mut charset = chars.to_vec();
    charset.sort_unstable();
    charset.dedup();
    charset
}

fn count_chars(text: &str) -> usize {
    text.chars().count()
}

/// Get up to `count` characters from the start of a text.
fn get_prefix(text: &str, count: u64) -> &str {
    let count = usize::try_from(count).unwrap_or(usize::MAX);
    text.char_indices().nth(count).map_or(text, |(end, _)| &text[..end])
}

/// Write `data` and fill the memory after it with `byte`, up to `size` bytes in total.
///
/// # Errors
/// `Memory`: if the range is not mapped. The function checks a large range before it allocates the data.
fn write_filled(emu: &mut WindowsEmulator, address: u64, data: &[u8], byte: u8, size: u64) -> Result<()> {
    if size > isize::MAX as u64 {
        bail!(Value, "cannot fit 'int' into an index-sized integer");
    }
    let end = address.saturating_add(size);
    let mut next = address;
    while size > 0x10_0000 && next < end {
        let Some(region) = emu.get_mem_region(next) else {
            return Err(EmuError::Memory { access: InvalidAccess::Write, address, size });
        };
        next = region.end.saturating_add(1);
    }
    let mut data = data.to_vec();
    data.resize(size as usize, byte);
    api::mem_write(emu, address, &data)
}

/// The state of the C runtime.
struct MsvcrtState {
    rand_int: u64,
    rand_seed: u64,
    tick_counter: u64,
    perf_counter: u64,
    errno_t: Option<u64>,
    /// The file handle of each FILE that has a file.
    file_streams: HashMap<u64, u64>,
    /// The FILE structures that the runtime allocated.
    crt_streams: HashSet<u64>,
    /// The file handle of each descriptor above the standard ones.
    fds: HashMap<u64, u64>,
    signal_handlers: HashMap<u32, u64>,
    lconv: Option<u64>,
    locale_name: Option<u64>,
    pctype_table: Option<u64>,
    strerror_buf: Option<u64>,
    lc_locale_names: Option<u64>,
    c_locale: Option<u64>,
    iob: Option<u64>,
    tm_buf: Option<u64>,
    new_mode: u64,
    thread_locale: u64,
    exception_slots: HashMap<&'static str, u64>,
    invalid_parameter_handler: u64,
    thread_invalid_parameter_handlers: HashMap<u64, u64>,
    istream_vbtable: Option<u64>,
    ostream_buffer: Option<u64>,
    find_searches: HashMap<u64, std::vec::IntoIter<(String, bool)>>,
    global_locimp: Option<u64>,
}

impl ModuleState for MsvcrtState {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self {
            rand_int: RAND_BASE,
            rand_seed: 1,
            tick_counter: TICK_BASE,
            perf_counter: PERF_COUNTER_BASE,
            errno_t: None,
            file_streams: HashMap::new(),
            crt_streams: HashSet::new(),
            fds: HashMap::new(),
            signal_handlers: HashMap::new(),
            lconv: None,
            locale_name: None,
            pctype_table: None,
            strerror_buf: None,
            lc_locale_names: None,
            c_locale: None,
            iob: None,
            tm_buf: None,
            new_mode: 0,
            thread_locale: DISABLE_PER_THREAD_LOCALE,
            exception_slots: HashMap::new(),
            invalid_parameter_handler: 0,
            thread_invalid_parameter_handlers: HashMap::new(),
            istream_vbtable: None,
            ostream_buffer: None,
            find_searches: HashMap::new(),
            global_locimp: None,
        }
    }
}

fn state(emu: &mut WindowsEmulator) -> &mut MsvcrtState {
    get_state(emu)
}

const STDIN: u64 = 0;
const STDOUT: u64 = 1;
const STDERR: u64 = 2;

fn is_standard_fd(fd: u64) -> bool {
    matches!(fd, STDIN | STDOUT | STDERR)
}

/// Functions of the versions of the C runtime on Windows.
pub struct Msvcrt;

#[api_handler("msvcrt")]
impl Msvcrt {
    fn get_proc(emu: &mut WindowsEmulator, name: &str) -> Result<u64> {
        emu.get_proc("msvcrt", &name.into())
    }

    /// Read the bytes of a NUL-terminated string, without the NUL. `max_chars` of 0 sets no limit.
    ///
    /// The CRT string functions work on raw characters, which a decoded string can drop.
    fn read_cstr(emu: &mut WindowsEmulator, address: u64, max_chars: u64, width: usize) -> Result<Vec<u8>> {
        let mut data =
            emu.read_mem_chars(address, width, usize::try_from(max_chars).unwrap_or(usize::MAX))?;
        if data.chunks_exact(width).next_back().is_some_and(|c| c.iter().all(|byte| *byte == 0)) {
            data.truncate(data.len() - width);
        }
        Ok(data)
    }

    /// Format a 32-bit int as _itoa does: signed in radix 10, unsigned in any other radix, with lowercase digits.
    fn format_int32(value: u64, radix: u64) -> String {
        if !(2..=36).contains(&radix) {
            return String::new();
        }
        let mut value = value as u32;
        let is_negative = radix == 10 && value >> 31 != 0;
        if is_negative {
            value = value.wrapping_neg();
        }
        let mut digits = Vec::new();
        loop {
            digits.push(char::from_digit(value % radix as u32, 36).expect("the radix is not larger than 36"));
            value /= radix as u32;
            if value == 0 {
                break;
            }
        }
        if is_negative {
            digits.push('-');
        }
        digits.iter().rev().collect()
    }

    #[impdata("_acmdln")]
    fn _acmdln(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        // char *_acmdln;
        let data = encode_ansi(&format!("{}\0", emu.get_command_line()));
        let command_line = emu.mem_alloc(data.len() as u64, "api.msvcrt.command_line")?;
        api::write_ptr(emu, ptr, command_line)?;
        emu.mem_write(command_line, &data)?;
        Ok(ptr)
    }

    #[impdata("_wcmdln")]
    fn _wcmdln(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        // wchar_t *_wcmdln;
        let data = encode_utf16(&format!("{}\0", emu.get_command_line()));
        let command_line = emu.mem_alloc(data.len() as u64, "api.msvcrt.command_line")?;
        api::write_ptr(emu, ptr, command_line)?;
        emu.mem_write(command_line, &data)?;
        Ok(ptr)
    }

    #[apihook("__p__wcmdln", argc = 0)]
    fn __p__wcmdln(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_wcmdln")
    }

    #[apihook("__p__acmdln", argc = 0)]
    fn __p__acmdln(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_acmdln")
    }

    /// Get the command line of the current process without the program name, as WinMain gets it.
    fn get_winmain_command_line_ptr(emu: &mut WindowsEmulator, width: usize) -> Result<u64> {
        let Some(process) = emu.get_current_process() else { bail!(Value, "no process is active") };
        let buffer = process.borrow().winmain_command_line_buffers.get(&width).copied();
        if let Some(address) = buffer {
            return Ok(address);
        }
        let tail = format!("{}\0", get_winmain_command_line(&process.borrow().cmdline));
        let data = api::encode_string(&tail, width)?;
        let address = emu.mem_alloc(data.len() as u64, "api.msvcrt.winmain_command_line")?;
        api::mem_write(emu, address, &data)?;
        process.borrow_mut().winmain_command_line_buffers.insert(width, address);
        Ok(address)
    }

    #[apihook("_sleep", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _sleep(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_get_narrow_winmain_command_line", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_narrow_winmain_command_line(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::get_winmain_command_line_ptr(emu, 1)
    }

    #[apihook("_get_wide_winmain_command_line", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_wide_winmain_command_line(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::get_winmain_command_line_ptr(emu, 2)
    }

    /// The emulator does not keep the function, and exit does not call it.
    #[apihook("_onexit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _onexit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0])
    }

    /// The emulator does not keep the function, and exit does not call it.
    #[apihook("atexit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn atexit(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("mbstowcs_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn mbstowcs_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pReturnValue, wcstr, sizeInWords, mbstr, count] = argv else { unreachable!() };
        if (wcstr != 0) != (sizeInWords != 0) {
            return Ok(EINVAL);
        }
        if wcstr != 0 {
            api::mem_write(emu, wcstr, b"\0\0")?;
        }
        if pReturnValue != 0 {
            api::write_ptr(emu, pReturnValue, 0)?;
        }
        if mbstr == 0 {
            return Ok(EINVAL);
        }

        let is_truncated = count == Self::get_max_int(emu);
        let mbs = if wcstr == 0 || is_truncated {
            Self::read_cstr(emu, mbstr, 0, 1)?
        } else if count != 0 {
            Self::read_cstr(emu, mbstr, count, 1)?
        } else {
            Vec::new()
        };
        // The C locale maps each byte to the wide character with the same value.
        let text: String = mbs.iter().copied().map(char::from).collect();
        ctx.args.at(3).set_display(&text);

        let mut rv = 0;
        let mut n = mbs.len() as u64 + 1;
        if wcstr != 0 {
            if n > sizeInWords {
                if !is_truncated {
                    return Ok(ERANGE);
                }
                n = sizeInWords;
                rv = STRUNCATE;
            }
            let text: String = text.chars().take(n as usize - 1).chain(['\0']).collect();
            api::mem_write(emu, wcstr, &encode_utf16(&text))?;
        }
        if pReturnValue != 0 {
            api::write_ptr(emu, pReturnValue, n)?;
        }
        Ok(rv)
    }

    fn get_max_int(emu: &WindowsEmulator) -> u64 {
        if emu.ptr_size == 8 { u64::MAX } else { u32::MAX.into() }
    }

    #[apihook("_wcsnicmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wcsnicmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2, count] = argv else { unreachable!() };
        if count == 0 {
            return Ok(0);
        }
        let ws1 = emu.read_mem_string(string1, 2, count as usize)?;
        let ws2 = emu.read_mem_string(string2, 2, count as usize)?;
        ctx.args.at(0).set_display(&ws1);
        ctx.args.at(1).set_display(&ws2);
        Ok(get_string_order(&ws1, &ws2, Fold::AsciiLower))
    }

    #[apihook("_initterm_e", argc = 2, conv = arch::CALL_CONV_CDECL)]
    async fn _initterm_e(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        let &[pfbegin, pfend] = &argv[..] else { unreachable!() };
        Self::call_initializers(co, pfbegin, pfend, true).await
    }

    #[apihook("_initterm", argc = 2, conv = arch::CALL_CONV_CDECL)]
    async fn _initterm(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        let &[pfbegin, pfend] = &argv[..] else { unreachable!() };
        Self::call_initializers(co, pfbegin, pfend, false).await
    }

    async fn call_initializers(co: &mut Coroutine, begin: u64, end: u64, stop_on_error: bool) -> Result<u64> {
        let ptr_size = co.emu().ptr_size;
        for entry in (begin..end).step_by(ptr_size) {
            let function = co.emu().read_ptr(entry)?;
            if function == 0 {
                continue;
            }
            let result = co.guest_call(function, &[]).await & 0xFFFF_FFFF;
            if stop_on_error && result != 0 {
                return Ok(result);
            }
        }
        Ok(0)
    }

    /// Write the strings from `strings`, and a pointer to each one from `array`. Return the end of the array.
    fn write_string_array(
        emu: &mut WindowsEmulator,
        array: u64,
        strings: u64,
        items: &[Vec<u8>],
    ) -> Result<u64> {
        let mut slot = array;
        let mut string = strings;
        for item in items {
            api::write_ptr(emu, slot, string)?;
            slot += emu.ptr_size as u64;
            api::mem_write(emu, string, item)?;
            string += item.len() as u64;
        }
        Ok(slot)
    }

    fn write_main_args(emu: &mut WindowsEmulator, argv: &[u64], width: usize) -> Result<u32> {
        let &[argc_ptr, argv_ptr, env_ptr, ..] = argv else { unreachable!() };
        let ptr_size = emu.ptr_size as u64;
        let args = emu.get_argv();

        if argc_ptr != 0 {
            api::write_dword(emu, argc_ptr, args.len() as u32)?;
        }

        let encode = |text: String| api::encode_string(&text, width);
        let get_size = |items: &[Vec<u8>]| items.iter().map(|item| item.len() as u64).sum::<u64>();
        let env = emu.get_env();
        let args = args.iter().map(|arg| encode(format!("{arg}\0"))).collect::<Result<Vec<_>>>()?;
        if argv_ptr != 0 {
            let array_size = ptr_size * (args.len() as u64 + 1);
            let address = emu.mem_alloc(get_size(&args) + array_size, "api.argv")?;
            let end = Self::write_string_array(emu, address, address + array_size, &args)?;
            api::write_ptr(emu, end, 0)?;
            api::write_ptr(emu, argv_ptr, address)?;
        }

        if env_ptr != 0 {
            let env = env
                .iter()
                .map(|(name, value)| encode(format!("{name}={value}\0")))
                .collect::<Result<Vec<_>>>()?;
            let array_size = ptr_size * (env.len() as u64 + 1);
            let address = emu.mem_alloc(get_size(&env) + array_size, "api.envp")?;
            let end = Self::write_string_array(emu, address, address + array_size, &env)?;
            api::write_ptr(emu, end, 0)?;
            api::write_ptr(emu, env_ptr, address)?;
        }
        Ok(0)
    }

    #[apihook("__getmainargs", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn __getmainargs(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::write_main_args(emu, argv, 1)
    }

    #[apihook("__GetMainArgs", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn __GetMainArgs(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Self::write_main_args(emu, argv, 1)?;
        Ok(())
    }

    #[apihook("__wgetmainargs", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn __wgetmainargs(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::write_main_args(emu, argv, 2)
    }

    /// Allocate a pointer to an argument array, then the array and the strings.
    fn alloc_argv_ptr(emu: &mut WindowsEmulator, width: usize) -> Result<u64> {
        let ptr_size = emu.ptr_size as u64;
        let args = emu
            .get_argv()
            .iter()
            .map(|arg| api::encode_string(&format!("{arg}\0\0\0\0"), width))
            .collect::<Result<Vec<_>>>()?;
        let array_size = ptr_size * (args.len() as u64 + 2);
        let total = args.iter().map(|arg| arg.len() as u64).sum::<u64>() + array_size;
        let address = emu.mem_alloc(total, "api.argv")?;
        let array = address + ptr_size;
        api::write_ptr(emu, address, array)?;
        let end = Self::write_string_array(emu, array, array + array_size, &args)?;
        api::write_ptr(emu, end, 0)?;
        Ok(address)
    }

    #[apihook("__p___wargv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___wargv(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::alloc_argv_ptr(emu, 2)
    }

    #[apihook("__p___argv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___argv(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::alloc_argv_ptr(emu, 1)
    }

    #[apihook("__p___argc", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___argc(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let count = emu.get_argv().len() as u32;
        let argc = emu.mem_alloc(4, "api.argc")?;
        api::write_dword(emu, argc, count)?;
        Ok(argc)
    }

    /// Writable global, shared with __p___initenv.
    #[impdata("__initenv")]
    fn __initenv(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        api::write_ptr(emu, ptr, 0)?;
        Ok(ptr)
    }

    #[apihook("__p___initenv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___initenv(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "__initenv")
    }

    /// Writable global, shared with __p___winitenv.
    #[impdata("__winitenv")]
    fn __winitenv(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        api::write_ptr(emu, ptr, 0)?;
        Ok(ptr)
    }

    #[apihook("__p___winitenv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___winitenv(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "__winitenv")
    }

    /// Writable global, shared with __p__environ.
    #[impdata("_environ")]
    fn _environ(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        let envp = Self::alloc_environment(emu, 1)?;
        api::write_ptr(emu, ptr, envp)?;
        Ok(ptr)
    }

    #[apihook("__p__environ", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__environ(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_environ")
    }

    /// Writable global, shared with __p__wenviron.
    #[impdata("_wenviron")]
    fn _wenviron(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        let envp = Self::alloc_environment(emu, 2)?;
        api::write_ptr(emu, ptr, envp)?;
        Ok(ptr)
    }

    #[apihook("__p__wenviron", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__wenviron(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_wenviron")
    }

    fn alloc_environment(emu: &mut WindowsEmulator, width: usize) -> Result<u64> {
        let ptr_size = emu.ptr_size as u64;
        let env = emu
            .get_env()
            .iter()
            .map(|(name, value)| api::encode_string(&format!("{name}={value}\0"), width))
            .collect::<Result<Vec<_>>>()?;
        let array_size = ptr_size * (env.len() as u64 + 1);
        let total = array_size + env.iter().map(|item| item.len() as u64).sum::<u64>();
        let envp = emu.mem_alloc(total, "api.envp")?;
        Self::write_string_array(emu, envp, envp + array_size, &env)?;
        Ok(envp)
    }

    #[apihook("_get_initial_narrow_environment", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_initial_narrow_environment(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::alloc_environment(emu, 1)
    }

    #[apihook("_get_initial_wide_environment", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_initial_wide_environment(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::alloc_environment(emu, 2)
    }

    #[apihook("exit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn exit(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_exit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _exit(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_amsg_exit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _amsg_exit(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("abort", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn abort(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_assert", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _assert(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[message, filename, _line] = argv else { unreachable!() };
        for (index, string) in [message, filename].into_iter().enumerate() {
            if string != 0 {
                let text = Self::read_cstr(emu, string, 0, 1)?;
                ctx.args.at(index).set_display(decode_ansi(&text));
            }
        }
        emu.exit_process()
    }

    #[apihook("_XcptFilter", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _XcptFilter(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// Raise the non-continuable C++ exception. On x64, the ThrowInfo has RVAs, so the fourth parameter is the image base
    /// of the module that contains it.
    #[apihook("_CxxThrowException", argc = 2, conv = arch::CALL_CONV_STDCALL)]
    async fn _CxxThrowException(
        co: &mut Coroutine,
        argv: Vec<u64>,
        _ctx: ApiContext,
    ) -> Result<HandlerResult> {
        let &[pExceptionObject, pThrowInfo] = &argv[..] else { unreachable!() };
        let emu = co.emu();
        if !emu.config.exceptions.dispatch {
            return Ok(HandlerResult::Return(None));
        }
        let mut params = vec![EH_MAGIC_NUMBER1, pExceptionObject, pThrowInfo];
        if emu.is_x64() {
            params.push(emu.get_mod_from_addr(pThrowInfo).map_or(0, |module| module.borrow().base));
        }
        seh::raise_exception(co, EH_EXCEPTION_NUMBER, EXCEPTION_NONCONTINUABLE, &params).await
    }

    #[apihook("__acrt_iob_func", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __acrt_iob_func(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Ix] = argv else { unreachable!() };
        let (size, _) = Self::get_file_layout(emu);
        Ok(Self::__iob_func(emu, &[], ctx)?.wrapping_add(Ix.wrapping_mul(size)))
    }

    /// Return the _iob array of stdin, stdout, and stderr. A FILE is 0x20 bytes on x86 and 0x30 bytes on x64, and _file is
    /// its fifth field.
    #[apihook("__iob_func", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __iob_func(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        match state(emu).iob {
            Some(iob) => Ok(iob),
            None => Self::get_proc(emu, "_iob"),
        }
    }

    /// The array holds stdin, stdout and stderr.
    #[impdata("_iob")]
    fn _iob(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        let (size, file_offset) = Self::get_file_layout(emu);
        for fd in [STDIN, STDOUT, STDERR] {
            api::write_dword(emu, ptr + fd * size + file_offset, fd as u32)?;
        }
        state(emu).iob = Some(ptr);
        Ok(ptr)
    }

    #[apihook("__p__iob", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__iob(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::__iob_func(emu, &[], ctx)
    }

    #[apihook("pow", argc = 2, conv = arch::CALL_CONV_FLOAT)]
    fn pow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[x, y] = argv else { unreachable!() };
        let (x, y) = (f64::from_bits(x), f64::from_bits(y));
        let is_odd = is_integer(y) && y.rem_euclid(2.0) == 1.0;
        let z = if x.is_nan() {
            if y == 0.0 { 1.0 } else { x }
        } else if y.is_nan() {
            if x == 1.0 { 1.0 } else { y }
        } else {
            x.powf(y)
        };
        if z.is_finite() || !x.is_finite() || !y.is_finite() {
            return Ok(z.to_bits());
        }
        let z = if x < 0.0 && !is_integer(y) {
            Self::set_errno(emu, EDOM)?;
            f64::NAN
        } else {
            Self::set_errno(emu, ERANGE)?;
            if is_odd { f64::INFINITY.copysign(x) } else { f64::INFINITY }
        };
        Ok(z.to_bits())
    }

    #[apihook("floor", argc = 1, conv = arch::CALL_CONV_FLOAT)]
    fn floor(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(drop_zero_sign(f64::from_bits(argv[0]).floor()).to_bits())
    }

    #[apihook("ceil", argc = 1, conv = arch::CALL_CONV_FLOAT)]
    fn ceil(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(drop_zero_sign(f64::from_bits(argv[0]).ceil()).to_bits())
    }

    /// Round a float argument. x64 returns a float in xmm0. x86 returns it in ST(0), which holds it as a double.
    fn round_single(emu: &WindowsEmulator, bits: u64, round: fn(f64) -> f64) -> u64 {
        let rounded = drop_zero_sign(round(f32::from_bits(bits as u32).into()));
        if emu.is_x64() { (rounded as f32).to_bits().into() } else { rounded.to_bits() }
    }

    #[apihook("ceilf", argc = 1, conv = arch::CALL_CONV_FLOAT)]
    fn ceilf(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::round_single(emu, argv[0], f64::ceil))
    }

    #[apihook("floorf", argc = 1, conv = arch::CALL_CONV_FLOAT)]
    fn floorf(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::round_single(emu, argv[0], f64::floor))
    }

    fn get_remainder(x: u64, y: u64) -> u64 {
        let (x, y) = (f64::from_bits(x), f64::from_bits(y));
        if y == 0.0 || x.is_infinite() || x.is_nan() || y.is_nan() { f64::NAN } else { x % y }.to_bits()
    }

    #[apihook("fmod", argc = 2, conv = arch::CALL_CONV_FLOAT)]
    fn fmod(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[x, y] = argv else { unreachable!() };
        Ok(Self::get_remainder(x, y))
    }

    /// Compute fmod(ST(1), ST(0)), pop both operands, and push the result.
    #[apihook("_CIfmod", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _CIfmod(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let y = emu.pop_fpu_double();
        let x = emu.pop_fpu_double();
        emu.push_fpu_double(Self::get_remainder(x, y));
        Ok(())
    }

    #[apihook("sin", argc = 1, conv = arch::CALL_CONV_FLOAT)]
    fn sin(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[x] = argv else { unreachable!() };
        let x = f64::from_bits(x);
        if x.is_infinite() {
            bail!(Value, "math domain error");
        }
        Ok(x.sin().to_bits())
    }

    #[apihook("abs", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn abs(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0])
    }

    #[apihook("strstr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strstr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str, strSearch] = argv else { unreachable!() };
        let text = Self::read_cstr(emu, str, 0, 1)?;
        let needle = Self::read_cstr(emu, strSearch, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        ctx.args.at(1).set_display(decode_ansi(&needle));
        Ok(find_bytes(&text, &needle).map_or(0, |at| str.wrapping_add(at as u64)))
    }

    /// Find the first character of a string that is in a set. Return its index, or the length of the string as the error.
    fn find_in_charset(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
    ) -> Result<Result<usize, usize>> {
        let &[str, strCharSet] = argv else { unreachable!() };
        if width == 1 {
            let text = Self::read_cstr(emu, str, 0, 1)?;
            let charset = get_charset(&Self::read_cstr(emu, strCharSet, 0, 1)?);
            ctx.args.at(0).set_display(decode_ansi(&text));
            ctx.args.at(1).set_display(decode_ansi(&charset));
            return Ok(text.iter().position(|c| charset.contains(c)).ok_or(text.len()));
        }
        let text = api::read_wide_string(emu, str)?;
        let charset = api::read_wide_string(emu, strCharSet)?;
        ctx.args.at(0).set_display(&text);
        ctx.args.at(1).set_display(&charset);
        Ok(text.chars().position(|c| charset.contains(c)).ok_or(count_chars(&text)))
    }

    #[apihook("strcspn", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strcspn(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Ok(Self::find_in_charset(emu, argv, ctx, 1)?.unwrap_or_else(|length| length))
    }

    #[apihook("wcscspn", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcscspn(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Ok(Self::find_in_charset(emu, argv, ctx, 2)?.unwrap_or_else(|length| length))
    }

    #[apihook("strpbrk", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strpbrk(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Ok(Self::find_in_charset(emu, argv, ctx, 1)?.map_or(0, |at| argv[0].wrapping_add(at as u64)))
    }

    #[apihook("wcspbrk", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcspbrk(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Ok(Self::find_in_charset(emu, argv, ctx, 2)?.map_or(0, |at| argv[0].wrapping_add(2 * at as u64)))
    }

    #[apihook("wcsstr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcsstr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str, strSearch] = argv else { unreachable!() };
        let mut text = None;
        if str != 0 {
            let string = api::read_wide_string(emu, str)?;
            ctx.args.at(0).set_display(&string);
            text = Some(string);
        }
        let mut needle = None;
        if strSearch != 0 {
            let string = api::read_wide_string(emu, strSearch)?;
            ctx.args.at(1).set_display(&string);
            needle = Some(string);
        }
        let Some(text) = text else {
            bail!(Value, "cannot access local variable '_hay' where it is not associated with a value");
        };
        let Some(needle) = needle else {
            bail!(Value, "cannot access local variable '_needle' where it is not associated with a value");
        };
        Ok(text.find(&needle).map_or(0, |at| str.wrapping_add(2 * count_chars(&text[..at]) as u64)))
    }

    #[apihook("strncat_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn strncat_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::append_n_secure(emu, ctx, argv, 1)
    }

    #[apihook("wcsncat_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn wcsncat_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::append_n_secure(emu, ctx, argv, 2)
    }

    /// Append as strncat_s and wcsncat_s do. `width` is the size of a character in bytes.
    fn append_n_secure(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        argv: &[u64],
        width: usize,
    ) -> Result<u32> {
        let &[dest, num, src, count] = argv else { unreachable!() };
        let is_truncated = count == Self::get_max_int(emu);
        let nul = &[0; 2][..width];

        let s1 = Self::read_cstr(emu, dest, 0, width)?;
        let s2 = if count == 0 {
            Vec::new()
        } else {
            Self::read_cstr(emu, src, if is_truncated { 0 } else { count }, width)?
        };
        ctx.args.at(0).set_display(api::decode_string(&s1, width)?);
        ctx.args.at(2).set_display(api::decode_string(&s2, width)?);

        let remaining = num.saturating_sub((s1.len() / width) as u64);
        if remaining == 0 {
            return Ok(EINVAL);
        }
        let end = dest.wrapping_add(s1.len() as u64);
        if ((s2.len() / width) as u64) < remaining {
            api::mem_write(emu, end, &[&s2, nul].concat())?;
            return Ok(0);
        }
        if is_truncated {
            api::mem_write(emu, end, &[&s2[..(remaining as usize - 1) * width], nul].concat())?;
            return Ok(STRUNCATE);
        }
        api::mem_write(emu, dest, nul)?;
        Ok(ERANGE)
    }

    /// The 64-bit options argument takes two slots on x86.
    #[apihook("__stdio_common_vfprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vfprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::stdio_common_vfprintf(emu, ctx, 1)
    }

    /// The 64-bit options argument takes two slots on x86.
    #[apihook("__stdio_common_vfwprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vfwprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::stdio_common_vfprintf(emu, ctx, 2)
    }

    /// Get the arguments of a __stdio_common function: the 64-bit options, and the `N` arguments after it.
    ///
    /// The options argument takes two slots on x86, and the result has only its low half.
    fn get_options_args<const N: usize>(emu: &mut WindowsEmulator) -> Result<(u64, [u64; N])> {
        let slots = if emu.is_x64() { 1 } else { 2 };
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, slots + N)?;
        Ok((args[0], args[slots..].try_into().expect("the call has N arguments")))
    }

    /// Format a guest format string with the arguments of a va_list.
    fn format_va_list(emu: &mut WindowsEmulator, format: u64, va_list: u64, width: usize) -> Result<String> {
        let format = emu.read_mem_string(format, width, 0)?;
        let count = api::get_va_arg_count(emu, &format);
        let args = api::va_args(emu, va_list, count)?;
        api::do_str_format(emu, &format, &args, width == 2)
    }

    /// Format the output of the current variadic call. The format is the last of its `fixed` named arguments.
    fn format_variadic(emu: &mut WindowsEmulator, fixed: usize, width: usize) -> Result<String> {
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, fixed)?;
        let format = emu.read_mem_string(args[fixed - 1], width, 0)?;
        let count = api::get_va_arg_count(emu, &format);
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, fixed + count)?;
        api::do_str_format(emu, &format, &args[fixed..], width == 2)
    }

    /// Format to a stream for __stdio_common_vfprintf and __stdio_common_vfwprintf.
    fn stdio_common_vfprintf(emu: &mut WindowsEmulator, ctx: &ApiContext, width: usize) -> Result<usize> {
        let (options, [stream, format, _locale, va_list]) = Self::get_options_args(emu)?;
        let text = Self::format_va_list(emu, format, va_list, width)?;
        ctx.args.clear();
        ctx.args.append(&format!("{options:#x}"));
        ctx.args.append(&format!("{stream:#x}"));
        ctx.args.append(&text);
        Self::write_stream(emu, stream, &encode_ansi(&text), 0)?;
        Ok(count_chars(&text))
    }

    fn print_to_stream(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        stream: u64,
        text: &str,
    ) -> Result<usize> {
        ctx.args.clear();
        ctx.args.append(&format!("{stream:#x}"));
        ctx.args.append(text);
        Self::write_stream(emu, stream, &encode_ansi(text), 0)?;
        Ok(count_chars(text))
    }

    #[apihook("fprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn fprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let stream = emu.get_func_argv(arch::CALL_CONV_CDECL, 1)?[0];
        let text = Self::format_variadic(emu, 2, 1)?;
        Self::print_to_stream(emu, ctx, stream, &text)
    }

    #[apihook("fwprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn fwprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let stream = emu.get_func_argv(arch::CALL_CONV_CDECL, 1)?[0];
        let text = Self::format_variadic(emu, 2, 2)?;
        Self::print_to_stream(emu, ctx, stream, &text)
    }

    #[apihook("vfprintf", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn vfprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[stream, format, argptr] = argv else { unreachable!() };
        let text = Self::format_va_list(emu, format, argptr, 1)?;
        Self::print_to_stream(emu, ctx, stream, &text)
    }

    #[apihook("printf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn printf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let text = Self::format_variadic(emu, 1, 1)?;
        ctx.args.clear();
        ctx.args.append(&text);
        Ok(count_chars(&text))
    }

    #[apihook("memset", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn memset(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[dest, c, count] = argv else { unreachable!() };
        write_filled(emu, dest, &[], c as u8, count)?;
        Ok(dest)
    }

    #[apihook("time", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn time(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let size = Self::get_time_size(emu);
        Self::write_time(emu, argv[0], size)
    }

    #[apihook("_time32", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _time32(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_time(emu, argv[0], 4)
    }

    #[apihook("_time64", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _time64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let now = Self::write_time(emu, argv[0], 8)?;
        Ok(Self::return_int64(emu, now))
    }

    fn write_time(emu: &mut WindowsEmulator, dest: u64, size: usize) -> Result<u64> {
        let now = Self::get_clock_ticks(emu)?.div_euclid(10_000_000);
        if dest != 0 {
            if now < 0 {
                bail!(Value, "can't convert negative int to unsigned");
            }
            if size == 4 && now > u32::MAX.into() {
                bail!(Value, "int too big to convert");
            }
            api::mem_write(emu, dest, &now.to_le_bytes()[..size])?;
        }
        Ok(now as u64)
    }

    /// Get the kernel32 system time in 100 ns units since 1970.
    fn get_clock_ticks(emu: &mut WindowsEmulator) -> Result<i64> {
        Ok(kernel32::get_system_time(emu)? as i64 - FILETIME_UNIX_EPOCH)
    }

    fn get_time_size(emu: &WindowsEmulator) -> usize {
        // x86 msvcrt.dll uses a 32-bit time_t
        emu.ptr_size
    }

    fn read_time(emu: &mut WindowsEmulator, timer: u64, size: usize) -> Result<Option<DateTime>> {
        let value = if size == 4 {
            i32::from_le_bytes(emu.mem_read_array(timer)?).into()
        } else {
            i64::from_le_bytes(emu.mem_read_array(timer)?)
        };
        let micros = if value < 0 { None } else { value.checked_mul(1_000_000) };
        Ok(micros.and_then(|micros| DateTime::from_unix_micros(micros).ok()))
    }

    fn write_struct_tm(emu: &mut WindowsEmulator, timer: u64, size: usize) -> Result<u64> {
        if timer == 0 {
            return Ok(0);
        }
        let Some(t) = Self::read_time(emu, timer, size)? else { return Ok(0) };
        let buffer = match state(emu).tm_buf {
            Some(buffer) => buffer,
            None => emu.mem_alloc(36, "api.msvcrt.tm")?,
        };
        state(emu).tm_buf = Some(buffer);
        api::mem_write(emu, buffer, &get_struct_tm(&t))?;
        Ok(buffer)
    }

    fn write_struct_tm_s(emu: &mut WindowsEmulator, tm: u64, timer: u64, size: usize) -> Result<u32> {
        if tm == 0 {
            return Ok(EINVAL);
        }
        let t = if timer == 0 { None } else { Self::read_time(emu, timer, size)? };
        let Some(t) = t else {
            api::mem_write(emu, tm, &[0xFF; 36])?;
            return Ok(EINVAL);
        };
        api::mem_write(emu, tm, &get_struct_tm(&t))?;
        Ok(0)
    }

    #[apihook("localtime", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn localtime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        // The emulated time zone is UTC
        let size = Self::get_time_size(emu);
        Self::write_struct_tm(emu, argv[0], size)
    }

    #[apihook("_localtime32", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _localtime32(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_struct_tm(emu, argv[0], 4)
    }

    #[apihook("_localtime64", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _localtime64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_struct_tm(emu, argv[0], 8)
    }

    #[apihook("_localtime64_s", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _localtime64_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[tmDest, sourceTime] = argv else { unreachable!() };
        Self::write_struct_tm_s(emu, tmDest, sourceTime, 8)
    }

    #[apihook("gmtime", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn gmtime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let size = Self::get_time_size(emu);
        Self::write_struct_tm(emu, argv[0], size)
    }

    #[apihook("_gmtime32", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _gmtime32(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_struct_tm(emu, argv[0], 4)
    }

    #[apihook("_gmtime64", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _gmtime64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_struct_tm(emu, argv[0], 8)
    }

    #[apihook("_gmtime64_s", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _gmtime64_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[tmDest, sourceTime] = argv else { unreachable!() };
        Self::write_struct_tm_s(emu, tmDest, sourceTime, 8)
    }

    /// Read the seconds, minutes, hours, day, month and year of a struct tm.
    fn read_struct_tm(emu: &mut WindowsEmulator, tm: u64) -> Result<[i64; 6]> {
        let data = emu.mem_read_array::<24>(tm)?;
        Ok(std::array::from_fn(|index| {
            i32::from_le_bytes(data[4 * index..][..4].try_into().expect("the field has 4 bytes")).into()
        }))
    }

    fn make_time(emu: &mut WindowsEmulator, tm: u64, size: usize) -> Result<i64> {
        let [second, minute, hour, day, month, year] = Self::read_struct_tm(emu, tm)?;
        let (year, month) = (year + 1900 + month.div_euclid(12), month.rem_euclid(12));
        let Some(start) = get_date_time([year, month + 1, 1], [0; 3]) else { return Ok(-1) };
        let seconds = ((day - 1) * 24 + hour) * 3600 + minute * 60 + second;
        let micros =
            seconds.checked_mul(1_000_000).and_then(|micros| micros.checked_add(start.get_unix_micros()));
        let Some(t) = micros.and_then(|micros| DateTime::from_unix_micros(micros).ok()) else {
            return Ok(-1);
        };
        let value = t.get_unix_micros() / 1_000_000;
        if t.get_unix_micros() < 0 || size == 4 && value > i32::MAX.into() {
            return Ok(-1);
        }
        api::mem_write(emu, tm, &get_struct_tm(&t))?;
        Ok(value)
    }

    #[apihook("mktime", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn mktime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let size = Self::get_time_size(emu);
        Self::make_time(emu, argv[0], size)
    }

    #[apihook("_mktime32", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mktime32(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        Self::make_time(emu, argv[0], 4)
    }

    #[apihook("_mktime64", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mktime64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let time = Self::make_time(emu, argv[0], 8)?;
        Ok(Self::return_int64(emu, time as u64))
    }

    #[apihook("strftime", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn strftime(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::format_time(emu, argv, ctx, 1)
    }

    #[apihook("wcsftime", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn wcsftime(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::format_time(emu, argv, ctx, 2)
    }

    /// Format a struct tm for strftime (width 1) or wcsftime (width 2). maxsize and the result count characters.
    fn format_time(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, width: usize) -> Result<usize> {
        let &[dest, maxsize, format, tm] = argv else { unreachable!() };
        let format = emu.read_mem_string(format, width, 0)?;
        ctx.args.at(2).set_display(&format);
        let [second, minute, hour, day, month, year] = Self::read_struct_tm(emu, tm)?;
        let Some(t) = get_date_time([year + 1900, month + 1, day], [hour, minute, second]) else {
            Self::set_errno(emu, EINVAL)?;
            return Ok(0);
        };
        let text = render_strftime(&format, &t);
        let length = count_chars(&text);
        if length as u64 + 1 > maxsize {
            if maxsize != 0 {
                api::mem_write(emu, dest, &[0; 2][..width])?;
            }
            Self::set_errno(emu, ERANGE)?;
            return Ok(0);
        }
        let data = api::encode_string(&format!("{text}\0"), width)?;
        api::mem_write(emu, dest, &data)?;
        ctx.args.at(0).set_display(&text);
        Ok(length)
    }

    /// The emulated time zone is UTC, so there is nothing to set.
    #[apihook("_tzset", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _tzset(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    fn write_clock_text(emu: &mut WindowsEmulator, dest: u64, format: &str) -> Result<u64> {
        if dest == 0 {
            return Ok(0);
        }
        let seconds = Self::get_clock_ticks(emu)?.div_euclid(10_000_000);
        let now = DateTime::from_unix_micros(seconds * 1_000_000)?;
        api::mem_write(emu, dest, format!("{}\0", render_strftime(format, &now)).as_bytes())?;
        Ok(dest)
    }

    #[apihook("_strtime", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _strtime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_clock_text(emu, argv[0], "%H:%M:%S")
    }

    #[apihook("_strdate", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _strdate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::write_clock_text(emu, argv[0], "%m/%d/%y")
    }

    #[apihook("clock", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn clock(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        state(emu).tick_counter += 200;
        Ok(state(emu).tick_counter)
    }

    fn return_int64(emu: &mut WindowsEmulator, value: u64) -> u64 {
        if emu.is_x64() {
            return value;
        }
        emu.reg_write(arch::X86_REG_EDX, value >> 32);
        value & 0xFFFF_FFFF
    }

    #[apihook("_Query_perf_frequency", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _Query_perf_frequency(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::return_int64(emu, windefs::PERF_FREQUENCY.into()))
    }

    #[apihook("_Query_perf_counter", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _Query_perf_counter(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        state(emu).perf_counter += u64::from(windefs::PERF_FREQUENCY / 50);
        let counter = state(emu).perf_counter;
        Ok(Self::return_int64(emu, counter))
    }

    /// The time in 100 ns units since 1970, on the clock that time() uses.
    #[apihook("_Xtime_get_ticks", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _Xtime_get_ticks(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let ticks = Self::get_clock_ticks(emu)?;
        Ok(Self::return_int64(emu, ticks as u64))
    }

    #[apihook("_Random_device", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _Random_device(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        state(emu).rand_int += 1;
        Ok(state(emu).rand_int as u32)
    }

    #[apihook("srand", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn srand(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        state(emu).rand_seed = argv[0];
        Ok(())
    }

    #[apihook("sprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn sprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let buffer = emu.get_func_argv(arch::CALL_CONV_CDECL, 1)?[0];
        let text = Self::format_variadic(emu, 2, 1)?;
        api::write_string(emu, &text, buffer)?;
        ctx.args.clear();
        ctx.args.append(&text);
        Ok(count_chars(&text))
    }

    #[apihook("_snprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _snprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 2)?;
        let (buffer, count) = (args[0], args[1]);
        let text = Self::format_variadic(emu, 3, 1)?;
        ctx.args.clear();
        ctx.args.append(&text);

        let mut out = encode_ansi(&text);
        let length = out.len() as u64;
        out.truncate(usize::try_from(count).unwrap_or(usize::MAX));
        if length < count {
            out.push(0);
        }
        api::mem_write(emu, buffer, &out)?;
        Ok(if length <= count { length as i64 } else { -1 })
    }

    #[apihook("atol", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn atol(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::atoi(emu, argv, ctx)
    }

    #[apihook("atoi", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn atoi(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::ato(emu, ctx, argv[0], 1, 32)
    }

    #[apihook("_wtol", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wtol(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::ato(emu, ctx, argv[0], 2, 32)
    }

    #[apihook("_wtoi", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wtoi(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::ato(emu, ctx, argv[0], 2, 32)
    }

    #[apihook("_wtoi64", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wtoi64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let value = Self::ato(emu, ctx, argv[0], 2, 64)?;
        Ok(Self::return_int64(emu, value as u64))
    }

    /// Parse a decimal number like atoi and saturate it to a signed integer of `bits` bits.
    fn ato(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        address: u64,
        width: usize,
        bits: u32,
    ) -> Result<i64> {
        let text = Self::read_number_text(emu, address, width)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        let (value, _) = parse_c_integer(&text, 10);
        let limit = i64::MAX >> (64 - bits);
        let saturated = if value.is_negative() { -limit - 1 } else { limit };
        Ok(value.to_i64().map_or(saturated, |value| value.clamp(-limit - 1, limit)))
    }

    #[apihook("rand", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn rand(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        state(emu).rand_seed =
            state(emu).rand_seed.wrapping_mul(214_013).wrapping_add(2_531_011) & 0xFFFF_FFFF;
        Ok(state(emu).rand_seed >> 16 & 0x7FFF)
    }

    #[apihook("rand_s", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn rand_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[randomValue] = argv else { unreachable!() };
        if randomValue == 0 {
            return Ok(EINVAL);
        }
        state(emu).rand_int += 1;
        let value = state(emu).rand_int as u32;
        api::write_dword(emu, randomValue, value)?;
        Ok(0)
    }

    #[apihook("__set_app_type", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __set_app_type(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_set_app_type", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _set_app_type(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// Writable file-mode global, initialized to _O_TEXT.
    #[impdata("_fmode")]
    fn _fmode(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        api::write_dword(emu, ptr, O_TEXT)?;
        Ok(ptr)
    }

    #[apihook("__p__fmode", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__fmode(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_fmode")
    }

    /// Writable commit-mode global, initialized to _IOCOMMIT.
    #[impdata("_commode")]
    fn _commode(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        const IOCOMMIT: u32 = 0x4000;
        api::write_dword(emu, ptr, IOCOMMIT)?;
        Ok(ptr)
    }

    #[apihook("__p__commode", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__commode(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_commode")
    }

    #[apihook("_controlfp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _controlfp(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("strcpy", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strcpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDestination, strSource] = argv else { unreachable!() };
        let mut text = Self::read_cstr(emu, strSource, 0, 1)?;
        let display = decode_ansi(&text);
        text.push(0);
        api::mem_write(emu, strDestination, &text)?;
        ctx.args.at(1).set_display(display);
        Ok(strDestination)
    }

    #[apihook("strcpy_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strcpy_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[dest, dest_size, src] = argv else { unreachable!() };
        if dest == 0 || dest_size == 0 {
            return Ok(EINVAL);
        }
        if src == 0 {
            api::mem_write(emu, dest, b"\0")?;
            return Ok(EINVAL);
        }
        let mut text = Self::read_cstr(emu, src, 0, 1)?;
        ctx.args.at(2).set_display(decode_ansi(&text));
        if text.len() as u64 >= dest_size {
            api::mem_write(emu, dest, b"\0")?;
            return Ok(ERANGE);
        }
        text.push(0);
        api::mem_write(emu, dest, &text)?;
        Ok(0)
    }

    #[apihook("wcscpy_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcscpy_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[dest, dest_size, src] = argv else { unreachable!() };
        if dest == 0 || dest_size == 0 {
            return Ok(EINVAL);
        }
        if src == 0 {
            api::mem_write(emu, dest, b"\0\0")?;
            return Ok(EINVAL);
        }
        let text = api::read_wide_string(emu, src)?;
        ctx.args.at(2).set_display(&text);
        if count_chars(&text) as u64 >= dest_size {
            api::mem_write(emu, dest, b"\0\0")?;
            return Ok(ERANGE);
        }
        api::write_wide_string(emu, &text, dest)?;
        Ok(0)
    }

    /// Copy as strncpy_s and wcsncpy_s do. When the text does not fit, the characters copied so far stay and the first one
    /// is cleared.
    fn copy_n_secure(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, width: usize) -> Result<u32> {
        let &[dest, size, src, count] = argv else { unreachable!() };
        let nul = &[0; 2][..width];
        if dest == 0 || size == 0 {
            return Ok(EINVAL);
        }
        if src == 0 {
            api::mem_write(emu, dest, nul)?;
            return Ok(EINVAL);
        }
        let data = if width == 1 {
            let data = Self::read_cstr(emu, src, 0, 1)?;
            ctx.args.at(2).set_display(decode_ansi(&data));
            data
        } else {
            let text = api::read_wide_string(emu, src)?;
            ctx.args.at(2).set_display(&text);
            encode_utf16(&text)
        };
        let length = (data.len() / width) as u64;
        let n = length.min(count);
        if n < size {
            api::mem_write(emu, dest, &[&data[..n as usize * width], nul].concat())?;
            return Ok(0);
        }
        // The text has at least `size` characters
        let size = size as usize;
        if count == Self::get_max_int(emu) {
            api::mem_write(emu, dest, &[&data[..(size - 1) * width], nul].concat())?;
            return Ok(STRUNCATE);
        }
        api::mem_write(emu, dest, &[nul, &data[width..size * width]].concat())?;
        Ok(ERANGE)
    }

    #[apihook("strncpy_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn strncpy_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::copy_n_secure(emu, argv, ctx, 1)
    }

    #[apihook("wcsncpy_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn wcsncpy_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::copy_n_secure(emu, argv, ctx, 2)
    }

    #[apihook("wcscpy", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcscpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDestination, strSource] = argv else { unreachable!() };
        let text = api::read_wide_string(emu, strSource)?;
        api::write_wide_string(emu, &text, strDestination)?;
        ctx.args.at(1).set_display(text);
        Ok(strDestination)
    }

    #[apihook("strncpy", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strncpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDest, strSource, count] = argv else { unreachable!() };
        if count != 0 {
            let text = Self::read_cstr(emu, strSource, count, 1)?;
            write_filled(emu, strDest, &text, 0, count)?;
            ctx.args.at(1).set_display(decode_ansi(&text));
        }
        Ok(strDest)
    }

    #[apihook("wcsncpy", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcsncpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDest, strSource, count] = argv else { unreachable!() };
        if count != 0 {
            let text = Self::read_cstr(emu, strSource, count, 2)?;
            write_filled(emu, strDest, &text, 0, count.saturating_mul(2))?;
            ctx.args.at(1).set_display(api::decode_string(&text, 2)?);
        }
        Ok(strDest)
    }

    #[apihook("memcpy", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn memcpy(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[dest, src, count] = argv else { unreachable!() };
        let data = emu.mem_read(src, count as usize)?;
        api::mem_write(emu, dest, &data)?;
        Ok(dest)
    }

    /// On a NULL source or a short destination, the destination is zeroed.
    #[apihook("memcpy_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn memcpy_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[dest, destSize, src, count] = argv else { unreachable!() };
        if count == 0 {
            return Ok(0);
        }
        if dest == 0 {
            return Ok(EINVAL);
        }
        if src == 0 || destSize < count {
            write_filled(emu, dest, &[], 0, destSize)?;
            return Ok(if src == 0 { EINVAL } else { ERANGE });
        }
        let data = emu.mem_read(src, count as usize)?;
        api::mem_write(emu, dest, &data)?;
        Ok(0)
    }

    #[apihook("memmove_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn memmove_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[dest, numberOfElements, src, count] = argv else { unreachable!() };
        if count == 0 {
            return Ok(0);
        }
        if dest == 0 || src == 0 {
            return Ok(EINVAL);
        }
        if numberOfElements < count {
            return Ok(ERANGE);
        }
        let data = emu.mem_read(src, count as usize)?;
        api::mem_write(emu, dest, &data)?;
        Ok(0)
    }

    #[apihook("memmove", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn memmove(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::memcpy(emu, argv, ctx)
    }

    #[apihook("memcmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn memcmp(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[buffer1, buffer2, count] = argv else { unreachable!() };
        let data1 = emu.mem_read(buffer1, count as usize)?;
        let data2 = emu.mem_read(buffer2, count as usize)?;
        Ok(data1.cmp(&data2) as i32)
    }

    #[apihook("qsort", argc = 4, conv = arch::CALL_CONV_CDECL)]
    async fn qsort(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<ReturnValue> {
        let &[base, number, width, compare] = &argv[..] else { unreachable!() };
        if number >= 2 && width != 0 {
            Self::sort_elements(co, base, number, width, compare).await?;
        }
        Ok(None)
    }

    /// Merge sort the elements in place, with a guest call to `compare` for each comparison.
    async fn sort_elements(
        co: &mut Coroutine,
        base: u64,
        number: u64,
        width: u64,
        compare: u64,
    ) -> Result<()> {
        const MAX_ELEMENTS: u64 = 1 << 28;
        if number > MAX_ELEMENTS {
            bail!(Value, "MemoryError");
        }
        let mut order: Vec<u64> =
            (0..number).map(|index| base.wrapping_add(index.wrapping_mul(width))).collect();
        let mut run = 1;
        while run < order.len() {
            let mut merged = Vec::with_capacity(order.len());
            for chunk in order.chunks(2 * run) {
                let (mut left, mut right) = chunk.split_at(run.min(chunk.len()));
                while let ([left_first, left_rest @ ..], [right_first, right_rest @ ..]) = (left, right) {
                    let result = co.guest_call(compare, &[*left_first, *right_first]).await as i32;
                    if result > 0 {
                        merged.push(*right_first);
                        right = right_rest;
                    } else {
                        merged.push(*left_first);
                        left = left_rest;
                    }
                }
                merged.extend(left);
                merged.extend(right);
            }
            order = merged;
            run *= 2;
        }
        let mut data = Vec::new();
        for element in order {
            data.extend(co.emu().mem_read(element, width as usize)?);
        }
        api::mem_write(co.emu(), base, &data)
    }

    #[apihook("_except_handler4_common", argc = 6, conv = arch::CALL_CONV_CDECL)]
    async fn _except_handler4_common(
        co: &mut Coroutine,
        argv: Vec<u64>,
        _ctx: ApiContext,
    ) -> Result<HandlerResult> {
        let &[
            CookiePointer,
            _CookieCheckFunction,
            ExceptionRecord,
            EstablisherFrame,
            ContextRecord,
            _DispatcherContext,
        ] = &argv[..]
        else {
            unreachable!()
        };
        seh32::except_handler4_common(co, CookiePointer, ExceptionRecord, EstablisherFrame, ContextRecord)
            .await
    }

    #[apihook("_seh_filter_exe", argc = 2, conv = arch::CALL_CONV_CDECL)]
    async fn _seh_filter_exe(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u32> {
        let &[exceptionNum, _exceptionPtr] = &argv[..] else { unreachable!() };
        let Some((signal, fpe_code)) = get_exception_signal(exceptionNum) else {
            return Ok(windefs::EXCEPTION_CONTINUE_SEARCH as u32);
        };
        let handlers = &mut state(co.emu()).signal_handlers;
        let action = handlers.get(&signal).copied().unwrap_or(SIG_DFL);
        if action == SIG_DFL {
            return Ok(windefs::EXCEPTION_CONTINUE_SEARCH as u32);
        }
        if action != SIG_IGN {
            handlers.insert(signal, SIG_DFL);
            let args = [signal.into(), fpe_code];
            co.guest_call(action, if signal == SIGFPE { &args } else { &args[..1] }).await;
        }
        Ok(windefs::EXCEPTION_CONTINUE_EXECUTION as u32)
    }

    #[apihook("__C_specific_handler", argc = 4, conv = arch::CALL_CONV_CDECL)]
    async fn __C_specific_handler(
        co: &mut Coroutine,
        argv: Vec<u64>,
        _ctx: ApiContext,
    ) -> Result<HandlerResult> {
        exception_apis::c_specific_handler(co, &argv).await
    }

    #[apihook("_except_handler3", argc = 4, conv = arch::CALL_CONV_CDECL)]
    async fn _except_handler3(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<HandlerResult> {
        let &[exception_record, registration, context, _dispatcher] = &argv[..] else { unreachable!() };
        seh32::except_handler3(co, exception_record, registration, context).await
    }

    /// Return 1 in an x86 __finally block that the MSVC language handler runs for an unwind.
    #[apihook("_abnormal_termination", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _abnormal_termination(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        seh32::is_abnormal_termination(emu)
    }

    /// The handler of the registration that the x86 local unwind adds while a __finally block runs. An unwind continues to
    /// the frame of the __finally block, which continues its local unwind.
    #[apihook("_unwind_handler", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _unwind_handler(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ExceptionContinueSearch)
    }

    #[apihook("_seh_filter_dll", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _seh_filter_dll(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        // Only C++ exceptions go on to _seh_filter_exe, and no signal maps to them
        Ok(windefs::EXCEPTION_CONTINUE_SEARCH)
    }

    #[apihook("puts", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn puts(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let text = api::read_string(emu, argv[0])?;
        ctx.args.at(0).set_display(&text);
        Ok(count_chars(&text))
    }

    fn read_onexit_table(emu: &mut WindowsEmulator, table: u64) -> Result<[u64; 3]> {
        let ptr_size = emu.ptr_size as u64;
        Ok([
            emu.read_ptr(table)?,
            emu.read_ptr(table.wrapping_add(ptr_size))?,
            emu.read_ptr(table.wrapping_add(2 * ptr_size))?,
        ])
    }

    fn write_onexit_table(emu: &mut WindowsEmulator, table: u64, values: [u64; 3]) -> Result<()> {
        for (index, value) in values.into_iter().enumerate() {
            api::write_ptr(emu, table.wrapping_add((index * emu.ptr_size) as u64), value)?;
        }
        Ok(())
    }

    #[apihook("_initialize_onexit_table", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _initialize_onexit_table(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[table] = argv else { unreachable!() };
        if table == 0 {
            return Ok(-1);
        }
        if Self::read_onexit_table(emu, table)?[0] == 0 {
            Self::write_onexit_table(emu, table, [0; 3])?;
        }
        Ok(0)
    }

    #[apihook("_register_onexit_function", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _register_onexit_function(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[table, function] = argv else { unreachable!() };
        if table == 0 {
            return Ok(-1);
        }
        let ptr_size = emu.ptr_size as u64;
        let [mut first, mut last, mut end] = Self::read_onexit_table(emu, table)?;
        if first == 0 || first == Self::get_max_int(emu) {
            (first, last, end) = (0, 0, 0);
        }
        if last == end {
            let count = (i128::from(last) - i128::from(first)).div_euclid(ptr_size.into());
            let capacity = u64::try_from(count.saturating_mul(2).max(32)).unwrap_or(u64::MAX);
            let array_size = capacity.saturating_mul(ptr_size);
            let array = emu.heap_alloc(array_size, "HeapAlloc")?;
            if count < 0 {
                bail!(Value, "Array length must be >= 0, not {}", count * i128::from(ptr_size));
            }
            let size = count as u64 * ptr_size;
            if count != 0 {
                let data = emu.mem_read(first, size as usize)?;
                api::mem_write(emu, array, &data)?;
                api::heap_free(emu, first)?;
            }
            (first, last, end) = (array, array + size, array + array_size);
        }
        api::write_ptr(emu, last, function)?;
        Self::write_onexit_table(emu, table, [first, last + ptr_size, end])?;
        Ok(0)
    }

    #[apihook("_execute_onexit_table", argc = 1, conv = arch::CALL_CONV_CDECL)]
    async fn _execute_onexit_table(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<i32> {
        let &[table] = &argv[..] else { unreachable!() };
        if table == 0 {
            return Ok(-1);
        }
        Self::call_onexit_functions(co, table).await
    }

    async fn call_onexit_functions(co: &mut Coroutine, table: u64) -> Result<i32> {
        let emu = co.emu();
        let ptr_size = emu.ptr_size as u64;
        let [mut first, mut last, _] = Self::read_onexit_table(emu, table)?;
        if first == 0 || first == Self::get_max_int(emu) {
            return Ok(0);
        }
        let mut saved = (first, last);
        'functions: loop {
            let function = loop {
                last = match last.checked_sub(ptr_size) {
                    Some(last) if last >= first => last,
                    _ => break 'functions,
                };
                let function = co.emu().read_ptr(last)?;
                if function != 0 {
                    break function;
                }
            };
            api::write_ptr(co.emu(), last, 0)?;
            co.guest_call(function, &[]).await;
            let [new_first, new_last, _] = Self::read_onexit_table(co.emu(), table)?;
            if (new_first, new_last) != saved {
                saved = (new_first, new_last);
                (first, last) = saved;
            }
        }
        api::heap_free(co.emu(), first)?;
        Self::write_onexit_table(co.emu(), table, [0; 3])?;
        Ok(0)
    }

    #[apihook("malloc", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn malloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        emu.heap_alloc(argv[0], "HeapAlloc")
    }

    #[apihook("_malloc_crt", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _malloc_crt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::malloc(emu, argv, ctx)
    }

    #[apihook("_calloc_crt", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _calloc_crt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::calloc(emu, argv, ctx)
    }

    #[apihook("_realloc_crt", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _realloc_crt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::realloc(emu, argv, ctx)
    }

    /// The encoding is the same as in kernel32.EncodePointer, so the values mix.
    #[apihook("_encode_pointer", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _encode_pointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0].wrapping_add(1))
    }

    #[apihook("_decode_pointer", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _decode_pointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0].wrapping_sub(1))
    }

    #[apihook("_encoded_null", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _encoded_null(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::_encode_pointer(emu, &[0], ctx)
    }

    fn duplicate_string(emu: &mut WindowsEmulator, source: u64, width: usize) -> Result<u64> {
        if source == 0 {
            return Ok(0);
        }
        let mut data = Self::read_cstr(emu, source, 0, width)?;
        data.resize(data.len() + width, 0);
        let copy = emu.heap_alloc(data.len() as u64, "HeapAlloc")?;
        api::mem_write(emu, copy, &data)?;
        Ok(copy)
    }

    #[apihook("_strdup", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _strdup(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::duplicate_string(emu, argv[0], 1)
    }

    #[apihook("_wcsdup", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wcsdup(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::duplicate_string(emu, argv[0], 2)
    }

    #[apihook("_mbsdup", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbsdup(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::_strdup(emu, argv, ctx)
    }

    #[apihook("_mbsstr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbsstr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strstr(emu, argv, ctx)
    }

    #[apihook("_mbspbrk", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbspbrk(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strpbrk(emu, argv, ctx)
    }

    #[apihook("_mbschr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbschr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strchr(emu, argv, ctx)
    }

    #[apihook("_mbsrchr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbsrchr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strrchr(emu, argv, ctx)
    }

    #[apihook("_mbscmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbscmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::strcmp(emu, argv, ctx)
    }

    #[apihook("_mbscoll", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbscoll(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::strcmp(emu, argv, ctx)
    }

    #[apihook("_mbsicmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbsicmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::_stricmp(emu, argv, ctx)
    }

    #[apihook("_mbsicoll", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbsicoll(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::_stricmp(emu, argv, ctx)
    }

    #[apihook("_mbsnbcmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _mbsnbcmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::strncmp(emu, argv, ctx)
    }

    #[apihook("_mbsncmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _mbsncmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::strncmp(emu, argv, ctx)
    }

    #[apihook("_mbscpy", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbscpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strcpy(emu, argv, ctx)
    }

    #[apihook("_mbscat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _mbscat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strcat(emu, argv, ctx)
    }

    /// The emulated code page has one byte for each character.
    #[apihook("_mbslen", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbslen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::strlen(emu, argv, ctx)
    }

    /// The emulated code page has one byte for each character.
    #[apihook("_mbsncpy", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _mbsncpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strncpy(emu, argv, ctx)
    }

    #[apihook("_mbsnbcpy", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _mbsnbcpy(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::strncpy(emu, argv, ctx)
    }

    #[apihook("_mbslwr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbslwr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::_strlwr(emu, argv, ctx)
    }

    #[apihook("_ismbcdigit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _ismbcdigit(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        Self::isdigit(emu, argv, ctx)
    }

    #[apihook("_ismbcspace", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _ismbcspace(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        Self::isspace(emu, argv, ctx)
    }

    #[apihook("_mbsupr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbsupr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str] = argv else { unreachable!() };
        if str == 0 {
            return Ok(0);
        }
        let text = Self::read_cstr(emu, str, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        api::mem_write(emu, str, &text.to_ascii_uppercase())?;
        Ok(str)
    }

    #[apihook("_mbsrev", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbsrev(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str] = argv else { unreachable!() };
        let mut text = Self::read_cstr(emu, str, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        text.reverse();
        api::mem_write(emu, str, &text)?;
        Ok(str)
    }

    /// The emulated code page has one byte for each character.
    #[apihook("_mbsinc", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbsinc(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0].wrapping_add(1))
    }

    #[apihook("_mbclen", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mbclen(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("realloc", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn realloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[memblock, size] = argv else { unreachable!() };
        if memblock != 0 && size == 0 {
            api::heap_free(emu, memblock)?;
            return Ok(0);
        }
        let copy = emu.heap_alloc(size, "HeapAlloc")?;
        if copy == 0 {
            return Ok(0);
        }
        if memblock != 0 {
            let old_size = Self::get_block_size(emu, memblock);
            let data = emu.mem_read(memblock, old_size.min(size) as usize)?;
            api::mem_write(emu, copy, &data)?;
            api::heap_free(emu, memblock)?;
        }
        Ok(copy)
    }

    fn get_block_size(emu: &WindowsEmulator, address: u64) -> u64 {
        let size = emu
            .get_heap_allocs()
            .iter()
            .rev()
            .find(|(base, _, _)| *base == address)
            .map(|(_, size, _)| *size);
        size.unwrap_or_else(|| {
            emu.get_address_map(address).map_or(0, |map| {
                let map = map.borrow();
                map.base + map.size - address
            })
        })
    }

    #[apihook("_recalloc", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _recalloc(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[memblock, num, size] = argv else { unreachable!() };
        let Some(total) = num.checked_mul(size).filter(|total| *total <= Self::get_max_int(emu)) else {
            return Ok(0);
        };
        let old = if memblock == 0 { 0 } else { Self::get_block_size(emu, memblock) };
        let copy = Self::realloc(emu, &[memblock, total], ctx)?;
        if copy != 0 && total > old {
            write_filled(emu, copy + old, &[], 0, total - old)?;
        }
        Ok(copy)
    }

    fn find_env(emu: &WindowsEmulator, name: &str) -> Option<String> {
        let name = name.to_lowercase();
        emu.get_env().into_iter().find(|(other, _)| other.to_lowercase() == name).map(|(_, value)| value)
    }

    #[apihook("getenv", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn getenv(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let name = decode_ansi(&Self::read_cstr(emu, argv[0], 0, 1)?);
        ctx.args.at(0).set_display(&name);
        let Some(value) = Self::find_env(emu, &name) else { return Ok(0) };
        let data = encode_ansi(&format!("{value}\0"));
        let copy = emu.heap_alloc(data.len() as u64, "HeapAlloc")?;
        api::mem_write(emu, copy, &data)?;
        Ok(copy)
    }

    fn dupenv(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, width: usize) -> Result<u32> {
        let &[buffer, count, name] = argv else { unreachable!() };
        let key = if name == 0 { String::new() } else { emu.read_mem_string(name, width, 0)? };
        ctx.args.at(2).set_display(&key);
        if buffer == 0 || name == 0 {
            Self::set_errno(emu, EINVAL)?;
            return Ok(EINVAL);
        }
        let value = Self::find_env(emu, &key);
        let mut copy = 0;
        if let Some(value) = &value {
            let data = api::encode_string(&format!("{value}\0"), width)?;
            copy = emu.heap_alloc(data.len() as u64, "HeapAlloc")?;
            api::mem_write(emu, copy, &data)?;
        }
        api::write_ptr(emu, buffer, copy)?;
        if count != 0 {
            api::write_ptr(emu, count, value.map_or(0, |value| count_chars(&value) as u64 + 1))?;
        }
        Ok(0)
    }

    #[apihook("_dupenv_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _dupenv_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::dupenv(emu, argv, ctx, 1)
    }

    #[apihook("_wdupenv_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wdupenv_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::dupenv(emu, argv, ctx, 2)
    }

    #[apihook("memchr", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn memchr(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[buffer, c, count] = argv else { unreachable!() };
        for offset in (0..count).step_by(0x1000) {
            let address = buffer.wrapping_add(offset);
            let data = emu.mem_read(address, (count - offset).min(0x1000) as usize)?;
            if let Some(at) = data.iter().position(|byte| *byte == c as u8) {
                return Ok(address.wrapping_add(at as u64));
            }
        }
        Ok(0)
    }

    #[apihook("strtol", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strtol(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[string, end_ptr, base] = argv else { unreachable!() };
        let (value, used) = parse_c_integer(&Self::read_cstr(emu, string, 0, 1)?, base);
        if end_ptr != 0 {
            api::write_ptr(emu, end_ptr, string.wrapping_add(used as u64))?;
        }
        let value = value.clamp(i32::MIN.into(), i32::MAX.into());
        Ok(value.to_i64().expect("the value fits in 32 bits"))
    }

    /// Negate a negative value as an unsigned 32-bit integer, and saturate a value that does not fit in 32 bits.
    fn saturate_u32(value: &BigInt) -> u32 {
        if value.abs() > u32::MAX.into() { u32::MAX } else { get_low_bits(value) as u32 }
    }

    #[apihook("strtoul", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strtoul(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[strSource, endptr, base] = argv else { unreachable!() };
        let (value, used) = parse_c_integer(&Self::read_cstr(emu, strSource, 0, 1)?, base);
        if endptr != 0 {
            api::write_ptr(emu, endptr, strSource.wrapping_add(used as u64))?;
        }
        Ok(Self::saturate_u32(&value))
    }

    #[apihook("wcstoul", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcstoul(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[strSource, endptr, base] = argv else { unreachable!() };
        let (value, used) = parse_c_integer(&Self::read_number_text(emu, strSource, 2)?, base);
        if endptr != 0 {
            api::write_ptr(emu, endptr, strSource.wrapping_add(used as u64 * 2))?;
        }
        Ok(Self::saturate_u32(&value))
    }

    /// Read the string at `address` for `parse_c_integer`. A wide character outside ASCII becomes "?", which ends the
    /// number.
    fn read_number_text(emu: &mut WindowsEmulator, address: u64, width: usize) -> Result<Vec<u8>> {
        let text = Self::read_cstr(emu, address, 0, width)?;
        if width == 1 {
            return Ok(text);
        }
        let text = api::decode_string(&text, 2)?;
        Ok(text.chars().map(|c| if c.is_ascii() { c as u8 } else { b'?' }).collect())
    }

    fn strtoi64(emu: &mut WindowsEmulator, argv: &[u64], width: usize, is_signed: bool) -> Result<u64> {
        let &[src, endptr, base] = argv else { unreachable!() };
        let (value, used) = parse_c_integer(&Self::read_number_text(emu, src, width)?, base);
        if endptr != 0 {
            api::write_ptr(emu, endptr, src.wrapping_add((used * width) as u64))?;
        }
        let (fits, limit) = if is_signed {
            (value.to_i64().is_some(), if value.is_negative() { i64::MIN as u64 } else { i64::MAX as u64 })
        } else {
            (value.abs().to_u64().is_some(), u64::MAX)
        };
        if !fits {
            Self::set_errno(emu, ERANGE)?;
            return Ok(Self::return_int64(emu, limit));
        }
        Ok(Self::return_int64(emu, get_low_bits(&value)))
    }

    #[apihook("_strtoi64", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _strtoi64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::strtoi64(emu, argv, 1, true)
    }

    #[apihook("_strtoui64", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _strtoui64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::strtoi64(emu, argv, 1, false)
    }

    #[apihook("_wcstoi64", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wcstoi64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::strtoi64(emu, argv, 2, true)
    }

    #[apihook("_wcstoui64", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wcstoui64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::strtoi64(emu, argv, 2, false)
    }

    #[apihook("calloc", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn calloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[number, size] = argv else { unreachable!() };
        let Some(total) = number.checked_mul(size).filter(|total| *total <= Self::get_max_int(emu)) else {
            return Ok(0);
        };
        let chunk = emu.heap_alloc(total, "HeapAlloc")?;
        if chunk != 0 {
            write_filled(emu, chunk, &[], 0, total)?;
        }
        Ok(chunk)
    }

    #[apihook("free", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn free(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        api::heap_free(emu, argv[0])?;
        Ok(())
    }

    #[apihook("_beginthreadex", argc = 6, conv = arch::CALL_CONV_CDECL)]
    fn _beginthreadex(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_security, _stack_size, start_address, arglist, _initflag, thrdaddr] = argv else {
            unreachable!()
        };
        let process = emu.get_current_process();
        let Some((handle, thread)) =
            emu.create_thread(start_address, arglist, process.as_ref(), None, false)?
        else {
            Self::set_errno(emu, EAGAIN)?;
            return Ok(0);
        };
        if thrdaddr != 0 {
            let id = thread.borrow().id;
            api::write_dword(emu, thrdaddr, id)?;
        }
        Ok(handle)
    }

    #[apihook("_beginthread", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _beginthread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[start_address, _stack_size, arglist] = argv else { unreachable!() };
        let process = emu.get_current_process();
        let Some((handle, _)) = emu.create_thread(start_address, arglist, process.as_ref(), None, false)?
        else {
            Self::set_errno(emu, EAGAIN)?;
            return Ok(Self::get_max_int(emu));
        };
        Ok(handle)
    }

    fn end_thread(emu: &mut WindowsEmulator, exit_code: u64) -> Result<()> {
        let Some(thread) = emu.get_current_thread() else {
            bail!(Value, "'NoneType' object has no attribute 'id'")
        };
        thread.borrow_mut().exit_code = Some(exit_code);
        emu.exit_process()
    }

    #[apihook("_endthreadex", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _endthreadex(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Self::end_thread(emu, argv[0])
    }

    #[apihook("_endthread", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _endthread(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Self::end_thread(emu, 0)
    }

    #[apihook("system", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn system(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[command] = argv else { unreachable!() };
        if command == 0 {
            return Ok(1);
        }
        ctx.args.at(0).set_display(api::read_string(emu, command)?);
        Ok(0)
    }

    /// Give a pipe stream for a command that the emulator does not run. Reads are at end of file and writes are discarded.
    fn open_pipe(emu: &mut WindowsEmulator, argv: &[u64], width: usize, ctx: &ApiContext) -> Result<u64> {
        let &[command, mode] = argv else { unreachable!() };
        let mode = if mode == 0 { String::new() } else { emu.read_mem_string(mode, width, 0)? };
        if command == 0 || !mode.starts_with(['r', 'w']) {
            Self::set_errno(emu, EINVAL)?;
            return Ok(0);
        }
        ctx.args.at(0).set_display(emu.read_mem_string(command, width, 0)?);
        ctx.args.at(1).set_display(&mode);
        let fd = Self::new_fd(emu, 0);
        Self::new_stream(emu, fd, None, "api.msvcrt._popen")
    }

    #[apihook("_popen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _popen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::open_pipe(emu, argv, 1, ctx)
    }

    #[apihook("_wpopen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wpopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::open_pipe(emu, argv, 2, ctx)
    }

    #[apihook("_pclose", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _pclose(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let fd = Self::get_stream_fd(emu, argv[0])?;
        if fd.and_then(|fd| state(emu).fds.get(&fd).copied()) != Some(0) {
            Self::set_errno(emu, EINVAL)?;
            return Ok(-1);
        }
        Self::fclose(emu, argv, ctx)
    }

    #[apihook("toupper", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn toupper(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let c = argv[0];
        Ok(if (0x61..=0x7A).contains(&c) { c - 0x20 } else { c })
    }

    #[apihook("strlen", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn strlen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let text = Self::read_cstr(emu, argv[0], 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        Ok(text.len())
    }

    fn get_limited_length(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
    ) -> Result<usize> {
        let &[str, numberOfElements] = argv else { unreachable!() };
        ctx.args.at(0).set_display(emu.read_mem_string(str, width, numberOfElements as usize)?);
        if numberOfElements == 0 {
            return Ok(0);
        }
        Ok(Self::read_cstr(emu, str, numberOfElements, width)?.len() / width)
    }

    #[apihook("strnlen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strnlen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::get_limited_length(emu, argv, ctx, 1)
    }

    fn append_bytes(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        dest: u64,
        src: u64,
        max_chars: Option<u64>,
    ) -> Result<u64> {
        let s1 = Self::read_cstr(emu, dest, 0, 1)?;
        let mut s2 = match max_chars {
            Some(0) => Vec::new(),
            max_chars => Self::read_cstr(emu, src, max_chars.unwrap_or(0), 1)?,
        };
        ctx.args.at(0).set_display(decode_ansi(&s1));
        ctx.args.at(1).set_display(decode_ansi(&s2));
        s2.push(0);
        api::mem_write(emu, dest.wrapping_add(s1.len() as u64), &s2)?;
        Ok(dest)
    }

    #[apihook("strcat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strcat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDestination, strSource] = argv else { unreachable!() };
        Self::append_bytes(emu, ctx, strDestination, strSource, None)
    }

    #[apihook("_strlwr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _strlwr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str] = argv else { unreachable!() };
        if str == 0 {
            return Ok(0);
        }
        let text = Self::read_cstr(emu, str, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        api::mem_write(emu, str, &text.to_ascii_lowercase())?;
        Ok(str)
    }

    #[apihook("_wcslwr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wcslwr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str] = argv else { unreachable!() };
        if str == 0 {
            return Ok(0);
        }
        let data = Self::read_cstr(emu, str, 0, 2)?;
        Self::lower_wide_string(emu, ctx, str, data)?;
        Ok(str)
    }

    #[apihook("_wcslwr_s", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wcslwr_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[str, numberOfElements] = argv else { unreachable!() };
        if str == 0 {
            return Ok(EINVAL);
        }
        let data =
            if numberOfElements == 0 { Vec::new() } else { Self::read_cstr(emu, str, numberOfElements, 2)? };
        if data.len() as u64 / 2 >= numberOfElements {
            api::mem_write(emu, str, b"\0\0")?;
            return Ok(EINVAL);
        }
        Self::lower_wide_string(emu, ctx, str, data)?;
        Ok(0)
    }

    /// Lower the case of a wide string in place, in the C locale, which changes only A to Z.
    fn lower_wide_string(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        address: u64,
        mut data: Vec<u8>,
    ) -> Result<()> {
        ctx.args.at(0).set_display(api::decode_string(&data, 2)?);
        for c in data.chunks_exact_mut(2).filter(|c| c[1] == 0) {
            c[0] = c[0].to_ascii_lowercase();
        }
        api::mem_write(emu, address, &data)
    }

    #[apihook("strncat", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strncat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDest, strSource, count] = argv else { unreachable!() };
        Self::append_bytes(emu, ctx, strDest, strSource, Some(count))
    }

    #[apihook("wcscat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcscat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strDestination, strSource] = argv else { unreachable!() };
        let s1 = api::read_wide_string(emu, strDestination)?;
        let s2 = api::read_wide_string(emu, strSource)?;
        ctx.args.at(0).set_display(&s1);
        ctx.args.at(1).set_display(&s2);
        api::mem_write(emu, strDestination, &encode_utf16(&format!("{s1}{s2}\0")))?;
        Ok(strDestination)
    }

    #[apihook("strcat_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strcat_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[strDestination, numberOfElements, strSource] = argv else { unreachable!() };
        if strDestination == 0 || numberOfElements == 0 {
            return Ok(EINVAL);
        }
        if strSource == 0 {
            api::mem_write(emu, strDestination, b"\0")?;
            return Ok(EINVAL);
        }
        let s1 = Self::read_cstr(emu, strDestination, 0, 1)?;
        let s2 = Self::read_cstr(emu, strSource, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&s1));
        ctx.args.at(2).set_display(decode_ansi(&s2));
        if (s1.len() + s2.len()) as u64 >= numberOfElements {
            api::mem_write(emu, strDestination, b"\0")?;
            return Ok(ERANGE);
        }
        api::mem_write(emu, strDestination, &[&s1[..], &s2, b"\0"].concat())?;
        Ok(0)
    }

    #[apihook("wcscat_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcscat_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[strDestination, numberOfElements, strSource] = argv else { unreachable!() };
        if strDestination == 0 || numberOfElements == 0 {
            return Ok(EINVAL);
        }
        if strSource == 0 {
            api::mem_write(emu, strDestination, b"\0\0")?;
            return Ok(EINVAL);
        }
        let s1 = api::read_wide_string(emu, strDestination)?;
        let s2 = api::read_wide_string(emu, strSource)?;
        ctx.args.at(0).set_display(&s1);
        ctx.args.at(2).set_display(&s2);
        if (count_chars(&s1) + count_chars(&s2)) as u64 >= numberOfElements {
            api::mem_write(emu, strDestination, b"\0\0")?;
            return Ok(ERANGE);
        }
        api::write_wide_string(emu, &(s1 + &s2), strDestination)?;
        Ok(0)
    }

    #[apihook("wcslen", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn wcslen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let text = api::read_wide_string(emu, argv[0])?;
        ctx.args.at(0).set_display(&text);
        Ok(count_chars(&text))
    }

    #[apihook("wcsnlen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcsnlen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::get_limited_length(emu, argv, ctx, 2)
    }

    #[apihook("_lock", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _lock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_unlock", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _unlock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_lock_file", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _lock_file(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_unlock_file", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _unlock_file(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_ltoa", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _ltoa(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[value, buffer, radix] = argv else { unreachable!() };
        api::write_string(emu, &Self::format_int32(value, radix), buffer)?;
        Ok(buffer)
    }

    #[apihook("__dllonexit", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn __dllonexit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0])
    }

    #[apihook("strncmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn strncmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2, count] = argv else { unreachable!() };
        if count == 0 {
            return Ok(0);
        }
        let s1 = Self::read_cstr(emu, string1, count, 1)?;
        let s2 = Self::read_cstr(emu, string2, count, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&s1));
        ctx.args.at(1).set_display(decode_ansi(&s2));
        Ok(s1.cmp(&s2) as i32)
    }

    #[apihook("wcsncmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcsncmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2, count] = argv else { unreachable!() };
        if count == 0 {
            return Ok(0);
        }
        let s1 = emu.read_mem_string(string1, 2, count as usize)?;
        let s2 = emu.read_mem_string(string2, 2, count as usize)?;
        ctx.args.at(0).set_display(&s1);
        ctx.args.at(1).set_display(&s2);
        Ok(s1.cmp(&s2) as i32)
    }

    #[apihook("strcmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strcmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2] = argv else { unreachable!() };
        let s1 = Self::read_cstr(emu, string1, 0, 1)?;
        let s2 = Self::read_cstr(emu, string2, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&s1));
        ctx.args.at(1).set_display(decode_ansi(&s2));
        Ok(s1.cmp(&s2) as i32)
    }

    #[apihook("strrchr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strrchr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str, c] = argv else { unreachable!() };
        let text = Self::read_cstr(emu, str, 0, 1)?;
        // The terminator is part of the string, so a NUL finds it
        let offset =
            if c as u8 == 0 { Some(text.len()) } else { text.iter().rposition(|byte| *byte == c as u8) };
        ctx.args.at(0).set_display(decode_ansi(&text));
        ctx.args.at(1).set_display(decode_ansi(&[c as u8]));
        Ok(offset.map_or(0, |offset| str.wrapping_add(offset as u64)))
    }

    fn find_wide_char(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        is_last: bool,
    ) -> Result<u64> {
        let &[str, c] = argv else { unreachable!() };
        let text = api::read_wide_string(emu, str)?;
        ctx.args.at(0).set_display(&text);
        let mut chars: Vec<char> = text.chars().collect();
        chars.push('\0');
        let is_match = |other: &char| u32::from(*other) == c as u32 & 0xFFFF;
        let offset = if is_last { chars.iter().rposition(is_match) } else { chars.iter().position(is_match) };
        Ok(offset.map_or(0, |offset| str.wrapping_add(2 * offset as u64)))
    }

    #[apihook("wcsrchr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcsrchr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::find_wide_char(emu, argv, ctx, true)
    }

    #[apihook("wcschr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcschr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::find_wide_char(emu, argv, ctx, false)
    }

    /// Pop ST(0), truncate it toward zero, and return it in EDX:EAX.
    ///
    /// NaN, infinity and values outside the int64 range give 0x8000000000000000, as FISTP does.
    fn pop_st0_as_int64(emu: &mut WindowsEmulator) -> u64 {
        let x = f64::from_bits(emu.pop_fpu_double());
        let limit = -(i64::MIN as f64);
        let value = if (-limit..limit).contains(&x) { x as i64 } else { i64::MIN };
        Self::return_int64(emu, value as u64)
    }

    /// The x86 compiler helper takes its operand in ST(0).
    #[apihook("_ftol", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _ftol(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::pop_st0_as_int64(emu))
    }

    /// The x86 compiler helper takes its operand in ST(0).
    #[apihook("_ftol2", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _ftol2(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::pop_st0_as_int64(emu))
    }

    /// The x86 compiler helper takes its operand in ST(0).
    #[apihook("_ftol2_sse", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _ftol2_sse(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::pop_st0_as_int64(emu))
    }

    /// The x86 compiler helper takes its operand in ST(0).
    #[apihook("_ftol2_sse_excpt", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _ftol2_sse_excpt(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::pop_st0_as_int64(emu))
    }

    #[apihook("_adjust_fdiv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _adjust_fdiv(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("tolower", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn tolower(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let c = argv[0];
        Ok(if (0x41..=0x5A).contains(&c) { c + 0x20 } else { c })
    }

    #[apihook("towlower", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn towlower(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let c = argv[0] & 0xFFFF;
        Ok(if (0x41..=0x5A).contains(&c) { c + 0x20 } else { c })
    }

    #[apihook("towupper", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn towupper(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let c = argv[0] & 0xFFFF;
        Ok(if (0x61..=0x7A).contains(&c) { c - 0x20 } else { c })
    }

    #[apihook("isdigit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isdigit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok((0x30..=0x39).contains(&argv[0]))
    }

    #[apihook("isspace", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isspace(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(u8::try_from(argv[0]).is_ok_and(|c| SCANF_SPACE.contains(&c)))
    }

    #[apihook("iswspace", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswspace(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let Ok(c) = u8::try_from(argv[0] as u16) else {
            bail!(Value, "byte must be in range(0, 256)");
        };
        Ok(if c.is_ascii() { SCANF_SPACE.contains(&c) } else { char::from(c).is_whitespace() })
    }

    #[apihook("iswalpha", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswalpha(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(is_in_class(&WIDE_ALPHA, argv[0]))
    }

    fn get_ctype(c: u64, mask: u16) -> u16 {
        u8::try_from(c as u32).map_or(0, |c| get_c_locale_ctype(c) & mask)
    }

    #[apihook("_isctype", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _isctype(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        let &[c, desc] = argv else { unreachable!() };
        Ok(Self::get_ctype(c, desc as u16))
    }

    #[apihook("isalnum", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isalnum(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], ALPHA | DIGIT))
    }

    #[apihook("isalpha", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isalpha(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], ALPHA))
    }

    #[apihook("isupper", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isupper(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], UPPER))
    }

    #[apihook("islower", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn islower(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], LOWER))
    }

    #[apihook("isxdigit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isxdigit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], HEX))
    }

    #[apihook("ispunct", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn ispunct(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], PUNCT))
    }

    #[apihook("isprint", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isprint(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], BLANK | PUNCT | ALPHA | DIGIT))
    }

    #[apihook("iscntrl", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iscntrl(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], CONTROL))
    }

    #[apihook("isgraph", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn isgraph(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0], PUNCT | ALPHA | DIGIT))
    }

    #[apihook("iswalnum", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswalnum(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(is_in_class(&WIDE_ALNUM, argv[0]))
    }

    #[apihook("iswdigit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswdigit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(is_in_class(&WIDE_DIGIT, argv[0]))
    }

    #[apihook("iswupper", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswupper(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(is_in_class(&WIDE_UPPER, argv[0]))
    }

    #[apihook("iswlower", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswlower(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(is_in_class(&WIDE_LOWER, argv[0]))
    }

    #[apihook("iswxdigit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn iswxdigit(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        Ok(Self::get_ctype(argv[0] & 0xFFFF, HEX))
    }

    /// Get the C locale _pctype table, which has an EOF entry before index 0.
    fn get_pctype_table(emu: &mut WindowsEmulator) -> Result<u64> {
        if let Some(table) = state(emu).pctype_table {
            return Ok(table);
        }
        let table = emu.mem_alloc(2 * 257, "api.msvcrt._pctype")? + 2;
        let data: Vec<u8> = (0..=255).flat_map(|c| get_c_locale_ctype(c).to_le_bytes()).collect();
        api::mem_write(emu, table - 2, &[&[0; 2], &data[..]].concat())?;
        state(emu).pctype_table = Some(table);
        Ok(table)
    }

    /// Writable global, shared with __p__pctype.
    #[impdata("_pctype")]
    fn _pctype(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        let table = Self::get_pctype_table(emu)?;
        api::write_ptr(emu, ptr, table)?;
        Ok(ptr)
    }

    #[apihook("__pctype_func", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __pctype_func(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_pctype_table(emu)
    }

    #[apihook("__p__pctype", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p__pctype(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "_pctype")
    }

    /// Writable global. The C locale has single-byte characters.
    #[impdata("__mb_cur_max")]
    fn __mb_cur_max(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        api::write_dword(emu, ptr, 1)?;
        Ok(ptr)
    }

    #[apihook("__p___mb_cur_max", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __p___mb_cur_max(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_proc(emu, "__mb_cur_max")
    }

    #[apihook("_isatty", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _isatty(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // Standard streams are files, as kernel32.GetFileType reports
        Ok(0)
    }

    #[apihook("_fileno", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _fileno(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let Some(fd) = Self::get_stream_fd(emu, argv[0])? else {
            Self::set_errno(emu, EINVAL)?;
            return Ok(-1);
        };
        Ok(fd as i64)
    }

    #[apihook("_setmode", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _setmode(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[fd, _mode] = argv else { unreachable!() };
        if is_standard_fd(fd) {
            return Ok(O_TEXT.into());
        }
        Self::set_errno(emu, EBADF)?;
        Ok(-1)
    }

    #[apihook("_read", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _read(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[fd, buffer, buffer_size] = argv else { unreachable!() };
        let size = buffer_size & 0xFFFF_FFFF;
        let Some(file) = Self::get_fd_file(emu, fd) else {
            if fd == STDIN {
                return Ok(0);
            }
            Self::set_errno(emu, EBADF)?;
            return Ok(-1);
        };
        if size == 0 {
            return Ok(0);
        }
        let data = FileManager::read_file(emu, &file, size as i64, buffer)?;
        if !data.is_empty() {
            api::mem_write(emu, buffer, &data)?;
        }
        Ok(data.len() as i64)
    }

    #[apihook("_write", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _write(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[fd, buffer, count] = argv else { unreachable!() };
        let count = count & 0xFFFF_FFFF;
        let data = if count == 0 { Vec::new() } else { emu.mem_read(buffer, count as usize)? };
        let Some(file) = Self::get_fd_file(emu, fd) else {
            if matches!(fd, STDOUT | STDERR) {
                ctx.args.at(1).set_display(decode_ansi(&data));
                return Ok(count as i64);
            }
            Self::set_errno(emu, EBADF)?;
            return Ok(-1);
        };
        FileManager::write_file(emu, &file, &data, buffer, false)?;
        Ok(count as i64)
    }

    #[apihook("_open", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _open(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::open_fd(emu, argv, 1, ctx)
    }

    #[apihook("_wopen", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::open_fd(emu, argv, 2, ctx)
    }

    /// Open a file as _open does, and return a new descriptor, or -1 with errno set.
    fn open_fd(emu: &mut WindowsEmulator, argv: &[u64], width: usize, ctx: &ApiContext) -> Result<i64> {
        let &[filename, oflag, _] = argv else { unreachable!() };
        if filename == 0 {
            Self::set_errno(emu, EINVAL)?;
            return Ok(-1);
        }
        let path = emu.read_mem_string(filename, width, 0)?;
        ctx.args.at(0).set_display(&path);

        let has = |flag: u64| oflag & flag != 0;
        let exists = emu.does_file_exist(&path);
        if exists && has(O_CREAT) && has(O_EXCL) {
            Self::set_errno(emu, EEXIST)?;
            return Ok(-1);
        }
        let is_new = has(O_CREAT) && (!exists || has(O_TRUNC));
        let options = OpenOptions { create: is_new, truncate: is_new, ..Default::default() };
        let Some(handle) = emu.file_open(&path, options)? else {
            Self::set_errno(emu, ENOENT)?;
            return Ok(-1);
        };

        let Some(file) = FileManager::get_file_from_handle(emu, handle) else {
            bail!(Value, "'NoneType' object has no attribute 'append'");
        };
        if has(O_TRUNC) && file.borrow_mut().get_size()? != 0 {
            file.borrow_mut().remove_data()?;
        }
        file.borrow_mut().append = has(O_APPEND);
        Ok(Self::new_fd(emu, handle) as i64)
    }

    #[apihook("_close", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _close(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[fd] = argv else { unreachable!() };
        if state(emu).fds.remove(&fd).is_none() && !is_standard_fd(fd) {
            Self::set_errno(emu, EBADF)?;
            return Ok(-1);
        }
        Ok(0)
    }

    #[apihook("_lseek", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _lseek(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[fd, offset, origin] = argv else { unreachable!() };
        Self::seek_fd(emu, fd, (offset as i32).into(), origin)
    }

    /// The offset takes two stack slots on x86 and one register on x64.
    #[apihook("_lseeki64", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _lseeki64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let (offset, origin) =
            if emu.ptr_size == 4 { (argv[2] << 32 | argv[1], argv[3]) } else { (argv[1], argv[2]) };
        let position = Self::seek_fd(emu, argv[0], offset as i64, origin)?;
        Ok(Self::return_int64(emu, position as u64))
    }

    /// Get the file position for an offset, or `None` if it is negative or the origin is not valid.
    fn get_position(file: &Shared<File>, offset: i64, origin: u64) -> Result<Option<i64>> {
        let base = match u32::try_from(origin) {
            Ok(SEEK_SET) => 0,
            Ok(SEEK_CUR) => file.borrow().tell(),
            Ok(SEEK_END) => file.borrow_mut().get_size()?,
            _ => return Ok(None),
        };
        let position = i128::from(base) + i128::from(offset);
        if position > i64::MAX.into() {
            bail!(Value, "Python int too large to convert to C ssize_t");
        }
        Ok(Some(position as i64).filter(|position| *position >= 0))
    }

    /// Move the file pointer of `fd`. Return the new position, or -1 with errno set.
    fn seek_fd(emu: &mut WindowsEmulator, fd: u64, offset: i64, origin: u64) -> Result<i64> {
        let Some(file) = Self::get_fd_file(emu, fd) else {
            Self::set_errno(emu, EBADF)?;
            return Ok(-1);
        };
        let Some(position) = Self::get_position(&file, offset, origin)? else {
            Self::set_errno(emu, EINVAL)?;
            return Ok(-1);
        };
        file.borrow_mut().seek(position, SEEK_SET)?;
        Ok(position)
    }

    #[apihook("_fdopen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _fdopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[fd, mode] = argv else { unreachable!() };
        if mode == 0 {
            Self::set_errno(emu, EINVAL)?;
            return Ok(0);
        }
        ctx.args.at(1).set_display(api::read_string(emu, mode)?);
        let handle = state(emu).fds.get(&fd).copied();
        if handle.is_none() && !is_standard_fd(fd) {
            Self::set_errno(emu, EBADF)?;
            return Ok(0);
        }
        Self::new_stream(emu, fd, handle, "api.msvcrt._fdopen")
    }

    /// Return the addresses of the _base, _ptr and _cnt fields of a UCRT FILE.
    #[apihook("_get_stream_buffer_pointers", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _get_stream_buffer_pointers(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[stream, base, ptr, count] = argv else { unreachable!() };
        if stream == 0 {
            Self::set_errno(emu, EINVAL)?;
            return Ok(EINVAL);
        }
        let ptr_size = emu.ptr_size as u64;
        for (out, offset) in [(base, ptr_size), (ptr, 0), (count, 2 * ptr_size)] {
            if out != 0 {
                api::write_ptr(emu, out, stream.wrapping_add(offset))?;
            }
        }
        Ok(0)
    }

    /// Get the size of a FILE and the offset of its _file field. A FILE is 0x20 bytes on x86 and 0x30 bytes on x64, and
    /// _file is its fifth field.
    fn get_file_layout(emu: &WindowsEmulator) -> (u64, u64) {
        if emu.ptr_size == 8 { (0x30, 0x1C) } else { (0x20, 0x10) }
    }

    /// Give `handle` the lowest free descriptor above the standard ones.
    fn new_fd(emu: &mut WindowsEmulator, handle: u64) -> u64 {
        let fds = &mut state(emu).fds;
        let fd = (3..).find(|fd| !fds.contains_key(fd)).expect("a descriptor is free");
        fds.insert(fd, handle);
        fd
    }

    /// Allocate a FILE for descriptor `fd` and a file handle.
    fn new_stream(emu: &mut WindowsEmulator, fd: u64, handle: Option<u64>, tag: &str) -> Result<u64> {
        let (size, file_offset) = Self::get_file_layout(emu);
        let stream = emu.mem_alloc(size, tag)?;
        api::write_dword(emu, stream + file_offset, fd as u32)?;
        state(emu).crt_streams.insert(stream);
        if let Some(handle) = handle {
            state(emu).file_streams.insert(stream, handle);
        }
        Ok(stream)
    }

    /// Get the descriptor of a FILE that the runtime made, or `None` for another pointer.
    fn get_stream_fd(emu: &mut WindowsEmulator, stream: u64) -> Result<Option<u64>> {
        let (size, file_offset) = Self::get_file_layout(emu);
        let index = state(emu).iob.and_then(|iob| stream.checked_sub(iob));
        let is_in_iob = index.is_some_and(|offset| offset < 3 * size && offset % size == 0);
        if !is_in_iob && !state(emu).crt_streams.contains(&stream) {
            return Ok(None);
        }
        Ok(Some(emu.read_u32(stream + file_offset)? as i32 as u64))
    }

    fn get_fd_file(emu: &mut WindowsEmulator, fd: u64) -> Option<Shared<File>> {
        let handle = state(emu).fds.get(&fd).copied()?;
        FileManager::get_file_from_handle(emu, handle)
    }

    #[apihook("_Mtx_init_in_situ", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _Mtx_init_in_situ(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_Mtx_destroy_in_situ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Mtx_destroy_in_situ(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_Mtx_lock", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Mtx_lock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Mtx_trylock", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Mtx_trylock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Mtx_unlock", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Mtx_unlock(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Cnd_init_in_situ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_init_in_situ(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_Cnd_destroy_in_situ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_destroy_in_situ(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_Cnd_init", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_init(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pcond] = argv else { unreachable!() };
        let cond = emu.heap_alloc(CND_SIZE, "HeapAlloc")?;
        api::mem_write(emu, cond, &[0; CND_SIZE as usize])?;
        api::write_ptr(emu, pcond, cond)?;
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Cnd_destroy", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_destroy(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[cond] = argv else { unreachable!() };
        if cond != 0 {
            api::heap_free(emu, cond)?;
        }
        Ok(())
    }

    #[apihook("_Cnd_signal", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_signal(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Cnd_broadcast", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_broadcast(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("_Cnd_wait", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_wait(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    /// Threads run one after another, so the wait times out only when no queued run is left that could signal the condition.
    #[apihook("_Cnd_timedwait", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _Cnd_timedwait(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_cond, _mtx, target] = argv else { unreachable!() };
        if !emu.run_queue.is_empty() {
            return Ok(THRD_SUCCESS);
        }
        let target_data = emu.mem_read_array::<12>(target)?;
        let (seconds, nanoseconds) = target_data.split_at(8);
        let seconds = i64::from_le_bytes(seconds.try_into().expect("the field has 8 bytes"));
        let nanoseconds = i32::from_le_bytes(nanoseconds.try_into().expect("the field has 4 bytes"));
        let now = Self::get_clock_ticks(emu)?;
        let remaining =
            i128::from(seconds) * 10_000_000 + i128::from(nanoseconds.div_euclid(100)) - i128::from(now);
        if remaining > 0 {
            let Ok(milliseconds) = u64::try_from((remaining + 9999) / 10_000) else {
                bail!(Value, "int too big to convert");
            };
            kernel32::advance_clock(emu, milliseconds)?;
        }
        Ok(THRD_TIMEDOUT)
    }

    #[apihook("_Thrd_id", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _Thrd_id(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let Some(thread) = emu.get_current_thread() else {
            bail!(Value, "'NoneType' object has no attribute 'id'")
        };
        let id = thread.borrow().id;
        Ok(id)
    }

    /// The emulator does not close the thread handle. On x86, the _Thrd_t struct uses two stack slots, and the call shows
    /// only the first.
    #[apihook("_Thrd_detach", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _Thrd_detach(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(THRD_SUCCESS)
    }

    #[apihook("__telemetry_main_invoke_trigger", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __telemetry_main_invoke_trigger(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("__telemetry_main_return_trigger", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __telemetry_main_return_trigger(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("setvbuf", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn setvbuf(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[stream, _buffer, mode, _size] = argv else { unreachable!() };
        const IOFBF: u64 = 0;
        const IONBF: u64 = 4;
        const IOLBF: u64 = 0x40;
        Ok(if stream != 0 && matches!(mode, IOFBF | IONBF | IOLBF) { 0 } else { -1 })
    }

    #[apihook("_getpid", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _getpid(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let Some(process) = emu.get_current_process() else {
            bail!(Value, "'NoneType' object has no attribute 'id'");
        };
        let id = process.borrow().id;
        Ok(id)
    }

    #[apihook("setbuf", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn setbuf(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("sscanf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn sscanf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 2)?;
        let text = Self::read_cstr(emu, args[0], 0, 1)?;
        let format = Self::read_cstr(emu, args[1], 0, 1)?;
        let (values, rv) = scan_c_format(&text, &format, emu.ptr_size)?;
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 2 + values.len())?;
        for (dest, data) in args[2..].iter().zip(&values) {
            api::mem_write(emu, *dest, data)?;
        }
        ctx.args.clear();
        ctx.args.append(&decode_ansi(&text));
        ctx.args.append(&decode_ansi(&format));
        Ok(rv)
    }

    /// The 64-bit options argument takes two slots on x86. With the secure option, as in sscanf_s, each %c, %s and %[
    /// conversion has a buffer size after its pointer, and a value that does not fit leaves an empty buffer and ends the
    /// scan.
    #[apihook("__stdio_common_vsscanf", argc = 7, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vsscanf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let is_secure = argv[0] & CRT_INTERNAL_SCANF_SECURECRT != 0;
        let first = if emu.is_x64() { 1 } else { 2 };
        let &[buffer, count, format, _, va_list, ..] = &argv[first..] else { unreachable!() };
        let text = if count == 0 { Vec::new() } else { Self::read_cstr(emu, buffer, count, 1)? };
        let format = Self::read_cstr(emu, format, 0, 1)?;
        ctx.args.at(first).set_display(decode_ansi(&text));
        ctx.args.at(first + 2).set_display(decode_ansi(&format));

        let (values, rv) = scan_c_format(&text, &format, emu.ptr_size)?;
        let conversions = SCANF_SPEC
            .captures_iter(&format)
            .filter(|spec| spec[1].is_empty() && &spec[4] != b"%")
            .map(|spec| spec.get(4).map_or(0, |conversion| conversion.as_bytes()[0]));
        let ptr_size = emu.ptr_size as u64;
        let mut slot = va_list;
        let mut assigned = 0;
        for (conversion, data) in conversions.zip(&values) {
            let dest = emu.read_ptr(slot)?;
            slot = slot.wrapping_add(ptr_size);
            if is_secure && matches!(conversion, b'c' | b's' | b'[') {
                let size = emu.read_ptr(slot)? & 0xFFFF_FFFF;
                slot = slot.wrapping_add(ptr_size);
                if data.len() as u64 > size {
                    if size != 0 {
                        api::mem_write(emu, dest, b"\0")?;
                    }
                    return Ok(assigned);
                }
            }
            api::mem_write(emu, dest, data)?;
            assigned += i32::from(conversion != b'n');
        }
        Ok(rv)
    }

    #[apihook("strchr", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn strchr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str, c] = argv else { unreachable!() };
        let mut text = Self::read_cstr(emu, str, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&text));
        ctx.args.at(1).set_display(decode_ansi(&[c as u8]));
        // The terminator is part of the string, so a NUL finds it
        text.push(0);
        let offset = text.iter().position(|byte| *byte == c as u8);
        Ok(offset.map_or(0, |offset| str.wrapping_add(offset as u64)))
    }

    #[apihook("_set_invalid_parameter_handler", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _set_invalid_parameter_handler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Ok(std::mem::replace(&mut state(emu).invalid_parameter_handler, argv[0]))
    }

    #[apihook("_get_invalid_parameter_handler", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_invalid_parameter_handler(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Ok(state(emu).invalid_parameter_handler)
    }

    #[apihook("_set_thread_local_invalid_parameter_handler", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _set_thread_local_invalid_parameter_handler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let thread = Self::_Thrd_id(emu, &[], ctx)?.into();
        Ok(state(emu).thread_invalid_parameter_handlers.insert(thread, argv[0]).unwrap_or(0))
    }

    #[apihook("_get_thread_local_invalid_parameter_handler", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _get_thread_local_invalid_parameter_handler(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let thread = Self::_Thrd_id(emu, &[], ctx)?.into();
        Ok(state(emu).thread_invalid_parameter_handlers.get(&thread).copied().unwrap_or(0))
    }

    /// Call the thread or global invalid parameter handler. Without a handler, return to the caller, which then fails with
    /// EINVAL.
    #[apihook("_invalid_parameter_noinfo", argc = 0, conv = arch::CALL_CONV_CDECL)]
    async fn _invalid_parameter_noinfo(co: &mut Coroutine, _argv: Vec<u64>, ctx: ApiContext) -> Result<()> {
        let mut handler = Self::_get_thread_local_invalid_parameter_handler(co.emu(), &[], &ctx)?;
        if handler == 0 {
            handler = state(co.emu()).invalid_parameter_handler;
        }
        if handler != 0 {
            co.guest_call(handler, &[0; 5]).await;
        }
        Ok(())
    }

    #[apihook("_invalid_parameter_noinfo_noreturn", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _invalid_parameter_noinfo_noreturn(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_invoke_watson", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _invoke_watson(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("__vcrt_InitializeCriticalSectionEx", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn __vcrt_InitializeCriticalSectionEx(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[critical_section, _spin_count, _flags] = argv else { unreachable!() };
        let size = if emu.ptr_size == 8 { 40 } else { 24 };
        api::mem_write(emu, critical_section, &[0; 40][..size])?;
        Ok(1)
    }

    #[apihook("__std_exception_copy", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn __std_exception_copy(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[src, dst] = argv else { unreachable!() };
        let ptr_size = emu.ptr_size as u64;
        let mut what = emu.read_ptr(src)?;
        let is_owned = emu.mem_read(src.wrapping_add(ptr_size), 1)? != [0] && what != 0;
        if is_owned {
            what = Self::duplicate_string(emu, what, 1)?;
        }
        api::write_ptr(emu, dst, what)?;
        api::mem_write(emu, dst.wrapping_add(ptr_size), &[is_owned.into()])
    }

    #[apihook("__std_exception_destroy", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __std_exception_destroy(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[data] = argv else { unreachable!() };
        let ptr_size = emu.ptr_size as u64;
        if emu.mem_read(data.wrapping_add(ptr_size), 1)? != [0] {
            let what = emu.read_ptr(data)?;
            api::heap_free(emu, what)?;
        }
        api::write_ptr(emu, data, 0)?;
        api::mem_write(emu, data.wrapping_add(ptr_size), b"\0")
    }

    #[apihook("__std_type_info_destroy_list", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __std_type_info_destroy_list(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("__CxxFrameHandler", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn __CxxFrameHandler(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ExceptionContinueSearch)
    }

    #[apihook("__CxxFrameHandler2", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn __CxxFrameHandler2(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::__CxxFrameHandler(emu, argv, ctx)
    }

    #[apihook("__CxxFrameHandler3", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn __CxxFrameHandler3(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::__CxxFrameHandler(emu, argv, ctx)
    }

    #[apihook("__CxxFrameHandler4", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn __CxxFrameHandler4(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::__CxxFrameHandler(emu, argv, ctx)
    }

    #[apihook("vsprintf", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn vsprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[buffer, format, argptr] = argv else { unreachable!() };
        let format = emu.read_mem_string(format, 1, 0)?;
        let count = api::get_va_arg_count(emu, &format);
        let args = api::va_args(emu, argptr, count)?;
        let text = api::do_str_format(emu, &format, &args, false)?;
        api::mem_write(emu, buffer, &encode_ansi(&format!("{text}\0")))?;
        ctx.args.at(0).set_display(&text);
        ctx.args.at(1).set_display(format);
        Ok(count_chars(&text))
    }

    #[apihook("_vsnprintf", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _vsnprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[buffer, count, format, argptr] = argv else { unreachable!() };
        let format = emu.read_mem_string(format, 1, 0)?;
        let arg_count = api::get_va_arg_count(emu, &format);
        let args = api::va_args(emu, argptr, arg_count)?;
        let text = api::do_str_format(emu, &format, &args, false)?;
        let length = count_chars(&text) as u64;
        let part = get_prefix(&text, count);
        let mut out = encode_ansi(part);
        if length < count {
            out.push(0);
        }
        api::mem_write(emu, buffer, &out)?;
        ctx.args.at(0).set_display(part);
        ctx.args.at(2).set_display(format);
        Ok(if length <= count { length as i64 } else { -1 })
    }

    /// Format into a buffer for __stdio_common_vsprintf and __stdio_common_vswprintf. The 64-bit options take two slots on
    /// x86.
    fn stdio_common_format(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
    ) -> Result<i64> {
        let options = argv[0];
        let first = if emu.is_x64() { 1 } else { 2 };
        let &[buffer, size, format, _, va_list, ..] = &argv[first..] else { unreachable!() };
        let text = Self::format_va_list(emu, format, va_list, width)?;
        ctx.args.at(first + 2).set_display(emu.read_mem_string(format, width, 0)?);

        let length = count_chars(&text) as u64;
        if buffer == 0 && size == 0 {
            return Ok(length as i64);
        }
        let terminated = || format!("{}\0", get_prefix(&text, size.saturating_sub(1)));
        let (out, fits) = if options & CRT_INTERNAL_PRINTF_STANDARD_SNPRINTF_BEHAVIOR != 0 {
            (terminated(), true)
        } else if options & CRT_INTERNAL_PRINTF_LEGACY_VSPRINTF_NULL_TERMINATION != 0 {
            let out = if length >= size { get_prefix(&text, size).to_owned() } else { format!("{text}\0") };
            (out, length <= size)
        } else {
            (terminated(), length < size)
        };
        if size != 0 {
            api::mem_write(emu, buffer, &api::encode_string(&out, width)?)?;
            ctx.args.at(first).set_display(out.trim_end_matches('\0'));
        }
        Ok(if fits { length as i64 } else { -1 })
    }

    /// Format into a buffer for the _s functions of the __stdio_common_v*printf* family. The 64-bit options take two slots
    /// on x86. The n variants also limit the text to a count of characters.
    fn stdio_common_format_s(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
        has_max_count: bool,
    ) -> Result<i64> {
        let first = if emu.is_x64() { 1 } else { 2 };
        let (buffer, size) = (argv[first], argv[first + 1]);
        let max_count = has_max_count.then(|| argv[first + 2]);
        let format_index = first + 2 + usize::from(has_max_count);
        let (format, va_list) = (argv[format_index], argv[format_index + 2]);
        let text = Self::format_va_list(emu, format, va_list, width)?;
        ctx.args.at(format_index).set_display(emu.read_mem_string(format, width, 0)?);
        Self::write_secure_format(emu, [buffer, size], max_count, &text, width, &ctx.args.at(first))
    }

    /// Write formatted text like the _s printf functions: empty the buffer when the text does not fit, limit the text to
    /// `count` characters, and truncate to the buffer when `count` is _TRUNCATE.
    fn write_secure_format(
        emu: &mut WindowsEmulator,
        [buffer, size]: [u64; 2],
        count: Option<u64>,
        text: &str,
        width: usize,
        arg: &HandlerArg<'_>,
    ) -> Result<i64> {
        if buffer == 0 || size == 0 {
            return Ok(-1);
        }
        let can_truncate = count == Some(Self::get_max_int(emu));
        let part = count.filter(|_| !can_truncate).map_or(text, |count| get_prefix(text, count));
        let (out, result) = if (count_chars(part) as u64) < size {
            (part, if part == text { count_chars(text) as i64 } else { -1 })
        } else if can_truncate {
            (get_prefix(part, size - 1), -1)
        } else {
            ("", -1)
        };
        api::mem_write(emu, buffer, &api::encode_string(&format!("{out}\0"), width)?)?;
        arg.set_display(out);
        Ok(result)
    }

    #[apihook("__stdio_common_vsprintf", argc = 7, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vsprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format(emu, argv, ctx, 1)
    }

    #[apihook("__stdio_common_vswprintf", argc = 7, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vswprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format(emu, argv, ctx, 2)
    }

    #[apihook("__stdio_common_vsprintf_s", argc = 7, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vsprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format_s(emu, argv, ctx, 1, false)
    }

    #[apihook("__stdio_common_vswprintf_s", argc = 7, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vswprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format_s(emu, argv, ctx, 2, false)
    }

    #[apihook("__stdio_common_vsnprintf_s", argc = 8, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vsnprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format_s(emu, argv, ctx, 1, true)
    }

    #[apihook("__stdio_common_vsnwprintf_s", argc = 8, conv = arch::CALL_CONV_CDECL)]
    fn __stdio_common_vsnwprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::stdio_common_format_s(emu, argv, ctx, 2, true)
    }

    #[apihook("_strcmpi", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _strcmpi(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::_stricmp(emu, argv, ctx)
    }

    #[apihook("??3@YAXPAX@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __3_YAXPAX_Z(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[ptr] = argv else { unreachable!() };
        if ptr != 0 {
            api::heap_free(emu, ptr)?;
        }
        Ok(())
    }

    #[apihook("??2@YAPAXI@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __2_YAPAXI_Z(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[size] = argv else { unreachable!() };
        let size = if size == 0 { emu.ptr_size as u64 } else { size };
        emu.heap_alloc(size, "operator_new")
    }

    #[apihook("??_U@YAPAXI@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __U_YAPAXI_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::__2_YAPAXI_Z(emu, argv, ctx)
    }

    #[apihook("??_V@YAXPAX@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __V_YAXPAX_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::__3_YAXPAX_Z(emu, argv, ctx)
    }

    #[apihook("??2@YAPEAX_K@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __2_YAPEAX_K_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::__2_YAPAXI_Z(emu, argv, ctx)
    }

    #[apihook("??3@YAXPEAX@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __3_YAXPEAX_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::__3_YAXPAX_Z(emu, argv, ctx)
    }

    #[apihook("??_U@YAPEAX_K@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __U_YAPEAX_K_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::__2_YAPAXI_Z(emu, argv, ctx)
    }

    #[apihook("??_V@YAXPEAX@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __V_YAXPEAX_Z(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::__3_YAXPAX_Z(emu, argv, ctx)
    }

    fn get_this(emu: &mut WindowsEmulator) -> u64 {
        emu.reg_read(if emu.is_x64() { arch::AMD64_REG_RCX } else { arch::X86_REG_ECX })
    }

    #[apihook("??0Init@ios_base@std@@QAE@XZ", argc = 0)]
    fn ios_base_Init_ctor_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1Init@ios_base@std@@QAE@XZ", argc = 0)]
    fn ios_base_Init_dtor_x86(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("??0_Winit@std@@QAE@XZ", argc = 0)]
    fn Winit_ctor_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1_Winit@std@@QAE@XZ", argc = 0)]
    fn Winit_dtor_x86(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("??0Init@ios_base@std@@QEAA@XZ", argc = 0)]
    fn ios_base_Init_ctor_x64(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1Init@ios_base@std@@QEAA@XZ", argc = 0)]
    fn ios_base_Init_dtor_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("??0_Winit@std@@QEAA@XZ", argc = 0)]
    fn Winit_ctor_x64(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1_Winit@std@@QEAA@XZ", argc = 0)]
    fn Winit_dtor_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("??0?$basic_ios@DU?$char_traits@D@std@@@std@@IAE@XZ", argc = 0)]
    fn basic_ios_ctor_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1?$basic_ios@DU?$char_traits@D@std@@@std@@UAE@XZ", argc = 0)]
    fn basic_ios_dtor_x86(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("??0?$basic_ios@_WU?$char_traits@_W@std@@@std@@IAE@XZ", argc = 0)]
    fn wbasic_ios_ctor_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(Self::get_this(emu))
    }

    #[apihook("??1?$basic_ios@_WU?$char_traits@_W@std@@@std@@UAE@XZ", argc = 0)]
    fn wbasic_ios_dtor_x86(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// Get the address of the basic_ios virtual base of an x64 stream object.
    fn get_ios_base(emu: &mut WindowsEmulator, object: u64) -> Result<u64> {
        let vbtable = emu.read_ptr(object)?;
        Ok(object.wrapping_add(emu.read_u32(vbtable.wrapping_add(VBTABLE_OFFSET_VBASE))? as i32 as u64))
    }

    /// Set the members of an x64 basic_ios<char> as basic_ios::init does: no exceptions, skipws | dec, precision 6, and a
    /// space as the fill character.
    fn init_basic_ios(emu: &mut WindowsEmulator, ios: u64, buffer: u64) -> Result<()> {
        let state = if buffer == 0 { IOS_BADBIT } else { IOS_GOODBIT };
        let mut data = vec![0; 8];
        data.extend([state, 0, 0x201, 0].iter().flat_map(|field| field.to_le_bytes()));
        data.extend([6, 0, 0, 0, 0, buffer, 0].iter().flat_map(|field| field.to_le_bytes()));
        data.push(b' ');
        api::mem_write(emu, ios.wrapping_add(8), &data)
    }

    /// Point the buffer pointers of an x64 basic_streambuf<char> at its own empty members.
    fn init_basic_streambuf(emu: &mut WindowsEmulator, buffer: u64) -> Result<()> {
        let member = |offset: u64| buffer.wrapping_add(offset);
        let fields =
            [0, 0, member(8), member(0x10), 0, 0, member(0x28), member(0x30), 0, member(0x48), member(0x4C)];
        let data: Vec<u8> = fields.iter().flat_map(|field| field.to_le_bytes()).collect();
        api::mem_write(emu, member(8), &data)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("??0?$basic_ios@DU?$char_traits@D@std@@@std@@IEAA@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_ios_ctor_x64(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0])
    }

    /// The first argument is the implicit this pointer.
    #[apihook("??1?$basic_ios@DU?$char_traits@D@std@@@std@@UEAA@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_ios_dtor_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// Add bits to the state of a stream. A stream without a buffer also gets badbit.
    fn set_ios_state(emu: &mut WindowsEmulator, ios: u64, state: u32) -> Result<()> {
        let mut state = state | emu.read_u32(ios.wrapping_add(IOS64_OFFSET_MYSTATE))?;
        if emu.read_ptr(ios.wrapping_add(IOS64_OFFSET_MYSTRBUF))? == 0 {
            state |= IOS_BADBIT;
        }
        api::write_dword(emu, ios.wrapping_add(IOS64_OFFSET_MYSTATE), state & IOS_STATMASK)
    }

    /// The exception that exceptions() can request is not raised. The first argument is the implicit this pointer.
    #[apihook("?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn basic_ios_setstate_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[ios, state, _reraise] = argv else { unreachable!() };
        Self::set_ios_state(emu, ios, state as u32)
    }

    /// The last argument is the MSVC flag that asks the constructor to build the virtual base. A derived class such as
    /// ifstream builds it itself. The first argument is the implicit this pointer.
    #[apihook("??0?$basic_istream@DU?$char_traits@D@std@@@std@@QEAA@PEAV?$basic_streambuf@DU?$char_traits@D@std@@@1@_N@Z", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn basic_istream_ctor_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[this, strbuf, _isstd, init_vbase] = argv else { unreachable!() };
        if init_vbase != 0 {
            let vbtable = match state(emu).istream_vbtable {
                Some(vbtable) => vbtable,
                None => {
                    let vbtable = emu.mem_alloc(8, "api.msvcrt.basic_istream_vbtable")?;
                    state(emu).istream_vbtable = Some(vbtable);
                    api::mem_write(emu, vbtable, &[0, 0, 0, 0, 0x10, 0, 0, 0])?;
                    vbtable
                }
            };
            api::write_ptr(emu, this, vbtable)?;
        }
        api::mem_write(emu, this.wrapping_add(8), &[0; 8])?;
        let ios = Self::get_ios_base(emu, this)?;
        Self::init_basic_ios(emu, ios, strbuf)?;
        Ok(this)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("??1?$basic_istream@DU?$char_traits@D@std@@@std@@UEAA@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_istream_dtor_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// The first argument is the implicit this pointer.
    #[apihook("??0?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAA@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_streambuf_ctor_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[buffer] = argv else { unreachable!() };
        Self::init_basic_streambuf(emu, buffer)?;
        api::write_ptr(emu, buffer.wrapping_add(STREAMBUF64_OFFSET_PLOCALE), 0)?;
        Ok(buffer)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("??1?$basic_streambuf@DU?$char_traits@D@std@@@std@@UEAA@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_streambuf_dtor_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Init@?$basic_streambuf@DU?$char_traits@D@std@@@std@@IEAAXXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_streambuf_Init_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Self::init_basic_streambuf(emu, argv[0])
    }

    /// Open a file for a file stream buffer with the fopen mode of an ios_base::openmode.
    fn fiopen(emu: &mut WindowsEmulator, argv: &[u64], width: usize, ctx: &ApiContext) -> Result<u64> {
        let &[filename, mode, _] = argv else { unreachable!() };
        let path = emu.read_mem_string(filename, width, 0)?;
        ctx.args.at(0).set_display(&path);

        let has = |flags: u64| mode & flags != 0;
        let base_mode = mode & !(IOS_ATE | IOS_BINARY | IOS_NOCREATE | IOS_NOREPLACE);
        let fopen_mode = IOS_FOPEN_MODES.iter().find(|(mode, _)| *mode == base_mode);
        let exists = emu.does_file_exist(&path);
        let Some((_, fopen_mode)) = fopen_mode.filter(|_| !has(IOS_NOCREATE) || exists) else { return Ok(0) };
        if has(IOS_NOREPLACE) && has(IOS_OUT | IOS_APP) && exists {
            return Ok(0);
        }
        let fopen_mode = format!("{fopen_mode}{}", if has(IOS_BINARY) { "b" } else { "" });
        let stream = Self::open_stream(emu, &path, &fopen_mode, "api.msvcrt._Fiopen")?;
        if stream != 0 && has(IOS_ATE) {
            let Some(file) = Self::get_stream_file(emu, stream) else {
                bail!(Value, "'NoneType' object has no attribute 'seek'");
            };
            let mut file = file.borrow_mut();
            let size = file.get_size()?;
            file.seek(size as i64, SEEK_SET)?;
        }
        Ok(stream)
    }

    #[apihook("?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _Fiopen_x64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::fiopen(emu, argv, 1, ctx)
    }

    #[apihook("?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wFiopen_x64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        Self::fiopen(emu, argv, 2, ctx)
    }

    /// On x64, a basic_ostream<char> with its vbtable after it, and an unbuffered filebuf whose virtual functions write to
    /// stdout.
    #[impdata("?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A")]
    fn cout(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        if emu.ptr_size != 8 {
            return Ok(ptr);
        }
        let virtuals = [
            (STREAMBUF_VTABLE_LOCK, "?_Lock@?$basic_filebuf@DU?$char_traits@D@std@@@std@@UEAAXXZ"),
            (STREAMBUF_VTABLE_UNLOCK, "?_Unlock@?$basic_filebuf@DU?$char_traits@D@std@@@std@@UEAAXXZ"),
            (STREAMBUF_VTABLE_OVERFLOW, "?overflow@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z"),
            (STREAMBUF_VTABLE_XSPUTN, "?xsputn@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z"),
            (STREAMBUF_VTABLE_SYNC, "?sync@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAAHXZ"),
        ];
        let vtable_size = STREAMBUF_VTABLE_SLOTS as u64 * 8;
        let filebuf = emu.mem_alloc(STREAMBUF64_SIZE + vtable_size, "api.msvcrt.cout_filebuf")?;
        let vtable = filebuf + STREAMBUF64_SIZE;
        Self::init_basic_streambuf(emu, filebuf)?;
        api::write_ptr(emu, filebuf, vtable)?;
        for (slot, name) in virtuals {
            let function = Self::get_proc(emu, name)?;
            api::write_ptr(emu, vtable + slot as u64 * 8, function)?;
        }
        let ios = ptr + 8;
        let vbtable = ios + IOS64_SIZE;
        api::mem_write(emu, vbtable, &[0, 0, 0, 0, 8, 0, 0, 0])?;
        api::write_ptr(emu, ptr, vbtable)?;
        Self::init_basic_ios(emu, ios, filebuf)?;
        Ok(ptr)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Lock@?$basic_filebuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_filebuf_Lock_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Unlock@?$basic_filebuf@DU?$char_traits@D@std@@@std@@UEAAXXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_filebuf_Unlock_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    fn show_char(c: u8) -> String {
        if c < 0x80 { char::from(c).to_string() } else { format!("\\x{c:02x}") }
    }

    /// Only the filebuf of std::cout uses this handler, so the character goes to stdout. The first argument is the implicit
    /// this pointer.
    #[apihook("?overflow@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAAHH@Z", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn basic_filebuf_overflow_x64(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u8> {
        if argv[1] as u32 == CHAR_TRAITS_EOF {
            return Ok(0);
        }
        let c = argv[1] as u8;
        ctx.args.at(1).set_display(Self::show_char(c));
        Ok(c)
    }

    /// Only the filebuf of std::cout uses this handler, so the characters go to stdout. The first argument is the implicit
    /// this pointer.
    #[apihook("?xsputn@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAA_JPEBD_J@Z", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn basic_filebuf_xsputn_x64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_this, s, count] = argv else { unreachable!() };
        if count as i64 <= 0 {
            return Ok(0);
        }
        let data = emu.mem_read(s, count as usize)?;
        ctx.args.at(1).set_display(decode_ansi(&data));
        Ok(count)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?sync@?$basic_filebuf@DU?$char_traits@D@std@@@std@@MEAAHXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn basic_filebuf_sync_x64(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// Store the character in the put area, or call the virtual overflow when the area is full. The first argument is the
    /// implicit this pointer.
    #[apihook("?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z", argc = 2, conv = arch::CALL_CONV_CDECL)]
    async fn basic_streambuf_sputc_x64(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        let &[buffer, c] = &argv[..] else { unreachable!() };
        let c = c as u8;
        let emu = co.emu();
        let next_ptr = emu.read_ptr(buffer.wrapping_add(STREAMBUF64_OFFSET_IPNEXT))?;
        let count_ptr = emu.read_ptr(buffer.wrapping_add(STREAMBUF64_OFFSET_IPCOUNT))?;
        let next = emu.read_ptr(next_ptr)?;
        let count = if next == 0 { 0 } else { emu.read_u32(count_ptr)? as i32 };
        if count > 0 {
            api::write_dword(emu, count_ptr, count as u32 - 1)?;
            api::write_ptr(emu, next_ptr, next.wrapping_add(1))?;
            api::mem_write(emu, next, &[c])?;
            return Ok(c.into());
        }
        let overflow = Self::get_streambuf_virtual(emu, buffer, STREAMBUF_VTABLE_OVERFLOW)?;
        Ok(co.guest_call(overflow, &[buffer, c.into()]).await & 0xFFFF_FFFF)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?sputn@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAA_JPEBD_J@Z", argc = 3, conv = arch::CALL_CONV_CDECL)]
    async fn basic_streambuf_sputn_x64(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        let xsputn = Self::get_streambuf_virtual(co.emu(), argv[0], STREAMBUF_VTABLE_XSPUTN)?;
        Ok(co.guest_call(xsputn, &argv).await)
    }

    fn is_ios_good(emu: &mut WindowsEmulator, ios: u64) -> Result<bool> {
        Ok(emu.read_u32(ios.wrapping_add(IOS64_OFFSET_MYSTATE))? == IOS_GOODBIT)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?good@ios_base@std@@QEBA_NXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn ios_base_good_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Self::is_ios_good(emu, argv[0])
    }

    /// Get the address of a virtual function of an x64 basic_streambuf.
    fn get_streambuf_virtual(emu: &mut WindowsEmulator, buffer: u64, slot: usize) -> Result<u64> {
        let vtable = emu.read_ptr(buffer)?;
        emu.read_ptr(vtable.wrapping_add(slot as u64 * 8))
    }

    /// Call the virtual sync of the buffer of a good stream, and set badbit when it fails.
    async fn sync_ostream(co: &mut Coroutine, ostream: u64) -> Result<()> {
        let emu = co.emu();
        let ios = Self::get_ios_base(emu, ostream)?;
        let buffer = emu.read_ptr(ios.wrapping_add(IOS64_OFFSET_MYSTRBUF))?;
        if buffer == 0 || !Self::is_ios_good(emu, ios)? {
            return Ok(());
        }
        let sync = Self::get_streambuf_virtual(emu, buffer, STREAMBUF_VTABLE_SYNC)?;
        if co.guest_call(sync, &[buffer]).await as u32 == CHAR_TRAITS_EOF {
            Self::set_ios_state(co.emu(), ios, IOS_BADBIT)?;
        }
        Ok(())
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    async fn basic_ostream_flush_x64(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<u64> {
        Self::sync_ostream(co, argv[0]).await?;
        Ok(argv[0])
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    async fn basic_ostream_Osfx_x64(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<()> {
        let ios = Self::get_ios_base(co.emu(), argv[0])?;
        if co.emu().read_u32(ios.wrapping_add(IOS64_OFFSET_FMTFL))? & IOS_UNITBUF != 0 {
            Self::sync_ostream(co, argv[0]).await?;
        }
        Ok(())
    }

    /// Format the value as num_put does, with the base, case, prefix, width and fill of the stream, and write it with the
    /// virtual xsputn of the buffer. The first argument is the implicit this pointer.
    #[apihook("??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@K@Z", argc = 2, conv = arch::CALL_CONV_CDECL)]
    async fn basic_ostream_insert_ulong_x64(
        co: &mut Coroutine,
        argv: Vec<u64>,
        _ctx: ApiContext,
    ) -> Result<u64> {
        let &[ostream, value] = &argv[..] else { unreachable!() };
        let emu = co.emu();
        let ios = Self::get_ios_base(emu, ostream)?;
        let tie = emu.read_ptr(ios.wrapping_add(IOS64_OFFSET_TIESTR))?;
        if Self::is_ios_good(emu, ios)? && tie != 0 && tie != ostream {
            Self::sync_ostream(co, tie).await?;
        }
        let emu = co.emu();
        let buffer = emu.read_ptr(ios.wrapping_add(IOS64_OFFSET_MYSTRBUF))?;
        if buffer == 0 || !Self::is_ios_good(emu, ios)? {
            Self::set_ios_state(emu, ios, IOS_GOODBIT)?;
            return Ok(ostream);
        }

        let flags = emu.read_u32(ios.wrapping_add(IOS64_OFFSET_FMTFL))?;
        let width = emu.read_u64(ios.wrapping_add(IOS64_OFFSET_WIDE))? as i64;
        let fill = emu.mem_read(ios.wrapping_add(IOS64_OFFSET_FILLCH), 1)?;
        let text = Self::format_ulong(value as u32, flags, width, fill[0])?;
        api::mem_write(emu, ios.wrapping_add(IOS64_OFFSET_WIDE), &[0; 8])?;
        let text_ptr = match state(emu).ostream_buffer {
            Some(address) => address,
            None => emu.mem_alloc(0x100, "api.msvcrt.ostream_buffer")?,
        };
        state(emu).ostream_buffer = Some(text_ptr);
        let xsputn = Self::get_streambuf_virtual(emu, buffer, STREAMBUF_VTABLE_XSPUTN)?;
        for chunk in text.chunks(0x100) {
            api::mem_write(co.emu(), text_ptr, chunk)?;
            let length = chunk.len() as u64;
            if co.guest_call(xsputn, &[buffer, text_ptr, length]).await != length {
                Self::set_ios_state(co.emu(), ios, IOS_BADBIT)?;
                break;
            }
        }
        Ok(ostream)
    }

    /// Format an integer for the fmtflags of a stream.
    fn format_ulong(value: u32, flags: u32, width: i64, fill: u8) -> Result<Vec<u8>> {
        const MAX_WIDTH: i64 = 1 << 30;
        let is_upper = flags & IOS_UPPERCASE != 0;
        let (digits, prefix) = match flags & IOS_BASEFIELD {
            IOS_HEX if is_upper => (format!("{value:X}"), "0X"),
            IOS_HEX => (format!("{value:x}"), "0x"),
            IOS_OCT => (format!("{value:o}"), "0"),
            _ => (value.to_string(), ""),
        };
        let prefix = if flags & IOS_SHOWBASE != 0 && value != 0 { prefix } else { "" };
        if width > MAX_WIDTH {
            bail!(Value, "MemoryError");
        }
        let padding = usize::try_from(width).unwrap_or(0).saturating_sub(prefix.len() + digits.len());
        let padding = vec![fill; padding];
        let (prefix, digits) = (prefix.as_bytes(), digits.as_bytes());
        Ok(match flags & IOS_ADJUSTFIELD {
            IOS_LEFT => [prefix, digits, &padding].concat(),
            IOS_INTERNAL => [prefix, &padding, digits].concat(),
            _ => [&padding, prefix, digits].concat(),
        })
    }

    #[apihook("?uncaught_exceptions@std@@YAHXZ", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn uncaught_exceptions(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("?uncaught_exception@std@@YA_NXZ", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn uncaught_exception(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// Get the _Locimp of the global locale, and create it on the first call.
    ///
    /// The _Locimp is the "C" locale with all categories and no facets. Set its reference count to 2: one reference for the
    /// global locale and one for the classic locale.
    fn get_global_locimp(emu: &mut WindowsEmulator) -> Result<u64> {
        if let Some(locimp) = state(emu).global_locimp {
            return Ok(locimp);
        }
        let methods = if emu.is_x64() {
            [
                "??_G_Locimp@locale@std@@MEAAPEAXI@Z",
                "?_Incref@facet@locale@std@@UEAAXXZ",
                "?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ",
            ]
        } else {
            [
                "??_G_Locimp@locale@std@@MAEPAXI@Z",
                "?_Incref@facet@locale@std@@UAEXXZ",
                "?_Decref@facet@locale@std@@UAEPAV_Facet_base@3@XZ",
            ]
        };
        let ptr_size = emu.ptr_size as u64;
        let vtable = emu.mem_alloc(methods.len() as u64 * ptr_size, "api.msvcrt.locimp_vtable")?;
        for (index, method) in methods.into_iter().enumerate() {
            let function = emu.add_callback("msvcrt", method)?;
            api::write_ptr(emu, vtable + index as u64 * ptr_size, function)?;
        }
        let name = emu.mem_alloc(2, "api.msvcrt.locimp_name")?;
        api::mem_write(emu, name, b"C\0")?;

        // struct _Locimp { void *vftable; int refs; facet **facets; size_t facet_count; int categories; bool transparent;
        //                  char *name; char name_nul; }
        let mut fields = vec![vtable, 2, 0, 0, LOCALE_ALL.into(), name];
        if !emu.is_x64() {
            fields.insert(5, 0);
        }
        let mut data = Vec::new();
        if emu.is_x64() {
            data.extend(fields.iter().flat_map(|field| field.to_le_bytes()));
        } else {
            data.extend(fields.iter().flat_map(|field| (*field as u32).to_le_bytes()));
        }
        data.push(0);
        let locimp = emu.mem_alloc(if emu.is_x64() { 0x38 } else { 0x20 }, "api.msvcrt.locimp")?;
        api::mem_write(emu, locimp, &data)?;
        state(emu).global_locimp = Some(locimp);
        Ok(locimp)
    }

    /// Add `delta` to the reference count of a std::locale::facet and return the new count.
    fn add_facet_refs(emu: &mut WindowsEmulator, facet: u64, delta: i32) -> Result<u32> {
        let address = facet.wrapping_add(emu.ptr_size as u64);
        let refs = emu.read_u32(address)?.wrapping_add_signed(delta);
        api::write_dword(emu, address, refs)?;
        Ok(refs)
    }

    /// Return the facet when its count drops to 0, so that the caller deletes it. Otherwise return NULL.
    fn release_facet(emu: &mut WindowsEmulator, facet: u64) -> Result<u64> {
        Ok(if Self::add_facet_refs(emu, facet, -1)? == 0 { facet } else { 0 })
    }

    fn locale_init(emu: &mut WindowsEmulator, do_incref: u64) -> Result<u64> {
        let locimp = Self::get_global_locimp(emu)?;
        if do_incref as u8 != 0 {
            Self::add_facet_refs(emu, locimp, 1)?;
        }
        Ok(locimp)
    }

    #[apihook("?_Init@locale@std@@CAPAV_Locimp@12@_N@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn locale_Init_x86(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::locale_init(emu, argv[0])
    }

    #[apihook("?_Init@locale@std@@CAPEAV_Locimp@12@_N@Z", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn locale_Init_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::locale_init(emu, argv[0])
    }

    #[apihook("?_Getgloballocale@locale@std@@CAPAV_Locimp@12@XZ", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn locale_Getgloballocale_x86(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::get_global_locimp(emu)
    }

    #[apihook("?_Getgloballocale@locale@std@@CAPEAV_Locimp@12@XZ", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn locale_Getgloballocale_x64(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::get_global_locimp(emu)
    }

    #[apihook("?_Incref@facet@locale@std@@UAEXXZ", argc = 0)]
    fn facet_Incref_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let this = Self::get_this(emu);
        Self::add_facet_refs(emu, this, 1)?;
        Ok(())
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Incref@facet@locale@std@@UEAAXXZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn facet_Incref_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Self::add_facet_refs(emu, argv[0], 1)?;
        Ok(())
    }

    #[apihook("?_Decref@facet@locale@std@@UAEPAV_Facet_base@3@XZ", argc = 0)]
    fn facet_Decref_x86(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let this = Self::get_this(emu);
        Self::release_facet(emu, this)
    }

    /// The first argument is the implicit this pointer.
    #[apihook("?_Decref@facet@locale@std@@UEAAPEAV_Facet_base@3@XZ", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn facet_Decref_x64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::release_facet(emu, argv[0])
    }

    fn get_exception_slot(emu: &mut WindowsEmulator, name: &'static str) -> Result<u64> {
        if let Some(slot) = state(emu).exception_slots.get(name) {
            return Ok(*slot);
        }
        let slot = emu.mem_alloc(emu.ptr_size as u64, &format!("api.msvcrt.{name}"))?;
        state(emu).exception_slots.insert(name, slot);
        Ok(slot)
    }

    #[apihook("__current_exception_context", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __current_exception_context(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        Self::get_exception_slot(emu, "__current_exception_context")
    }

    #[apihook("__current_exception", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __current_exception(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Self::get_exception_slot(emu, "__current_exception")
    }

    #[apihook("_set_new_mode", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _set_new_mode(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(std::mem::replace(&mut state(emu).new_mode, argv[0] & 0xFFFF_FFFF))
    }

    /// No new handler is installed, so the allocation fails.
    #[apihook("_callnewh", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _callnewh(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_configthreadlocale", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _configthreadlocale(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[per_thread_locale_type] = argv else { unreachable!() };
        let previous = state(emu).thread_locale;
        if matches!(per_thread_locale_type, ENABLE_PER_THREAD_LOCALE | DISABLE_PER_THREAD_LOCALE) {
            state(emu).thread_locale = per_thread_locale_type;
        }
        Ok(previous)
    }

    #[apihook("_setusermatherr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _setusermatherr(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("__setusermatherr", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn __setusermatherr(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_cexit", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _cexit(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_c_exit", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _c_exit(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_register_thread_local_exe_atexit_callback", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _register_thread_local_exe_atexit_callback(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    /// The emulator does not keep the function, and exit does not call it.
    #[apihook("_crt_atexit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _crt_atexit(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_crt_at_quick_exit", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _crt_at_quick_exit(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_controlfp_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _controlfp_s(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("terminate", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn terminate(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("__std_terminate", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __std_terminate(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_purecall", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _purecall(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.exit_process()
    }

    #[apihook("_initialize_narrow_environment", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _initialize_narrow_environment(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_configure_narrow_argv", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _configure_narrow_argv(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_initialize_wide_environment", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _initialize_wide_environment(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_configure_wide_argv", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _configure_wide_argv(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_set_fmode", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _set_fmode(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[mode] = argv else { unreachable!() };
        let Some(mode) = u32::try_from(mode).ok().filter(|mode| matches!(*mode, O_TEXT | O_BINARY)) else {
            return Ok(EINVAL);
        };
        let address = Self::get_proc(emu, "_fmode")?;
        api::write_dword(emu, address, mode)?;
        Ok(0)
    }

    #[apihook("_itoa", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _itoa(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[value, buffer, radix] = argv else { unreachable!() };
        api::write_string(emu, &Self::format_int32(value, radix), buffer)?;
        Ok(buffer)
    }

    #[apihook("_itow", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _itow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[value, buffer, radix] = argv else { unreachable!() };
        api::write_wide_string(emu, &Self::format_int32(value, radix), buffer)?;
        Ok(buffer)
    }

    /// Write an integer as the _itoa_s family does. A 64-bit value takes two stack slots on x86.
    fn convert_int_s(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        bits: u32,
        is_signed: bool,
        width: usize,
    ) -> Result<u32> {
        let (value, rest) = if bits == 64 && emu.ptr_size == 4 {
            (argv[1] << 32 | argv[0], &argv[2..])
        } else {
            (argv[0], &argv[1..])
        };
        let &[buffer, size, radix, ..] = rest else { unreachable!() };
        let mask = u64::MAX >> (64 - bits);
        let mut value = value & mask;
        let is_negative = is_signed && radix == 10 && value >> (bits - 1) != 0;
        if buffer == 0 || size == 0 {
            Self::set_errno(emu, EINVAL)?;
            return Ok(EINVAL);
        }
        api::mem_write(emu, buffer, &[0; 2][..width])?;
        if size <= 1 + u64::from(is_negative) {
            Self::set_errno(emu, ERANGE)?;
            return Ok(ERANGE);
        }
        if !(2..=36).contains(&radix) {
            Self::set_errno(emu, EINVAL)?;
            return Ok(EINVAL);
        }
        if is_negative {
            value = value.wrapping_neg() & mask;
        }
        let mut text = Vec::new();
        loop {
            text.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(value % radix) as usize]);
            value /= radix;
            if value == 0 {
                break;
            }
        }
        if is_negative {
            text.push(b'-');
        }
        if text.len() as u64 >= size {
            Self::set_errno(emu, ERANGE)?;
            return Ok(ERANGE);
        }
        let text: String = text.iter().rev().map(|c| char::from(*c)).collect();
        emu.write_mem_string(&text, buffer, width)?;
        Ok(0)
    }

    #[apihook("_itoa_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _itoa_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, true, 1)
    }

    #[apihook("_itow_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _itow_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, true, 2)
    }

    #[apihook("_ltoa_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _ltoa_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, true, 1)
    }

    #[apihook("_ltow_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _ltow_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, true, 2)
    }

    #[apihook("_ultoa_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _ultoa_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, false, 1)
    }

    #[apihook("_ultow_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _ultow_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 32, false, 2)
    }

    /// The value takes two stack slots on x86.
    #[apihook("_i64toa_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _i64toa_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 64, true, 1)
    }

    /// The value takes two stack slots on x86.
    #[apihook("_i64tow_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _i64tow_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 64, true, 2)
    }

    /// The value takes two stack slots on x86.
    #[apihook("_ui64toa_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _ui64toa_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 64, false, 1)
    }

    /// The value takes two stack slots on x86.
    #[apihook("_ui64tow_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _ui64tow_s(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::convert_int_s(emu, argv, 64, false, 2)
    }

    /// Build an x86 exception frame. The helper takes the handler in EAX and the caller frame in EBP, not on the stack.
    #[apihook("_EH_prolog", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _EH_prolog(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let handler = emu.reg_read(arch::X86_REG_EAX);
        let frame = emu.reg_read(arch::X86_REG_EBP);
        let list_head = emu.fs_addr;
        emu.push_stack(0xFFFF_FFFF)?;
        emu.push_stack(handler)?;
        let next = emu.read_ptr(list_head)?;
        emu.push_stack(next)?;
        let registration = emu.reg_read(arch::X86_REG_ESP);
        let return_address = emu.read_ptr(registration.wrapping_add(12))?;
        api::write_ptr(emu, list_head, registration)?;
        api::write_ptr(emu, registration.wrapping_add(12), frame)?;
        emu.reg_write(arch::X86_REG_EBP, registration.wrapping_add(12));
        emu.push_stack(return_address)?;
        emu.do_call_return(0, Some(return_address), None, Some(arch::CALL_CONV_CDECL));
        Ok(())
    }

    /// Get the offsets of the saved registers in a jmp_buf, and the offsets of the stack pointer and the pc.
    fn get_jump_buffer_layout(emu: &WindowsEmulator) -> (&'static [(u64, Register)], u64, u64) {
        if emu.is_x64() {
            let registers = &[
                (0x8, arch::AMD64_REG_RBX),
                (0x18, arch::AMD64_REG_RBP),
                (0x20, arch::AMD64_REG_RSI),
                (0x28, arch::AMD64_REG_RDI),
                (0x30, arch::AMD64_REG_R12),
                (0x38, arch::AMD64_REG_R13),
                (0x40, arch::AMD64_REG_R14),
                (0x48, arch::AMD64_REG_R15),
            ];
            return (registers, 0x10, 0x50);
        }
        let registers = &[
            (0x0, arch::X86_REG_EBP),
            (0x4, arch::X86_REG_EBX),
            (0x8, arch::X86_REG_EDI),
            (0xC, arch::X86_REG_ESI),
        ];
        (registers, 0x10, 0x14)
    }

    fn save_jump_buffer(emu: &mut WindowsEmulator, buffer: u64) -> Result<u32> {
        let (registers, sp_offset, pc_offset) = Self::get_jump_buffer_layout(emu);
        for (offset, register) in registers {
            let value = emu.reg_read(*register);
            api::write_ptr(emu, buffer.wrapping_add(*offset), value)?;
        }
        let sp = emu.get_stack_ptr();
        api::write_ptr(emu, buffer.wrapping_add(sp_offset), sp.wrapping_add(emu.ptr_size as u64))?;
        let return_address = emu.read_ptr(sp)?;
        api::write_ptr(emu, buffer.wrapping_add(pc_offset), return_address)?;
        if emu.is_x64() {
            api::write_ptr(emu, buffer, 0)?;
        } else {
            let registration = emu.read_ptr(emu.fs_addr)?;
            api::write_ptr(emu, buffer.wrapping_add(0x18), registration)?;
            api::write_ptr(emu, buffer.wrapping_add(0x1C), 0xFFFF_FFFF)?;
        }
        Ok(0)
    }

    #[apihook("_setjmp", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _setjmp(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::save_jump_buffer(emu, argv[0])
    }

    #[apihook("_setjmp3", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _setjmp3(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let argument = emu.get_stack_ptr().wrapping_add(4);
        let buffer = emu.read_ptr(argument)?;
        Self::save_jump_buffer(emu, buffer)
    }

    #[apihook("_setjmpex", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _setjmpex(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::save_jump_buffer(emu, argv[0])
    }

    #[apihook("__intrinsic_setjmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn __intrinsic_setjmp(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::save_jump_buffer(emu, argv[0])
    }

    #[apihook("__intrinsic_setjmpex", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn __intrinsic_setjmpex(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Self::save_jump_buffer(emu, argv[0])
    }

    #[apihook("longjmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn longjmp(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[env, value] = argv else { unreachable!() };
        let value = (value & 0xFFFF_FFFF).max(1);
        let (registers, sp_offset, pc_offset) = Self::get_jump_buffer_layout(emu);
        for (offset, register) in registers {
            let saved = emu.read_ptr(env.wrapping_add(*offset))?;
            emu.reg_write(*register, saved);
        }
        if emu.is_x64() {
            emu.reg_write(arch::AMD64_REG_RAX, value);
        } else {
            let registration = emu.read_ptr(env.wrapping_add(0x18))?;
            let list_head = emu.fs_addr;
            api::write_ptr(emu, list_head, registration)?;
            emu.reg_write(arch::X86_REG_EAX, value);
        }
        let sp = emu.read_ptr(env.wrapping_add(sp_offset))?;
        emu.set_stack_ptr(sp);
        let pc = emu.read_ptr(env.wrapping_add(pc_offset))?;
        emu.set_pc(pc);
        Ok(value)
    }

    /// Convert UTF-16LE characters to the multibyte characters of the C locale, which has none for a wide character above
    /// 0xFF.
    fn get_latin1(data: &[u8]) -> Option<Vec<u8>> {
        data.chunks_exact(2).map(|unit| (unit[1] == 0).then_some(unit[0])).collect()
    }

    #[apihook("wcstombs", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn wcstombs(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[mbstr, wcstr, count] = argv else { unreachable!() };
        let data = Self::read_cstr(emu, wcstr, if mbstr == 0 { 0 } else { count }, 2)?;
        ctx.args.at(1).set_display(api::decode_string(&data, 2)?);
        let Some(mut text) = Self::get_latin1(&data) else { return Ok(Self::get_max_int(emu)) };
        let length = text.len() as u64;
        if mbstr == 0 {
            return Ok(length);
        }
        if length < count {
            text.push(0);
        } else {
            text.truncate(count as usize);
        }
        api::mem_write(emu, mbstr, &text)?;
        Ok(length.min(count))
    }

    #[apihook("wcstombs_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn wcstombs_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pReturnValue, mbstr, sizeInBytes, wcstr, count] = argv else { unreachable!() };
        if (mbstr != 0) != (sizeInBytes != 0) {
            return Ok(EINVAL);
        }
        if mbstr != 0 {
            api::mem_write(emu, mbstr, b"\0")?;
        }
        if pReturnValue != 0 {
            api::write_ptr(emu, pReturnValue, 0)?;
        }
        if wcstr == 0 {
            return Ok(EINVAL);
        }
        let max_chars = count.min(sizeInBytes);
        let data = if mbstr != 0 && max_chars == 0 {
            Vec::new()
        } else {
            Self::read_cstr(emu, wcstr, max_chars, 2)?
        };
        ctx.args.at(3).set_display(api::decode_string(&data, 2)?);
        let Some(mut text) = Self::get_latin1(&data) else { return Ok(EILSEQ) };
        let mut result = 0;
        let mut length = text.len() as u64 + 1;
        if mbstr != 0 {
            if length > sizeInBytes {
                if count != Self::get_max_int(emu) {
                    return Ok(ERANGE);
                }
                length = sizeInBytes;
                result = STRUNCATE;
            }
            text.truncate(length as usize - 1);
            text.push(0);
            api::mem_write(emu, mbstr, &text)?;
        }
        if pReturnValue != 0 {
            api::write_ptr(emu, pReturnValue, length)?;
        }
        Ok(result)
    }

    /// Convert multibyte characters of the C locale to UTF-16LE. Each byte is the wide character with the same value.
    fn widen(data: &[u8]) -> Vec<u8> {
        data.iter().flat_map(|byte| [*byte, 0]).collect()
    }

    #[apihook("mbstowcs", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn mbstowcs(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[wcstr, mbstr, count] = argv else { unreachable!() };
        if wcstr != 0 && count == 0 {
            return Ok(0);
        }
        let text = Self::read_cstr(emu, mbstr, if wcstr == 0 { 0 } else { count }, 1)?;
        ctx.args.at(1).set_display(text.iter().map(|byte| char::from(*byte)).collect::<String>());
        if wcstr == 0 {
            return Ok(text.len());
        }
        let mut wide = Self::widen(&text);
        if (text.len() as u64) < count {
            wide.extend([0; 2]);
        }
        api::mem_write(emu, wcstr, &wide)?;
        Ok(text.len())
    }

    /// A byte is one character, as in the "C" locale.
    #[apihook("mbrtowc", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn mbrtowc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[wchar, mbchar, count, _mbstate] = argv else { unreachable!() };
        if mbchar == 0 {
            return Ok(0);
        }
        if count == 0 {
            return Ok(-2);
        }
        let char = emu.mem_read(mbchar, 1)?[0];
        if wchar != 0 {
            api::mem_write(emu, wchar, &[char, 0])?;
        }
        Ok((char != 0).into())
    }

    #[apihook("mbsrtowcs", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn mbsrtowcs(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[wcstr, mbstr, count, _mbstate] = argv else { unreachable!() };
        let source = emu.read_ptr(mbstr)?;
        let text = Self::read_cstr(emu, source, if wcstr == 0 { 0 } else { count }, 1)?;
        ctx.args.at(1).set_display(text.iter().map(|byte| char::from(*byte)).collect::<String>());
        if wcstr == 0 {
            return Ok(text.len());
        }
        let mut wide = Self::widen(&text);
        let mut next = source.wrapping_add(text.len() as u64);
        if (text.len() as u64) < count {
            wide.extend([0; 2]);
            next = 0;
        }
        api::mem_write(emu, wcstr, &wide)?;
        api::write_ptr(emu, mbstr, next)?;
        Ok(text.len())
    }

    /// Compare two ANSI strings without the case of ASCII letters. `count` of 0 sets no limit.
    fn compare_folded(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        strings: [u64; 2],
        count: u64,
    ) -> Result<i32> {
        let s1 = Self::read_cstr(emu, strings[0], count, 1)?;
        let s2 = Self::read_cstr(emu, strings[1], count, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&s1));
        ctx.args.at(1).set_display(decode_ansi(&s2));
        Ok(s1.to_ascii_lowercase().cmp(&s2.to_ascii_lowercase()) as i32)
    }

    #[apihook("_stricmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _stricmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2] = argv else { unreachable!() };
        if string1 == 0 || string2 == 0 {
            return Ok(1);
        }
        Self::compare_folded(emu, ctx, [string1, string2], 0)
    }

    #[apihook("_strnicmp", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _strnicmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2, count] = argv else { unreachable!() };
        if string1 == 0 || string2 == 0 {
            return Ok(1);
        }
        if count == 0 {
            return Ok(0);
        }
        Self::compare_folded(emu, ctx, [string1, string2], count)
    }

    #[apihook("_wcsicmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wcsicmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2] = argv else { unreachable!() };
        if string1 == 0 || string2 == 0 {
            return Ok(1);
        }
        let s1 = api::read_wide_string(emu, string1)?;
        let s2 = api::read_wide_string(emu, string2)?;
        ctx.args.at(0).set_display(&s1);
        ctx.args.at(1).set_display(&s2);
        Ok(get_string_order(&s1, &s2, Fold::AsciiLower))
    }

    #[apihook("wcscmp", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn wcscmp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[string1, string2] = argv else { unreachable!() };
        let s1 = api::read_wide_string(emu, string1)?;
        let s2 = api::read_wide_string(emu, string2)?;
        ctx.args.at(0).set_display(&s1);
        ctx.args.at(1).set_display(&s2);
        Ok(get_string_order(&s1, &s2, Fold::None))
    }

    #[apihook("_snwprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _snwprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, 3)?;
        let (buffer, count) = (args[0], args[1]);
        let text = Self::format_variadic(emu, 3, 2)?;
        ctx.args.clear();
        ctx.args.append(&text);
        Self::write_wide_n(emu, buffer, count, &text)
    }

    /// Write up to `count` characters, with a terminator only when it fits, as _snwprintf does.
    fn write_wide_n(emu: &mut WindowsEmulator, buffer: u64, count: u64, text: &str) -> Result<i64> {
        let length = count_chars(text) as u64;
        let mut out = encode_utf16(get_prefix(text, count));
        if length < count {
            out.extend([0; 2]);
        }
        api::mem_write(emu, buffer, &out)?;
        Ok(if length <= count { length as i64 } else { -1 })
    }

    /// msvcrt.dll exports the form without a count.
    #[apihook("swprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn swprintf(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let buffer = emu.get_func_argv(arch::CALL_CONV_CDECL, 2)?[0];
        let text = Self::format_variadic(emu, 2, 2)?;
        api::mem_write(emu, buffer, &encode_utf16(&format!("{text}\0")))?;
        ctx.args.clear();
        ctx.args.append(&text);
        Ok(count_chars(&text))
    }

    #[apihook("_swprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _swprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::swprintf(emu, argv, ctx)
    }

    /// msvcrt.dll exports the form without a count.
    #[apihook("vswprintf", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn vswprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[buffer, format, argptr] = argv else { unreachable!() };
        let text = Self::format_va_list(emu, format, argptr, 2)?;
        api::mem_write(emu, buffer, &encode_utf16(&format!("{text}\0")))?;
        ctx.args.at(0).set_display(&text);
        Ok(count_chars(&text))
    }

    #[apihook("_vswprintf", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _vswprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        Self::vswprintf(emu, argv, ctx)
    }

    #[apihook("_vsnwprintf", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _vsnwprintf(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[buffer, count, format, argptr] = argv else { unreachable!() };
        let text = Self::format_va_list(emu, format, argptr, 2)?;
        let result = Self::write_wide_n(emu, buffer, count, &text)?;
        ctx.args.at(0).set_display(get_prefix(&text, count));
        Ok(result)
    }

    /// Format the variable arguments of the current call for sprintf_s and its variants.
    fn format_variadic_s(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        width: usize,
        has_max_count: bool,
    ) -> Result<i64> {
        let fixed = 3 + usize::from(has_max_count);
        let args = emu.get_func_argv(arch::CALL_CONV_CDECL, fixed)?;
        let count = has_max_count.then(|| args[2]);
        let text = Self::format_variadic(emu, fixed, width)?;
        Self::write_secure_format(emu, [args[0], args[1]], count, &text, width, &ctx.args.at(0))
    }

    #[apihook("sprintf_s", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn sprintf_s(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::format_variadic_s(emu, ctx, 1, false)
    }

    #[apihook("swprintf_s", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn swprintf_s(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::format_variadic_s(emu, ctx, 2, false)
    }

    #[apihook("_snprintf_s", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _snprintf_s(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::format_variadic_s(emu, ctx, 1, true)
    }

    #[apihook("_snwprintf_s", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _snwprintf_s(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        Self::format_variadic_s(emu, ctx, 2, true)
    }

    #[apihook("vsprintf_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn vsprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[buffer, numberOfElements, format, argptr] = argv else { unreachable!() };
        let text = Self::format_va_list(emu, format, argptr, 1)?;
        Self::write_secure_format(emu, [buffer, numberOfElements], None, &text, 1, &ctx.args.at(0))
    }

    #[apihook("vswprintf_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn vswprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[buffer, numberOfElements, format, argptr] = argv else { unreachable!() };
        let text = Self::format_va_list(emu, format, argptr, 2)?;
        Self::write_secure_format(emu, [buffer, numberOfElements], None, &text, 2, &ctx.args.at(0))
    }

    #[apihook("_scprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _scprintf(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<usize> {
        Ok(count_chars(&Self::format_variadic(emu, 1, 1)?))
    }

    #[apihook("_scwprintf", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    fn _scwprintf(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<usize> {
        Ok(count_chars(&Self::format_variadic(emu, 1, 2)?))
    }

    #[apihook("_vscprintf", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _vscprintf(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<usize> {
        let &[format, argptr] = argv else { unreachable!() };
        Ok(count_chars(&Self::format_va_list(emu, format, argptr, 1)?))
    }

    #[apihook("_vscwprintf", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _vscwprintf(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<usize> {
        let &[format, argptr] = argv else { unreachable!() };
        Ok(count_chars(&Self::format_va_list(emu, format, argptr, 2)?))
    }

    /// Return the address of a per-process errno value.
    #[apihook("_errno", argc = 0)]
    fn _errno(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        const INITIAL_ERRNO: u32 = 0x0C;
        if let Some(address) = state(emu).errno_t {
            return Ok(address);
        }
        let address = emu.mem_alloc(4, "api.msvcrt._errno")?;
        state(emu).errno_t = Some(address);
        api::write_dword(emu, address, INITIAL_ERRNO)?;
        Ok(address)
    }

    /// Number of messages in _sys_errlist.
    #[impdata("_sys_nerr")]
    fn _sys_nerr(emu: &mut WindowsEmulator, ptr: u64) -> Result<u64> {
        api::write_dword(emu, ptr, SYS_ERRLIST.len() as u32)?;
        Ok(ptr)
    }

    /// Each call writes the message to the same buffer.
    #[apihook("strerror", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn strerror(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[errnum] = argv else { unreachable!() };
        let errnum = errnum & 0xFFFF_FFFF;
        let message = SYS_ERRLIST.get(errnum as usize).copied().unwrap_or("Unknown error");
        let buffer = match state(emu).strerror_buf {
            Some(buffer) => buffer,
            None => emu.mem_alloc(0x100, "api.msvcrt.strerror")?,
        };
        state(emu).strerror_buf = Some(buffer);
        api::mem_write(emu, buffer, format!("{message}\0").as_bytes())?;
        ctx.args.at(0).set_display(format!("{errnum} ({message})"));
        Ok(buffer)
    }

    /// The C locale has code page 0.
    #[apihook("___lc_codepage_func", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn ___lc_codepage_func(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// The C locale has no name for any category.
    #[apihook("___lc_locale_name_func", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn ___lc_locale_name_func(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        if let Some(names) = state(emu).lc_locale_names {
            return Ok(names);
        }
        let names = emu.mem_alloc(6 * emu.ptr_size as u64, "api.msvcrt.lc_locale_names")?;
        state(emu).lc_locale_names = Some(names);
        Ok(names)
    }

    /// The C locale has single-byte characters.
    #[apihook("___mb_cur_max_func", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn ___mb_cur_max_func(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    /// The C locale has no lead bytes.
    #[apihook("_ismbblead", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _ismbblead(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// The struct has 10 char pointers, 8 chars, and 8 wchar_t pointers. The C locale has "." as the decimal point, empty
    /// strings for the other strings, and CHAR_MAX for the chars.
    #[apihook("localeconv", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn localeconv(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        if let Some(lconv) = state(emu).lconv {
            return Ok(lconv);
        }
        let ptr_size = emu.ptr_size;
        let size = 18 * ptr_size as u64 + 8;
        let lconv = emu.mem_alloc(size + 10, "api.msvcrt.localeconv")?;
        let [dot, empty, wide_dot, wide_empty] = [0, 2, 4, 8].map(|offset| lconv + size + offset);
        let mut data = Vec::new();
        let add_pointers = |data: &mut Vec<u8>, first: u64, rest: u64, count: usize| {
            data.extend_from_slice(&first.to_le_bytes()[..ptr_size]);
            data.extend(rest.to_le_bytes()[..ptr_size].repeat(count));
        };
        add_pointers(&mut data, dot, empty, 9);
        data.extend([0x7F; 8]);
        add_pointers(&mut data, wide_dot, wide_empty, 7);
        data.extend(b".\0\0\0.\0\0\0\0\0");
        api::mem_write(emu, lconv, &data)?;
        state(emu).lconv = Some(lconv);
        Ok(lconv)
    }

    #[apihook("__initialize_lconv_for_unsigned_char", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __initialize_lconv_for_unsigned_char(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("__uninitialize_lconv_for_unsigned_char", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __uninitialize_lconv_for_unsigned_char(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    #[apihook("__lconv_init", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn __lconv_init(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("_lock_locales", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _lock_locales(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("_unlock_locales", argc = 0, conv = arch::CALL_CONV_CDECL)]
    fn _unlock_locales(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// The emulated CRT stays in the C locale, so every call returns "C".
    #[apihook("setlocale", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn setlocale(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_category, locale] = argv else { unreachable!() };
        if locale != 0 {
            ctx.args.at(1).set_display(decode_ansi(&Self::read_cstr(emu, locale, 0, 1)?));
        }
        if let Some(name) = state(emu).locale_name {
            return Ok(name);
        }
        let name = emu.mem_alloc(2, "api.msvcrt.setlocale")?;
        api::mem_write(emu, name, b"C\0")?;
        state(emu).locale_name = Some(name);
        Ok(name)
    }

    /// Get the _locale_t of the C locale, in the UCRT layout.
    ///
    /// The locale data has the _pctype table, an MB_CUR_MAX of 1 and code page 0, which the inline functions of the CRT
    /// headers read. Its other fields and the multibyte data are zero.
    fn get_c_locale(emu: &mut WindowsEmulator) -> Result<u64> {
        if let Some(locale) = state(emu).c_locale {
            return Ok(locale);
        }
        let ptr_size = emu.ptr_size as u64;
        let locale = emu.mem_alloc(C_LOCALE_SIZE, "api.msvcrt._create_locale")?;
        let locinfo = locale + C_LOCALE_LOCINFO;
        api::write_ptr(emu, locale, locinfo)?;
        api::write_ptr(emu, locale + ptr_size, locale + C_LOCALE_MBCINFO)?;
        let table = Self::get_pctype_table(emu)?;
        api::write_ptr(emu, locinfo, table)?;
        api::write_dword(emu, locinfo + ptr_size, 1)?;
        state(emu).c_locale = Some(locale);
        Ok(locale)
    }

    /// The emulated CRT stays in the C locale, so every call returns the same C locale.
    #[apihook("_create_locale", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _create_locale(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_category, locale] = argv else { unreachable!() };
        if locale != 0 {
            ctx.args.at(1).set_display(decode_ansi(&Self::read_cstr(emu, locale, 0, 1)?));
        }
        Self::get_c_locale(emu)
    }

    /// The emulated CRT stays in the C locale, so every call returns the same C locale.
    #[apihook("_wcreate_locale", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wcreate_locale(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[_category, locale] = argv else { unreachable!() };
        if locale != 0 {
            ctx.args.at(1).set_display(api::read_wide_string(emu, locale)?);
        }
        Self::get_c_locale(emu)
    }

    /// The C locale of _create_locale is not freed, because later calls return it again.
    #[apihook("_free_locale", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _free_locale(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("fopen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[filename, mode] = argv else { unreachable!() };
        Self::open_stream_args(emu, [filename, mode], 1, ctx, 0, "api.msvcrt.fopen")
    }

    #[apihook("_wfopen", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wfopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[filename, mode] = argv else { unreachable!() };
        Self::open_stream_args(emu, [filename, mode], 2, ctx, 0, "api.msvcrt._wfopen")
    }

    /// Open a FILE stream for `path`. Return the stream, or 0.
    fn open_stream(emu: &mut WindowsEmulator, path: &str, mode: &str, tag: &str) -> Result<u64> {
        let Some(handle) = Self::open_stream_file(emu, path, mode)? else { return Ok(0) };
        let fd = Self::new_fd(emu, handle);
        Self::new_stream(emu, fd, Some(handle), tag)
    }

    /// Read the path and mode of an fopen-style call, where the path is the argument at `first`. Return the stream, or 0.
    fn open_stream_args(
        emu: &mut WindowsEmulator,
        [filename, mode]: [u64; 2],
        width: usize,
        ctx: &ApiContext,
        first: usize,
        tag: &str,
    ) -> Result<u64> {
        if filename == 0 || mode == 0 {
            return Ok(0);
        }
        let path = emu.read_mem_string(filename, width, 0)?;
        let mode = emu.read_mem_string(mode, width, 0)?;
        ctx.args.at(first).set_display(&path);
        ctx.args.at(first + 1).set_display(&mode);
        Self::open_stream(emu, &path, &mode, tag)
    }

    #[apihook("_fsopen", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _fsopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[filename, mode, _shflag] = argv else { unreachable!() };
        Self::open_stream_args(emu, [filename, mode], 1, ctx, 0, "api.msvcrt.fopen")
    }

    #[apihook("_wfsopen", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wfsopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[filename, mode, _shflag] = argv else { unreachable!() };
        Self::open_stream_args(emu, [filename, mode], 2, ctx, 0, "api.msvcrt.fopen")
    }

    fn open_stream_s(emu: &mut WindowsEmulator, argv: &[u64], width: usize, ctx: &ApiContext) -> Result<u32> {
        let &[stream_ptr, filename, mode] = argv else { unreachable!() };
        if stream_ptr == 0 {
            return Ok(EINVAL);
        }
        if filename == 0 || mode == 0 {
            api::write_ptr(emu, stream_ptr, 0)?;
            return Ok(EINVAL);
        }
        let stream = Self::open_stream_args(emu, [filename, mode], width, ctx, 1, "api.msvcrt.fopen")?;
        api::write_ptr(emu, stream_ptr, stream)?;
        Ok(if stream == 0 { ENOENT } else { 0 })
    }

    #[apihook("fopen_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn fopen_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::open_stream_s(emu, argv, 1, ctx)
    }

    #[apihook("_wfopen_s", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wfopen_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::open_stream_s(emu, argv, 2, ctx)
    }

    /// Open `path` as the C runtime does for `mode`: "w" creates or truncates, "a" keeps the content and writes at the end,
    /// and "r" opens only a file that exists. Return the file handle.
    fn open_stream_file(emu: &mut WindowsEmulator, path: &str, mode: &str) -> Result<Option<u64>> {
        if mode.contains('w') {
            return emu.file_open(path, OpenOptions { create: true, truncate: true, ..Default::default() });
        }
        let is_append = mode.contains('a');
        let create = is_append && !emu.does_file_exist(path);
        let handle = emu.file_open(path, OpenOptions { create, ..Default::default() })?;
        if let Some(handle) = handle.filter(|_| is_append) {
            let Some(file) = FileManager::get_file_from_handle(emu, handle) else {
                bail!(Value, "'NoneType' object has no attribute 'append'");
            };
            file.borrow_mut().append = true;
        }
        Ok(handle)
    }

    /// Point `stream` at the file `path` and return `stream`, or 0 when the file cannot be opened. The console devices keep
    /// the stream as it is.
    fn reopen_stream(
        emu: &mut WindowsEmulator,
        path: u64,
        mode: u64,
        stream: u64,
        ctx: &ApiContext,
    ) -> Result<u64> {
        let path = if path == 0 { String::new() } else { api::read_string(emu, path)? };
        let mode = api::read_string(emu, mode)?;
        ctx.arg("filename").set_display(&path);
        ctx.arg("mode").set_display(&mode);
        if path.is_empty() || matches!(path.to_uppercase().as_str(), "CONOUT$" | "CONIN$") {
            return Ok(stream);
        }
        let fd = Self::get_stream_fd(emu, stream)?;
        let handle = Self::open_stream_file(emu, &path, &mode)?;
        let state = state(emu);
        let Some(handle) = handle else {
            state.file_streams.remove(&stream);
            if let Some(fd) = fd {
                state.fds.remove(&fd);
            }
            return Ok(0);
        };
        state.file_streams.insert(stream, handle);
        if let Some(fd) = fd {
            state.fds.insert(fd, handle);
        }
        Ok(stream)
    }

    #[apihook("freopen", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn freopen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[path, mode, stream] = argv else { unreachable!() };
        if mode == 0 || stream == 0 {
            return Ok(0);
        }
        Self::reopen_stream(emu, path, mode, stream, ctx)
    }

    #[apihook("freopen_s", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn freopen_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[stream, fileName, mode, oldStream] = argv else { unreachable!() };
        if stream == 0 || mode == 0 || oldStream == 0 {
            return Ok(EINVAL);
        }
        let new = Self::reopen_stream(emu, fileName, mode, oldStream, ctx)?;
        api::write_ptr(emu, stream, new)?;
        Ok(if new == 0 { ENOENT } else { 0 })
    }

    #[apihook("fclose", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn fclose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[stream] = argv else { unreachable!() };
        if stream == 0 {
            return Ok(-1);
        }
        if let Some(fd) = Self::get_stream_fd(emu, stream)? {
            state(emu).fds.remove(&fd);
        }
        state(emu).file_streams.remove(&stream);
        if state(emu).crt_streams.remove(&stream) {
            emu.mem_free(stream)?;
        }
        Ok(0)
    }

    fn set_errno(emu: &mut WindowsEmulator, value: u32) -> Result<()> {
        let address = Self::_errno(emu, &[], &ApiContext::none())?;
        api::write_dword(emu, address, value)
    }

    /// Set errno and return -1.
    fn fail_with_errno(emu: &mut WindowsEmulator, value: u32) -> Result<i32> {
        Self::set_errno(emu, value)?;
        Ok(-1)
    }

    /// Fill a struct _stat* for an emulated file.
    fn stat_file(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
        is_size64: bool,
        is_time64: bool,
    ) -> Result<i32> {
        let &[path, buffer] = argv else { unreachable!() };
        let path = emu.read_mem_string(path, width, 0)?;
        ctx.args.at(0).set_display(&path);
        let Some(size) = FileManager::get_file_size(emu, &path)? else {
            return Self::fail_with_errno(emu, ENOENT);
        };
        api::mem_write(emu, buffer, &render_stat(size, is_size64, is_time64)?)?;
        Ok(0)
    }

    /// Fill a struct _stat* for a descriptor, as `stat_file` does for a path.
    fn stat_fd(emu: &mut WindowsEmulator, argv: &[u64], is_size64: bool, is_time64: bool) -> Result<i32> {
        let &[fd, buffer] = argv else { unreachable!() };
        let file = Self::get_fd_file(emu, fd);
        if file.is_none() && !is_standard_fd(fd) {
            return Self::fail_with_errno(emu, EBADF);
        }
        let size = file.map_or(Ok(0), |file| file.borrow_mut().get_size())?;
        api::mem_write(emu, buffer, &render_stat(size, is_size64, is_time64)?)?;
        Ok(0)
    }

    #[apihook("_fstat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _fstat(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_fd(emu, argv, false, is_time64)
    }

    #[apihook("_fstati64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _fstati64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_fd(emu, argv, true, is_time64)
    }

    #[apihook("_fstat64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _fstat64(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        Self::stat_fd(emu, argv, true, true)
    }

    /// Write one search result. Return false when the search has no more results.
    fn write_find_entry(
        emu: &mut WindowsEmulator,
        entry: Option<(String, bool)>,
        fileinfo: u64,
    ) -> Result<bool> {
        let Some((name, is_dir)) = entry else { return Ok(false) };
        api::mem_write(emu, fileinfo, &render_finddata(&name, is_dir, emu.is_x64()))?;
        Ok(true)
    }

    #[apihook("_findfirst", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _findfirst(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[filespec, fileinfo] = argv else { unreachable!() };
        if filespec == 0 || fileinfo == 0 {
            return Ok(Self::fail_with_errno(emu, EINVAL)?.into());
        }
        let pattern = api::read_string(emu, filespec)?;
        ctx.args.at(0).set_display(&pattern);
        let mut search = emu.fileman.find_matching_entries(&pattern).into_iter();
        if !Self::write_find_entry(emu, search.next(), fileinfo)? {
            return Ok(Self::fail_with_errno(emu, ENOENT)?.into());
        }
        let handle = emu.handle_allocator.allocate_handle();
        state(emu).find_searches.insert(handle, search);
        Ok(handle as i64)
    }

    #[apihook("_findnext", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _findnext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[handle, fileinfo] = argv else { unreachable!() };
        let search = state(emu).find_searches.get_mut(&handle);
        let Some(search) = search.filter(|_| fileinfo != 0) else {
            return Self::fail_with_errno(emu, EINVAL);
        };
        let entry = search.next();
        if !Self::write_find_entry(emu, entry, fileinfo)? {
            return Self::fail_with_errno(emu, ENOENT);
        }
        Ok(0)
    }

    #[apihook("_findclose", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _findclose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        if state(emu).find_searches.remove(&argv[0]).is_none() {
            return Self::fail_with_errno(emu, ENOENT);
        }
        Ok(0)
    }

    #[apihook("_stat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _stat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_file(emu, argv, ctx, 1, false, is_time64)
    }

    #[apihook("_stati64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _stati64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_file(emu, argv, ctx, 1, true, is_time64)
    }

    #[apihook("_stat64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _stat64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::stat_file(emu, argv, ctx, 1, true, true)
    }

    #[apihook("_wstat", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wstat(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_file(emu, argv, ctx, 2, false, is_time64)
    }

    #[apihook("_wstati64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wstati64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let is_time64 = emu.is_x64();
        Self::stat_file(emu, argv, ctx, 2, true, is_time64)
    }

    #[apihook("_wstat64", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _wstat64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::stat_file(emu, argv, ctx, 2, true, true)
    }

    #[apihook("_access", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _access(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::access_path(emu, argv, 1, ctx)
    }

    #[apihook("_waccess", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn _waccess(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::access_path(emu, argv, 2, ctx)
    }

    /// Return 0 when the file or directory exists, else -1 with errno set. The mode is 0 (existence), 2 (write), 4 (read)
    /// or 6 (read and write).
    fn access_path(emu: &mut WindowsEmulator, argv: &[u64], width: usize, ctx: &ApiContext) -> Result<i32> {
        let &[path, mode] = argv else { unreachable!() };
        if path == 0 || mode as u32 & !6 != 0 {
            return Self::fail_with_errno(emu, EINVAL);
        }
        let path = emu.read_mem_string(path, width, 0)?;
        ctx.args.at(0).set_display(&path);
        if !emu.fileman.is_directory(&path) && !emu.does_file_exist(&path) {
            return Self::fail_with_errno(emu, ENOENT);
        }
        Ok(0)
    }

    fn delete_file(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext, width: usize) -> Result<i32> {
        if argv[0] == 0 {
            return Self::fail_with_errno(emu, EINVAL);
        }
        let path = emu.read_mem_string(argv[0], width, 0)?;
        ctx.args.at(0).set_display(&path);
        if !emu.does_file_exist(&path) {
            return Self::fail_with_errno(emu, ENOENT);
        }
        FileManager::delete_file(emu, &path)?;
        Ok(0)
    }

    fn change_directory(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
        width: usize,
        is_removal: bool,
    ) -> Result<i32> {
        if argv[0] == 0 {
            return Self::fail_with_errno(emu, EINVAL);
        }
        let path = emu.read_mem_string(argv[0], width, 0)?;
        ctx.args.at(0).set_display(&path);
        if is_removal {
            FileManager::remove_directory(emu, &path)?;
        } else {
            FileManager::create_directory(emu, &path)?;
        }
        Ok(0)
    }

    #[apihook("_mkdir", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _mkdir(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::change_directory(emu, argv, ctx, 1, false)
    }

    #[apihook("_wmkdir", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wmkdir(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::change_directory(emu, argv, ctx, 2, false)
    }

    #[apihook("_rmdir", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _rmdir(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::change_directory(emu, argv, ctx, 1, true)
    }

    #[apihook("_wrmdir", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wrmdir(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::change_directory(emu, argv, ctx, 2, true)
    }

    #[apihook("rename", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn rename(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[oldname, newname] = argv else { unreachable!() };
        if oldname == 0 || newname == 0 {
            return Self::fail_with_errno(emu, EINVAL);
        }
        let old = api::read_string(emu, oldname)?;
        let new = api::read_string(emu, newname)?;
        ctx.args.at(0).set_display(&old);
        ctx.args.at(1).set_display(&new);
        if FileManager::move_file(emu, &old, &new)?.is_none() {
            return Self::fail_with_errno(emu, ENOENT);
        }
        Ok(0)
    }

    #[apihook("_unlink", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _unlink(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::delete_file(emu, argv, ctx, 1)
    }

    #[apihook("_wunlink", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wunlink(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::delete_file(emu, argv, ctx, 2)
    }

    #[apihook("remove", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn remove(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::delete_file(emu, argv, ctx, 1)
    }

    #[apihook("_wremove", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn _wremove(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::delete_file(emu, argv, ctx, 2)
    }

    #[apihook("fflush", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn fflush(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    /// Show the file handle of a stream from fopen, or 0x0.
    fn show_stream(emu: &mut WindowsEmulator, stream: u64) -> String {
        format!("{:#x}", state(emu).file_streams.get(&stream).copied().unwrap_or(0))
    }

    #[apihook("fseek", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn fseek(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[stream, offset, origin] = argv else { unreachable!() };
        ctx.args.at(0).set_display(Self::show_stream(emu, stream));
        Self::seek_stream(emu, stream, (offset as i32).into(), origin)
    }

    /// The offset takes two stack slots on x86 and one register on x64.
    #[apihook("_fseeki64", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn _fseeki64(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let (offset, origin) =
            if emu.ptr_size == 4 { (argv[2] << 32 | argv[1], argv[3]) } else { (argv[1], argv[2]) };
        ctx.args.at(0).set_display(Self::show_stream(emu, argv[0]));
        Self::seek_stream(emu, argv[0], offset as i64, origin)
    }

    /// The emulator does not keep the error and end-of-file indicators of a stream, so rewind only moves the file pointer to
    /// the start.
    #[apihook("rewind", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn rewind(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[stream] = argv else { unreachable!() };
        ctx.args.at(0).set_display(Self::show_stream(emu, stream));
        Self::seek_stream(emu, stream, 0, SEEK_SET.into())?;
        Ok(())
    }

    /// Move the file pointer of a stream from fopen. Return 0, or -1 on failure.
    fn seek_stream(emu: &mut WindowsEmulator, stream: u64, offset: i64, origin: u64) -> Result<i32> {
        let Some(file) = Self::get_stream_file(emu, stream) else { return Ok(-1) };
        let Some(position) = Self::get_position(&file, offset, origin)? else { return Ok(-1) };
        file.borrow_mut().seek(position, SEEK_SET)?;
        Ok(0)
    }

    /// Get the file object of a stream from fopen.
    fn get_stream_file(emu: &mut WindowsEmulator, stream: u64) -> Option<Shared<File>> {
        let handle = state(emu).file_streams.get(&stream).copied()?;
        FileManager::get_file_from_handle(emu, handle)
    }

    #[apihook("fgetpos", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fgetpos(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[stream, pos] = argv else { unreachable!() };
        let Some(file) = Self::get_stream_file(emu, stream).filter(|_| pos != 0) else {
            return Self::fail_with_errno(emu, EINVAL);
        };
        let position = file.borrow().tell();
        api::write_qword(emu, pos, position)?;
        Ok(0)
    }

    #[apihook("fsetpos", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fsetpos(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[stream, pos] = argv else { unreachable!() };
        if pos == 0 {
            return Self::fail_with_errno(emu, EINVAL);
        }
        let offset = emu.read_u64(pos)? as i64;
        Self::seek_stream(emu, stream, offset, SEEK_SET.into())
    }

    #[apihook("ftell", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn ftell(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[stream] = argv else { unreachable!() };
        ctx.args.at(0).set_display(Self::show_stream(emu, stream));
        Ok(Self::get_stream_file(emu, stream).map_or(-1, |file| file.borrow().tell() as i64))
    }

    #[apihook("fread", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn fread(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[buffer, size, count, stream] = argv else { unreachable!() };
        ctx.args.at(3).set_display(Self::show_stream(emu, stream));
        if buffer == 0 || size == 0 || count == 0 {
            return Ok(0);
        }
        let Some(file) = Self::get_stream_file(emu, stream) else { return Ok(0) };
        let Ok(total) = i64::try_from(u128::from(size) * u128::from(count)) else {
            bail!(Value, "cannot fit 'int' into an index-sized integer");
        };
        let data = FileManager::read_file(emu, &file, total, buffer)?;
        if data.is_empty() {
            return Ok(0);
        }
        api::mem_write(emu, buffer, &data)?;
        Ok(data.len() as u64 / size)
    }

    /// A stream that is not from fopen, such as stdin, is at end of file.
    #[apihook("fgets", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn fgets(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[str, numChars, stream] = argv else { unreachable!() };
        let count = numChars as i32;
        let file = Self::get_stream_file(emu, stream).filter(|_| str != 0 && count > 1);
        let Some(file) = file else { return Ok(0) };
        let position = file.borrow().tell();
        let mut data = file.borrow_mut().get_data((count - 1).into(), false)?;
        if data.is_empty() {
            return Ok(0);
        }
        if let Some(newline) = data.iter().position(|c| *c == b'\n') {
            data.truncate(newline + 1);
        }
        file.borrow_mut().seek((position + data.len() as u64) as i64, SEEK_SET)?;
        ctx.args.at(0).set_display(decode_ansi(&data));
        data.push(0);
        api::mem_write(emu, str, &data)?;
        Ok(str)
    }

    /// A stream that is not from fopen, such as stdin, is at end of file.
    #[apihook("fgetc", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn fgetc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[stream] = argv else { unreachable!() };
        let Some(file) = Self::get_stream_file(emu, stream) else { return Ok(-1) };
        let data = file.borrow_mut().get_data(1, false)?;
        Ok(data.first().map_or(-1, |c| (*c).into()))
    }

    #[apihook("getc", argc = 1, conv = arch::CALL_CONV_CDECL)]
    fn getc(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        Self::fgetc(emu, argv, ctx)
    }

    /// Only the character that was read last can go back, because the stream has no pushback buffer.
    #[apihook("ungetc", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn ungetc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[c, stream] = argv else { unreachable!() };
        let file = Self::get_stream_file(emu, stream).filter(|_| c as u32 != u32::MAX);
        let Some(file) = file else { return Ok(-1) };
        let mut file = file.borrow_mut();
        let Some(previous) = file.tell().checked_sub(1) else { return Ok(-1) };
        file.seek(previous as i64, SEEK_SET)?;
        if file.get_data(1, false)? != [c as u8] {
            return Ok(-1);
        }
        file.seek(previous as i64, SEEK_SET)?;
        Ok((c as u8).into())
    }

    #[apihook("fwrite", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn fwrite(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[buffer, size, count, stream] = argv else { unreachable!() };
        if buffer == 0 || size == 0 || count == 0 {
            return Ok(0);
        }
        let total = usize::try_from(u128::from(size) * u128::from(count)).unwrap_or(usize::MAX);
        let data = emu.mem_read(buffer, total)?;
        match Self::write_stream(emu, stream, &data, buffer)? {
            Some(handle) => {
                let start: String = data.iter().take(0x10).map(|byte| format!("{byte:02x}")).collect();
                ctx.args.at(0).set_display(format!("{buffer:#x} ({start})"));
                ctx.args.at(3).set_display(format!("{handle:#x}"));
            }
            None => ctx.args.at(0).set_display(decode_ansi(&data)),
        }
        Ok(count)
    }

    /// Append `data` to the file that `stream` writes to. Return the file handle, or `None` when the stream has no file.
    fn write_stream(emu: &mut WindowsEmulator, stream: u64, data: &[u8], buffer: u64) -> Result<Option<u64>> {
        let Some(file) = Self::get_stream_file(emu, stream) else { return Ok(None) };
        FileManager::write_file(emu, &file, data, buffer, true)?;
        Ok(state(emu).file_streams.get(&stream).copied())
    }

    #[apihook("fputc", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fputc(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u8> {
        let &[c, stream] = argv else { unreachable!() };
        let c = c as u8;
        ctx.args.at(0).set_display(Self::show_char(c));
        Self::write_stream(emu, stream, &[c], 0)?;
        Ok(c)
    }

    #[apihook("fputs", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fputs(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[str, stream] = argv else { unreachable!() };
        let data = Self::read_cstr(emu, str, 0, 1)?;
        ctx.args.at(0).set_display(decode_ansi(&data));
        Self::write_stream(emu, stream, &data, str)?;
        Ok(0)
    }

    #[apihook("fputwc", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fputwc(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u16> {
        let &[c, stream] = argv else { unreachable!() };
        let c = c as u16;
        let text = String::from_utf16_lossy(&[c]);
        ctx.args.at(0).set_display(&text);
        Self::write_stream(emu, stream, &encode_ansi(&text), 0)?;
        Ok(c)
    }

    #[apihook("fputws", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn fputws(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[str, stream] = argv else { unreachable!() };
        let text = api::read_wide_string(emu, str)?;
        ctx.args.at(0).set_display(&text);
        Self::write_stream(emu, stream, &encode_ansi(&text), str)?;
        Ok(0)
    }

    #[apihook("_fullpath", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _fullpath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[absPath, relPath, maxLength] = argv else { unreachable!() };
        let relative =
            if relPath == 0 { String::new() } else { decode_ansi(&Self::read_cstr(emu, relPath, 0, 1)?) };
        ctx.args.at(1).set_display(&relative);
        let path = if relative.is_empty() { "." } else { &relative };
        let full = encode_ansi(&format!("{}\0", get_full_path(&emu.get_cd(), path)));
        let mut buffer = absPath;
        if buffer == 0 {
            buffer = emu.heap_alloc(full.len() as u64, "HeapAlloc")?;
        } else if full.len() as u64 > maxLength {
            return Ok(0);
        }
        api::mem_write(emu, buffer, &full)?;
        Ok(buffer)
    }

    fn read_path_part(emu: &mut WindowsEmulator, address: u64, width: usize) -> Result<Option<String>> {
        if address == 0 {
            return Ok(None);
        }
        let data = Self::read_cstr(emu, address, 0, width)?;
        Ok(Some(api::decode_string(&data, width)?))
    }

    fn write_path_part(emu: &mut WindowsEmulator, address: u64, text: &str, width: usize) -> Result<()> {
        api::mem_write(emu, address, &api::encode_string(&format!("{text}\0"), width)?)
    }

    /// Join the parts as _makepath_s does. `size` is `None` for _makepath, which does not check the buffer.
    fn make_path(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        path: u64,
        size: Option<u64>,
        parts: &[u64],
        width: usize,
    ) -> Result<u32> {
        if path == 0 || size == Some(0) {
            return Ok(EINVAL);
        }
        let mut texts = [const { String::new() }; 4];
        for (text, address) in texts.iter_mut().zip(parts) {
            *text = Self::read_path_part(emu, *address, width)?.unwrap_or_default();
        }
        let [drive, directory, name, extension] = &texts;
        let made = get_made_path(drive, directory, name, extension);
        ctx.args.at(0).set_display(&made);
        if size.is_some_and(|size| count_chars(&made) as u64 >= size) {
            Self::write_path_part(emu, path, "", width)?;
            return Ok(ERANGE);
        }
        Self::write_path_part(emu, path, &made, width)?;
        Ok(0)
    }

    fn split_path(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        path: u64,
        outputs: &[u64],
        width: usize,
    ) -> Result<()> {
        let text = Self::read_path_part(emu, path, width)?.unwrap_or_default();
        ctx.args.at(0).set_display(&text);
        for (address, part) in outputs.iter().zip(get_split_path(&text)) {
            if *address != 0 {
                Self::write_path_part(emu, *address, part, width)?;
            }
        }
        Ok(())
    }

    /// Split as _splitpath_s and _wsplitpath_s do. `outputs` holds a buffer and its size in characters for each part. Clear
    /// all the buffers on error.
    fn split_path_s(
        emu: &mut WindowsEmulator,
        ctx: &ApiContext,
        path: u64,
        outputs: &[u64],
        width: usize,
    ) -> Result<u32> {
        let (buffers, _) = outputs.as_chunks::<2>();
        let text = Self::read_path_part(emu, path, width)?;
        let is_valid = buffers.iter().all(|[address, size]| (*address != 0) == (*size != 0));
        let result = match text.filter(|_| is_valid) {
            None => EINVAL,
            Some(text) => {
                ctx.args.at(0).set_display(&text);
                let parts = get_split_path(&text);
                let fits = |([address, size], part): (&[u64; 2], &str)| {
                    *address == 0 || (count_chars(part) as u64) < *size
                };
                if buffers.iter().zip(parts).all(fits) {
                    for ([address, _], part) in buffers.iter().zip(parts) {
                        if *address != 0 {
                            Self::write_path_part(emu, *address, part, width)?;
                        }
                    }
                    return Ok(0);
                }
                ERANGE
            }
        };
        for [address, size] in buffers {
            if *address != 0 && *size != 0 {
                Self::write_path_part(emu, *address, "", width)?;
            }
        }
        Ok(result)
    }

    #[apihook("_makepath", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _makepath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::make_path(emu, ctx, argv[0], None, &argv[1..], 1)?;
        Ok(())
    }

    #[apihook("_wmakepath", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _wmakepath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::make_path(emu, ctx, argv[0], None, &argv[1..], 2)?;
        Ok(())
    }

    #[apihook("_makepath_s", argc = 6, conv = arch::CALL_CONV_CDECL)]
    fn _makepath_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::make_path(emu, ctx, argv[0], Some(argv[1]), &argv[2..], 1)
    }

    #[apihook("_wmakepath_s", argc = 6, conv = arch::CALL_CONV_CDECL)]
    fn _wmakepath_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::make_path(emu, ctx, argv[0], Some(argv[1]), &argv[2..], 2)
    }

    #[apihook("_splitpath", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _splitpath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::split_path(emu, ctx, argv[0], &argv[1..], 1)
    }

    #[apihook("_wsplitpath", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _wsplitpath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::split_path(emu, ctx, argv[0], &argv[1..], 2)
    }

    #[apihook("_splitpath_s", argc = 9, conv = arch::CALL_CONV_CDECL)]
    fn _splitpath_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::split_path_s(emu, ctx, argv[0], &argv[1..], 1)
    }

    #[apihook("_wsplitpath_s", argc = 9, conv = arch::CALL_CONV_CDECL)]
    fn _wsplitpath_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::split_path_s(emu, ctx, argv[0], &argv[1..], 2)
    }

    #[apihook("signal", argc = 2, conv = arch::CALL_CONV_CDECL)]
    fn signal(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[sig, func] = argv else { unreachable!() };
        let Some(signal) = get_signal(sig) else { return Ok(SIG_ERR) };
        Ok(state(emu).signal_handlers.insert(signal, func).unwrap_or(SIG_DFL) as i64)
    }

    /// A signal without a handler ends the process, as the default action does.
    #[apihook("raise", argc = 1, conv = arch::CALL_CONV_CDECL)]
    async fn raise_(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<i32> {
        let &[sig] = &argv[..] else { unreachable!() };
        let Some(signal) = get_signal(sig) else {
            return Self::fail_with_errno(co.emu(), EINVAL);
        };
        let handlers = &mut state(co.emu()).signal_handlers;
        let action = handlers.get(&signal).copied().unwrap_or(SIG_DFL);
        match action {
            SIG_IGN => {}
            SIG_DFL => co.emu().exit_process()?,
            _ => {
                handlers.insert(signal, SIG_DFL);
                let args = [sig, FPE_EXPLICITGEN];
                co.guest_call(action, if signal == SIGFPE { &args } else { &args[..1] }).await;
            }
        }
        Ok(0)
    }
}
