//! Functions of the standard library of Python whose exact results the emulator depends on.
//!
//! The report and the command line show the results of these functions, so they follow CPython 3.13 for each input,
//! also for input that is not valid.
pub mod argparse;
mod bytes_io;
pub mod datetime;
pub mod fnmatch;
pub mod format;
pub mod json;
pub mod ntpath;
pub mod number;
pub mod pathlib;
pub mod posixpath;
pub mod repr;
pub mod shlex;
mod strftime;
pub mod subprocess;
pub mod textwrap;
pub mod urllib;
mod value;

pub use bytes_io::{BytesIO, SEEK_CUR, SEEK_END, SEEK_SET};
pub use number::{parse_float, parse_int, parse_int_with_prefix, to_decimal};
pub use repr::{repr_float, repr_str};
pub use value::Value;

/// Split at the first separator: `str.partition`.
pub fn partition<'a>(text: &'a str, separator: &'a str) -> (&'a str, &'a str, &'a str) {
    match text.find(separator) {
        Some(at) => (&text[..at], &text[at..at + separator.len()], &text[at + separator.len()..]),
        None => (text, "", ""),
    }
}

/// Split at the last separator: `str.rpartition`.
pub fn rpartition<'a>(text: &'a str, separator: &'a str) -> (&'a str, &'a str, &'a str) {
    match text.rfind(separator) {
        Some(at) => (&text[..at], &text[at..at + separator.len()], &text[at + separator.len()..]),
        None => ("", "", text),
    }
}
