//! Constants and helpers of the Windows emulator.
use std::{path::Path, sync::LazyLock};

use chrono::{DateTime, Utc};
use regex::Regex;

use crate::{bail, errors::Result};

/// Access bits of the GDT descriptors that the emulator builds for protected mode.
#[allow(non_snake_case, non_upper_case_globals)]
pub mod GDT_ACCESS_BITS {
    pub const ProtMode32: u64 = 0x4;
    pub const PresentBit: u64 = 0x80;
    pub const Ring3: u64 = 0x60;
    pub const Ring0: u64 = 0;
    pub const DataWritable: u64 = 0x2;
    pub const CodeReadable: u64 = 0x2;
    pub const DirectionConformingBit: u64 = 0x4;
    pub const Code: u64 = 0x18;
    pub const Data: u64 = 0x10;
}

/// Flags of the GDT descriptors.
#[allow(non_snake_case, non_upper_case_globals)]
pub mod GDT_FLAGS {
    pub const Ring3: u64 = 0x3;
    pub const Ring0: u64 = 0;
}

/// The machine setup allocates memory from this base, so that the input image can use its preferred base.
/// On x86, the container image must fit between this base and `TEB_ADDRESS_X86`.
pub const MACHINE_BASE: u64 = 0x7D00_0000;
// The user mode addresses of the first TEB and the first PEB in 32-bit Windows.
// x64 uses them too, because the GS base comes from a 32-bit GDT descriptor. The x64 TEB is two pages, because
// TEB.TlsSlots is at offset 0x1480, so it starts one page lower and ends at the PEB.
pub const TEB_ADDRESS_X86: u64 = 0x7FFD_E000;
pub const TEB_ADDRESS_AMD64: u64 = 0x7FFD_D000;
pub const PEB_ADDRESS: u64 = 0x7FFD_F000;

pub const EMU_RESERVED: u64 = 0xFEED_F000;
pub const EMU_RESERVE_SIZE: u64 = 0x4000;

pub const EMU_RESERVED_END: u64 = EMU_RESERVED + EMU_RESERVE_SIZE;
pub const EMU_RETURN_ADDR: u64 = EMU_RESERVED;
pub const EXIT_RETURN_ADDR: u64 = EMU_RETURN_ADDR + 1;
pub const GUEST_CALLBACK_RETURN_ADDR: u64 = EMU_RETURN_ADDR + 8;

/// The emulated system booted one day before emulation starts.
pub const START_TICK_COUNT: u64 = 24 * 60 * 60 * 1000;

/// The FILETIME value of 1970-01-01T00:00:00Z.
pub const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// Get the name of a host file without its directory.
pub fn get_host_file_name(path: &str) -> String {
    Path::new(path).file_name().unwrap_or_default().to_string_lossy().into_owned()
}

/// Return a time as a FILETIME value, in 100 ns units since 1601.
pub fn get_filetime(when: &DateTime<Utc>) -> i64 {
    when.timestamp_micros() * 10 + FILETIME_UNIX_EPOCH
}

/// Return a FILETIME value as a time in UTC.
///
/// # Errors
/// `EmuError::Value` if the highest bit is set.
pub fn get_datetime_from_filetime(filetime: u64) -> Result<DateTime<Utc>> {
    let time = i64::try_from(filetime).ok();
    let time =
        time.and_then(|time| DateTime::from_timestamp_micros((time - FILETIME_UNIX_EPOCH).div_euclid(10)));
    let Some(time) = time else { bail!(Value, "the FILETIME {filetime:#x} is out of range") };
    Ok(time)
}

/// An MSVC-decorated non-static member function: after the qualified name, an access code, the this-pointer
/// qualifiers and the calling convention E (__thiscall).
pub static THISCALL_MEMBER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^\?.*@@[ABEFIJMNQRUV][FI]*[ABCD]E").expect("the pattern is valid"));

/// DLL and API set name prefixes, and the modules that have handlers for their functions.
/// `get_dll_hosts` uses the first prefix that matches. When the functions of a set are in more than one module, the
/// main module is first.
pub const DLL_HOSTS: &[(&[&str], &[&str])] = &[
    (
        &[
            "api-ms-win-crt",
            "api-ms-win-core-crt",
            "vcruntime",
            "ucrtbased",
            "ucrtbase",
            "msvcr",
            "msvcp",
            "crtdll",
        ],
        &["msvcrt"],
    ),
    (&["wsock32"], &["wsock32", "ws2_32"]),
    (&["shfolder"], &["shell32"]),
    (&["icmp"], &["iphlpapi"]),
    (
        &["ext-ms-win-ntuser", "ext-ms-win-rtcore-ntuser", "api-ms-win-rtcore-ntuser", "api-ms-win-ntuser-"],
        &["user32"],
    ),
    (&["ext-ms-win-gdi", "ext-ms-win-rtcore-gdi"], &["gdi32"]),
    (&["api-ms-win-eventing", "api-ms-win-service", "api-ms-win-security"], &["advapi32"]),
    (&["api-ms-win-shell-", "api-ms-win-core-commandlinetoargv", "ext-ms-win-shell32-"], &["shell32"]),
    (&["api-ms-win-shcore-obsolete"], &["shell32", "shlwapi"]),
    (&["api-ms-win-core-shlwapi"], &["shlwapi"]),
    (&["api-ms-win-core-com-l", "ext-ms-win-com-ole32", "ext-ms-win-ole32-"], &["ole32"]),
    (&["api-ms-win-core-winrt"], &["combase"]),
    (&["api-ms-win-core-string-l2"], &["user32"]),
    (&["api-ms-win-mm-"], &["winmm"]),
    (&["api-ms-win-core-version"], &["version"]),
    (&["api-ms-win-core-processthreads"], &["kernel32", "advapi32"]),
    (&["api-ms-win-core-libraryloader", "api-ms-win-core-stringansi"], &["kernel32", "user32"]),
    (&["api-ms-win-core", "api-ms-win-appmodel-"], &["kernel32"]),
    (&["ext-ms-win-session-wtsapi32"], &["wtsapi32"]),
    (&["ext-ms-win-setupapi-"], &["setupapi"]),
    (&["sspicli"], &["secur32"]),
    (&["kernelbase"], &["kernelbase", "kernel32"]),
    (&["ntoskrnl"], &["ntoskrnl", "msvcrt"]),
];

/// Get the modules that have handlers for the functions of a DLL or API set.
///
/// A DLL that is not in `DLL_HOSTS` has its own handlers.
pub fn get_dll_hosts(name: &str) -> Vec<&str> {
    let lower = name.to_lowercase();
    for (prefixes, hosts) in DLL_HOSTS {
        if prefixes.iter().any(|prefix| lower.starts_with(prefix)) {
            return hosts.to_vec();
        }
    }
    vec![name]
}

/// Get the main module that has handlers for a DLL or API set.
pub fn normalize_dll_name(name: &str) -> &str {
    get_dll_hosts(name)[0]
}
