//! The configuration of the emulator.
//!
//! The JSON schema of [`SpeakeasyConfig`] gives the command line flags of the fields (see `cli_config`). The comment of a
//! field is the help text of its flag, and a field with `schemars(skip)` has no flag.
use std::{net::Ipv4Addr, sync::LazyLock};

use chrono::{DateTime, Utc};
use indexmap::IndexMap;
use regex::Regex;
use schemars::JsonSchema;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned, de::Error as _};
use serde_json::{Value, json};
use smart_default::SmartDefault;

use crate::{
    errors::{EmuError, Result},
    report_types::hex_int,
    string_enum,
    util::parse_integer,
    winenv::defs::windows::windows::convert_sid_str_to_struct,
};

const DEFAULT_ENV: &[(&str, &str)] = &[
    ("comspec", "C:\\Windows\\system32\\cmd.exe"),
    ("systemroot", "C:\\Windows"),
    ("windir", "C:\\Windows"),
    ("temp", "C:\\Windows\\temp"),
    ("tmp", "C:\\Windows\\temp"),
    ("userprofile", "C:\\Users\\speakeasy_user"),
    ("systemdrive", "C:"),
    ("allusersprofile", "C:\\ProgramData"),
    ("programdata", "C:\\ProgramData"),
    ("programfiles", "C:\\Program Files"),
    ("commonprogramfiles", "C:\\Program Files\\Common Files"),
    ("public", "C:\\Users\\Public"),
    ("appdata", "C:\\Users\\speakeasy_user\\AppData\\Roaming"),
    ("localappdata", "C:\\Users\\speakeasy_user\\AppData\\Local"),
    ("homedrive", "C:"),
    ("homepath", "\\Users\\speakeasy_user"),
    ("username", "speakeasy_user"),
    ("computername", "speakeasy_host"),
    (
        "path",
        "C:\\Windows\\system32;C:\\Windows;C:\\Windows\\System32\\Wbem;C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\",
    ),
    ("pathext", ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC"),
    ("os", "Windows_NT"),
    ("number_of_processors", "2"),
];

const DEFAULT_PROCESSES: &[(&str, u64, &str)] = &[
    ("smss", 0x05000000, "C:\\Windows\\system32\\smss.exe"),
    ("csrss", 0x05510000, "C:\\Windows\\system32\\csrss.exe"),
    ("wininit", 0x05520000, "C:\\Windows\\system32\\wininit.exe"),
    ("services", 0x05530000, "C:\\Windows\\system32\\services.exe"),
    ("lsass", 0x05540000, "C:\\Windows\\system32\\lsass.exe"),
    ("winlogon", 0x05550000, "C:\\Windows\\system32\\winlogon.exe"),
    ("svchost", 0x05560000, "C:\\Windows\\system32\\svchost.exe"),
    ("outlook", 0x05590000, "C:\\Windows\\system32\\outlook.exe"),
    ("explorer", 0x05570000, "C:\\Windows\\explorer.exe"),
];

/// The name, base address and path of a module, and the names of its driver object and device object.
type SystemModule = (&'static str, u64, &'static str, Option<(&'static str, &'static str)>);

const DEFAULT_SYSTEM_MODULES: &[SystemModule] = &[
    ("ntoskrnl", 0x803d0000, "C:\\Windows\\system32\\ntoskrnl.exe", None),
    ("hal", 0xc1000000, "C:\\Windows\\system32\\hal.dll", None),
    ("ntfs", 0xc2000000, "C:\\Windows\\system32\\drivers\\ntfs.sys", None),
    ("netio", 0xd4000000, "C:\\Windows\\system32\\drivers\\netio.sys", None),
    (
        "volmgr",
        0xc6000000,
        "C:\\Windows\\system32\\drivers\\volmgr.sys",
        Some(("\\Driver\\volmgr", "\\Device\\HarddiskVolume1")),
    ),
    (
        "disk",
        0xc3000000,
        "C:\\Windows\\system32\\drivers\\disk.sys",
        Some(("\\Driver\\Disk", "\\Device\\Harddisk0\\DR0")),
    ),
    (
        "tcpip",
        0xc4000000,
        "C:\\Windows\\system32\\drivers\\tcpip.sys",
        Some(("\\Driver\\Tcpip", "\\Device\\Tcp")),
    ),
    (
        "ndis",
        0xc7000000,
        "C:\\Windows\\system32\\drivers\\ndis.sys",
        Some(("\\Driver\\Ndis", "\\Device\\Ndis")),
    ),
];

const DEFAULT_USER_MODULES: &[(&str, u64, &str)] = &[
    ("ntdll", 0x7c000000, "C:\\Windows\\system32\\ntdll.dll"),
    ("kernel32", 0x77000000, "C:\\Windows\\system32\\KERNEL32.DLL"),
    ("kernelbase", 0x6f000000, "C:\\Windows\\system32\\KERNELBASE.dll"),
    ("ws2_32", 0x78c00000, "C:\\Windows\\system32\\ws2_32.dll"),
    ("wininet", 0x7bc00000, "C:\\Windows\\system32\\wininet.dll"),
    ("winhttp", 0x7ba00000, "C:\\Windows\\system32\\winhttp.dll"),
    ("advapi32", 0x78000000, "C:\\Windows\\system32\\advapi32.dll"),
    ("psapi", 0x71000000, "C:\\Windows\\system32\\psapi.dll"),
    ("user32", 0x77d10000, "C:\\Windows\\system32\\user32.dll"),
    ("gdi32", 0x77e10000, "C:\\Windows\\system32\\gdi32.dll"),
    ("msvcrt", 0x77f10000, "C:\\Windows\\system32\\msvcrt.dll"),
    ("dnsapi", 0x78f10000, "C:\\Windows\\system32\\dnsapi.dll"),
    ("shlwapi", 0x67000000, "C:\\Windows\\system32\\shlwapi.dll"),
    ("advpack", 0x68f00000, "C:\\Windows\\system32\\advpack.dll"),
    ("dbghelp", 0x62000000, "C:\\Windows\\system32\\dbghelp.dll"),
    ("shell32", 0x69000000, "C:\\Windows\\system32\\shell32.dll"),
    ("WTSAPI32", 0x63000000, "C:\\Windows\\system32\\WTSAPI32.dll"),
    ("CRYPT32", 0x58000000, "C:\\Windows\\system32\\CRYPT32.dll"),
    ("mscoree", 0x53000000, "C:\\Windows\\system32\\mscoree.dll"),
    ("urlmon", 0x54500000, "C:\\Windows\\system32\\urlmon.dll"),
    ("riched32", 0x56500000, "C:\\Windows\\system32\\riched32.dll"),
    ("userenv", 0x76500000, "C:\\Windows\\system32\\userenv.dll"),
    ("ole32", 0x65500000, "C:\\Windows\\system32\\ole32.dll"),
    ("gdiplus", 0x75500000, "C:\\Windows\\system32\\gdiplus.dll"),
    ("setupapi", 0x55500000, "C:\\Windows\\system32\\setupapi.dll"),
    ("NETAPI32", 0x54400000, "C:\\Windows\\system32\\NETAPI32.dll"),
    ("rpcrt4", 0x53300000, "C:\\Windows\\system32\\Rpcrt4.dll"),
    ("linkinfo", 0x63300000, "C:\\Windows\\system32\\linkinfo.dll"),
    ("EhStorShell", 0x73300000, "C:\\Windows\\system32\\EhStorShell.dll"),
    ("comctl32", 0x5f500000, "C:\\Windows\\system32\\comctl32.dll"),
    ("secur32", 0x5f600000, "C:\\Windows\\system32\\secur32.dll"),
    ("KtmW32", 0x5f700000, "C:\\Windows\\system32\\KtmW32.dll"),
    ("oleaut32", 0x5f800000, "C:\\Windows\\system32\\oleaut32.dll"),
    ("bcrypt", 0x5f900000, "C:\\Windows\\system32\\bcrypt.dll"),
    ("ncrypt", 0x5fa00000, "C:\\Windows\\system32\\ncrypt.dll"),
    ("netutils", 0x5fb00000, "C:\\Windows\\system32\\netutils.dll"),
    ("wkscli", 0x5fc00000, "C:\\Windows\\system32\\wkscli.dll"),
    ("iphlpapi", 0x5fd00000, "C:\\Windows\\system32\\iphlpapi.dll"),
    ("sfc_os", 0x5fe00000, "C:\\Windows\\system32\\sfc_os.dll"),
    ("winmm", 0x5ff00000, "C:\\Windows\\system32\\winmm.dll"),
    ("bcryptprimitives", 0x60000000, "C:\\Windows\\system32\\bcryptprimitives.dll"),
    ("version", 0x60100000, "C:\\Windows\\system32\\version.dll"),
];

fn get_default_symlinks() -> Vec<SymlinkConfig> {
    parse_default(json!([
        {
            "name": "\\??\\C:",
            "target": "\\Device\\HarddiskVolume1"
        },
        {
            "name": "\\??\\PhysicalDrive0",
            "target": "\\Device\\Harddisk0\\DR0"
        }
    ]))
}

fn get_default_drives() -> Vec<DriveConfig> {
    parse_default(json!([
        {
            "root_path": "C:\\",
            "drive_type": "DRIVE_FIXED",
            "volume_guid_path": "\\\\?\\Volume{bb1d6623-5e53-11ea-a949-100000000001}\\"
        },
        {
            "root_path": "D:\\",
            "drive_type": "DRIVE_CDROM",
            "volume_guid_path": "\\\\?\\Volume{bb1d6623-5e53-11ea-a949-100000000002}\\"
        },
        {
            "root_path": "E:\\",
            "drive_type": "DRIVE_REMOTE",
            "volume_guid_path": "\\\\?\\Volume{bb1d6623-5e53-11ea-a949-100000000003}\\"
        },
        {
            "root_path": "F:\\",
            "drive_type": "DRIVE_REMOVABLE",
            "volume_guid_path": "\\\\?\\Volume{bb1d6623-5e53-11ea-a949-100000000004}\\"
        }
    ]))
}

fn get_default_files() -> Vec<FileEntry> {
    parse_default(json!([
        {
            "mode": "full_path",
            "emu_path": "c:\\programdata\\mydir\\myfile.bin",
            "byte_fill": {
                "byte": "0x41",
                "size": 512
            }
        },
        {
            "mode": "full_path",
            "emu_path": "c:\\Windows\\system32\\cmd.exe",
            "path": "$ROOT$/resources/files/default.bin"
        },
        {
            "mode": "full_path",
            "emu_path": "c:\\Windows\\system32\\svchost.exe",
            "path": "$ROOT$/resources/files/default.bin"
        },
        {
            "mode": "by_ext",
            "ext": "exe",
            "path": "$ROOT$/resources/files/default.bin"
        },
        {
            "mode": "by_ext",
            "ext": "txt",
            "path": "$ROOT$/resources/files/default.bin"
        },
        {
            "mode": "full_path",
            "emu_path": "\\\\.\\pipe*",
            "path": "$ROOT$/resources/web/stager.bin"
        }
    ]))
}

fn get_default_registry_keys() -> Vec<RegistryKeyConfig> {
    parse_default(json!([
        {
            "path": "HKEY_LOCAL_MACHINE\\System\\CurrentControlSet\\Services\\usbsamp",
            "values": [
                {
                    "name": "DisplayName",
                    "type": "REG_SZ",
                    "data": "An example service"
                },
                {
                    "name": "Start",
                    "type": "REG_DWORD",
                    "data": "0x00000003"
                }
            ]
        },
        {
            "path": "HKEY_CLASSES_ROOT\\Interface\\{b196b287-bab4-101a-b69c-00aa00341d07}",
            "values": [
                {
                    "name": "default",
                    "type": "REG_SZ",
                    "data": "IEnumConnections"
                }
            ]
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall",
            "values": [
                {
                    "name": "default",
                    "type": "REG_SZ",
                    "data": "IEnumConnections"
                }
            ]
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Windows",
            "values": []
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Svchost",
            "values": [
                {
                    "name": "netsvcs",
                    "type": "REG_MULTI_SZ",
                    "data": "AeLookupSvc\0BITS\0Browser\0CertPropSvc\0EventSystem\0gpsvc\0iphlpsvc\0LanmanServer\0ProfSvc\0Schedule\0SENS\0ShellHWDetection\0Themes\0Winmgmt\0wuauserv"
                },
                {
                    "name": "LocalService",
                    "type": "REG_MULTI_SZ",
                    "data": "nsi\0W32Time\0WinHttpAutoProxySvc"
                }
            ]
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\SOFTWARE\\Classes",
            "values": []
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "values": []
        },
        {
            "path": "HKEY_LOCAL_MACHINE\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "values": []
        },
        {
            "path": "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run",
            "values": []
        },
        {
            "path": "HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce",
            "values": []
        }
    ]))
}

fn get_default_dns_names() -> IndexMap<String, String> {
    parse_default(json!({
        "speakeasy_host": "127.0.0.1",
        "default": "10.1.2.3",
        "google.com": "8.8.8.8",
        "localhost": "127.0.0.1"
    }))
}

fn get_default_dns_txt() -> Vec<DnsTxtConfig> {
    parse_default(json!([
        {
            "name": "default",
            "path": "$ROOT$/resources/web/default.bin"
        }
    ]))
}

fn get_default_http_responses() -> Vec<HttpResponseConfig> {
    parse_default(json!([
        {
            "verb": "GET",
            "files": [
                {
                    "mode": "default",
                    "path": "$ROOT$/resources/web/default.bin"
                },
                {
                    "mode": "by_ext",
                    "ext": "gif",
                    "path": "$ROOT$/resources/web/decoy.gif"
                },
                {
                    "mode": "by_ext",
                    "ext": "jpg",
                    "path": "$ROOT$/resources/web/decoy.jpg"
                }
            ]
        }
    ]))
}

fn get_default_winsock_responses() -> Vec<FileEntry> {
    parse_default(json!([
        {
            "mode": "default",
            "path": "$ROOT$/resources/web/stager.bin"
        }
    ]))
}

fn get_default_adapters() -> Vec<NetworkAdapterConfig> {
    parse_default(json!([
        {
            "name": "{00000000-0000-0000-0000-000000000000}",
            "description": "Intel(R) PRO/1000 MT Network Connection",
            "mac_address": "00-13-CE-12-34-56",
            "type": "ethernet",
            "ip_address": "127.0.0.1",
            "subnet_mask": "255.0.0.0",
            "dhcp_enabled": true
        }
    ]))
}

fn get_default_env() -> IndexMap<String, String> {
    DEFAULT_ENV.iter().map(|(name, value)| (name.to_string(), value.to_string())).collect()
}

fn get_default_processes() -> Vec<ProcessConfig> {
    let make = |&(name, base_addr, path): &(&str, u64, &str)| ProcessConfig {
        name: name.to_owned(),
        base_addr,
        path: path.to_owned(),
        ..Default::default()
    };
    let system = ProcessConfig { pid: Some(4), ..make(&("System", 0x80000000, "[System Process]")) };
    let main = ProcessConfig {
        is_main_exe: Some(true),
        session: Some(1),
        ..make(&("main", 0x00400000, "C:\\Windows\\system32\\svchost.exe"))
    };
    [system].into_iter().chain(DEFAULT_PROCESSES.iter().map(make)).chain([main]).collect()
}

fn get_default_system_modules() -> Vec<SystemModuleConfig> {
    let make = |&(name, base_addr, path, driver): &SystemModule| SystemModuleConfig {
        name: name.to_owned(),
        base_addr,
        path: path.to_owned(),
        driver: driver.map(|(name, device)| DriverConfig {
            name: name.to_owned(),
            devices: vec![DeviceConfig { name: device.to_owned() }],
        }),
    };
    DEFAULT_SYSTEM_MODULES.iter().map(make).collect()
}

fn get_default_user_modules() -> Vec<UserModuleConfig> {
    let make = |&(name, base_addr, path): &(&str, u64, &str)| UserModuleConfig {
        name: name.to_owned(),
        base_addr,
        path: path.to_owned(),
    };
    DEFAULT_USER_MODULES.iter().map(make).collect()
}

fn parse_default<T: DeserializeOwned>(value: Value) -> T {
    serde_json::from_value(value).expect("the default is valid")
}

/// Parse an ISO 8601 time with a time zone, such as 2026-10-31T15:15:00Z.
pub fn parse_start_time(text: &str) -> Result<DateTime<Utc>> {
    let time = text.parse().map_err(|error| EmuError::Value(format!("start time {text:?}: {error}")))?;
    Ok(time)
}

fn read_start_time<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let text = String::deserialize(deserializer)?;
    parse_start_time(&text).map_err(D::Error::custom)?;
    Ok(text)
}

fn read_seconds<'de, D: Deserializer<'de>>(deserializer: D) -> Result<f64, D::Error> {
    let seconds = f64::deserialize(deserializer)?;
    if seconds < 0.0 {
        return Err(D::Error::custom("the number of seconds is negative"));
    }
    Ok(seconds)
}

fn read_snapshot_limit<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
    let limit = u64::deserialize(deserializer)?;
    if limit == 0 {
        return Err(D::Error::custom("the limit is 0, but the first snapshot counts too"));
    }
    Ok(limit)
}

/// Read environment variables with lower case names, because Windows ignores their case. A later name wins over an
/// earlier name that differs only in case.
fn read_env<'de, D: Deserializer<'de>>(deserializer: D) -> Result<IndexMap<String, String>, D::Error> {
    let env = IndexMap::<String, String>::deserialize(deserializer)?;
    Ok(env.into_iter().map(|(name, value)| (name.to_lowercase(), value)).collect())
}

fn read_byte<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    static HEX_BYTE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?i:0x)?[0-9a-fA-F]{1,2}$").expect("valid pattern"));
    let text = String::deserialize(deserializer)?;
    if !HEX_BYTE.is_match(&text) {
        let message = format!("{text:?} is not a hex byte: use 00 to ff, or 0x00 to 0xff");
        return Err(D::Error::custom(message));
    }
    Ok(text)
}

/// Get the bytes of a MAC address such as `00-13-CE-12-34-56`. The dashes are optional.
pub fn parse_mac_address(text: &str) -> Option<[u8; 6]> {
    let digits = text.replace('-', "");
    if digits.len() != 12 || !digits.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(u64::from_str_radix(&digits, 16).ok()?.to_be_bytes()[2..].try_into().expect("6 bytes"))
}

/// Read an optional text that must have a form. An empty text gives None.
fn read_checked_text<'de, D: Deserializer<'de>>(
    deserializer: D,
    is_valid: impl Fn(&str) -> bool,
    form: &str,
) -> Result<Option<String>, D::Error> {
    let text = Option::<String>::deserialize(deserializer)?.filter(|text| !text.is_empty());
    match text {
        Some(text) if !is_valid(&text) => Err(D::Error::custom(format!("{text:?} is not {form}"))),
        text => Ok(text),
    }
}

fn read_mac_address<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    let is_valid = |text: &str| parse_mac_address(text).is_some();
    read_checked_text(deserializer, is_valid, "a MAC address such as 00-13-CE-12-34-56")
}

fn read_ip_address<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Option<String>, D::Error> {
    read_checked_text(deserializer, |text| text.parse::<Ipv4Addr>().is_ok(), "an IPv4 address")
}

/// Read the address of each domain name, with the names in lower case, because DNS ignores their case.
fn read_dns_names<'de, D: Deserializer<'de>>(deserializer: D) -> Result<IndexMap<String, String>, D::Error> {
    let names = IndexMap::<String, String>::deserialize(deserializer)?;
    if let Some((name, ip)) = names.iter().find(|(_, ip)| !ip.is_empty() && ip.parse::<Ipv4Addr>().is_err()) {
        return Err(D::Error::custom(format!("the address {ip:?} of {name} is not an IPv4 address")));
    }
    Ok(names.into_iter().map(|(name, ip)| (name.to_lowercase(), ip)).collect())
}

fn read_sid<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let sid = String::deserialize(deserializer)?;
    convert_sid_str_to_struct(8, &sid).map_err(|error| D::Error::custom(error.to_string()))?;
    Ok(sid)
}

/// Read an extension without its leading dot and in lower case, which is the form that the file manager compares.
fn read_ext<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let ext = String::deserialize(deserializer)?;
    Ok(ext.strip_prefix('.').unwrap_or(&ext).to_lowercase())
}

/// Read file entries, each of which gives its data from exactly one source.
fn read_files<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<FileEntry>, D::Error> {
    let files = Vec::<FileEntry>::deserialize(deserializer)?;
    if let Some(index) = files.iter().position(|file| file.path().is_some() == file.byte_fill().is_some()) {
        return Err(D::Error::custom(format!("entry {index} needs either path or byte_fill")));
    }
    Ok(files)
}

fn read_registry_values<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Vec<RegistryValueConfig>, D::Error> {
    let values = Vec::<RegistryValueConfig>::deserialize(deserializer)?;
    for (index, RegistryValueConfig { r#type, data, .. }) in values.iter().enumerate() {
        if matches!(r#type, RegistryType::Dword | RegistryType::Qword) && parse_integer(data).is_none() {
            let message =
                format!("the {type} data {data:?} of entry {index} is not a number, such as 3 or 0x3");
            return Err(D::Error::custom(message));
        }
    }
    Ok(values)
}

string_enum! {
    pub enum EmuEngine { Unicorn = "unicorn" }
}

string_enum! {
    pub enum ConfigVersion { V2 = "2.0" }
}

string_enum! {
    pub enum OsName { Windows = "windows" }
}

string_enum! {
    pub enum HttpVerb { Get = "GET", Post = "POST", Head = "HEAD" }
}

string_enum! {
    pub enum DriveType {
        Unknown = "DRIVE_UNKNOWN",
        NoRootDir = "DRIVE_NO_ROOT_DIR",
        Removable = "DRIVE_REMOVABLE",
        Fixed = "DRIVE_FIXED",
        Remote = "DRIVE_REMOTE",
        Cdrom = "DRIVE_CDROM",
        Ramdisk = "DRIVE_RAMDISK",
    }
}

string_enum! {
    pub enum RegistryType {
        Sz = "REG_SZ",
        ExpandSz = "REG_EXPAND_SZ",
        MultiSz = "REG_MULTI_SZ",
        Binary = "REG_BINARY",
        Dword = "REG_DWORD",
        Qword = "REG_QWORD",
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct OsVersionConfig {
    /// Emulated operating system family.
    #[schemars(skip)]
    #[default(OsName::Windows)]
    pub name: OsName,
    /// Emulated OS major version.
    #[default(Some(6))]
    pub major: Option<i64>,
    /// Emulated OS minor version.
    #[default(Some(1))]
    pub minor: Option<i64>,
    /// Emulated OS build number.
    #[default(Some(7601))]
    pub build: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct UserConfig {
    /// User name, for example for GetUserName.
    #[default("speakeasy_user".to_owned())]
    pub name: String,
    /// Give the user an elevated token.
    #[default(true)]
    pub admin: bool,
    /// SID of the emulated user.
    #[serde(deserialize_with = "read_sid")]
    #[default("S-1-5-21-1111111111-2222222222-3333333333-1001".to_owned())]
    pub sid: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SymlinkConfig {
    /// Object manager symlink name.
    pub name: String,
    /// Object manager symlink target.
    pub target: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DriveConfig {
    /// Root path of the drive, such as C:\.
    pub root_path: Option<String>,
    /// Drive type that GetDriveType returns, such as DRIVE_FIXED.
    pub drive_type: Option<DriveType>,
    /// Volume GUID path of the drive.
    pub volume_guid_path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ByteFillConfig {
    /// Byte that fills the content, in hex, such as 0x41.
    #[serde(deserialize_with = "read_byte")]
    pub byte: String,
    /// Size of the content in bytes.
    #[serde(deserialize_with = "hex_int::deserialize")]
    pub size: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryFullPath {
    /// Path that this entry matches. It can have wildcards, such as *.
    pub emu_path: String,
    /// Host file that gives the data. $ROOT$ is the directory of the speakeasy package.
    pub path: Option<String>,
    /// Data that the emulator makes, in place of a host file.
    pub byte_fill: Option<ByteFillConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryByExt {
    /// File extension that this entry matches, such as exe. Case and a leading dot do not matter.
    #[serde(deserialize_with = "read_ext")]
    pub ext: String,
    /// Host file that gives the data. $ROOT$ is the directory of the speakeasy package.
    pub path: Option<String>,
    /// Data that the emulator makes, in place of a host file.
    pub byte_fill: Option<ByteFillConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileEntryDefault {
    /// Host file that gives the data. $ROOT$ is the directory of the speakeasy package.
    pub path: Option<String>,
    /// Data that the emulator makes, in place of a host file.
    pub byte_fill: Option<ByteFillConfig>,
}

/// The content of the files that match a path.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FileEntry {
    /// The entry matches one full path.
    FullPath(FileEntryFullPath),
    /// The entry matches all paths with an extension.
    ByExt(FileEntryByExt),
    /// The entry matches all paths that no other entry matches.
    Default(FileEntryDefault),
}

impl FileEntry {
    pub fn path(&self) -> Option<&str> {
        match self {
            Self::FullPath(entry) => entry.path.as_deref(),
            Self::ByExt(entry) => entry.path.as_deref(),
            Self::Default(entry) => entry.path.as_deref(),
        }
    }

    pub fn byte_fill(&self) -> Option<&ByteFillConfig> {
        match self {
            Self::FullPath(entry) => entry.byte_fill.as_ref(),
            Self::ByExt(entry) => entry.byte_fill.as_ref(),
            Self::Default(entry) => entry.byte_fill.as_ref(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault)]
#[serde(default, deny_unknown_fields)]
pub struct FilesystemConfig {
    /// Entries that give the content of the files in the emulated file system.
    #[serde(deserialize_with = "read_files")]
    #[default(get_default_files())]
    pub files: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryValueConfig {
    /// Value name. default is the unnamed default value.
    pub name: String,
    /// Value type.
    pub r#type: RegistryType,
    /// Value data as a string. REG_DWORD and REG_QWORD data is a number, such as 0x3.
    pub data: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RegistryKeyConfig {
    /// Registry key path.
    pub path: String,
    /// Values under this key.
    #[serde(default, deserialize_with = "read_registry_values")]
    pub values: Vec<RegistryValueConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault)]
#[serde(default, deny_unknown_fields)]
pub struct RegistryConfig {
    /// Registry keys and values that exist when emulation starts.
    #[default(get_default_registry_keys())]
    pub keys: Vec<RegistryKeyConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct DnsTxtConfig {
    /// Domain name of this TXT record. default gives the TXT record of all other names.
    pub name: Option<String>,
    /// Host file that gives the TXT record.
    pub path: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DnsConfig {
    /// IPv4 address of each domain name. default gives the address of all other names. A name with an empty
    /// address does not exist.
    #[serde(deserialize_with = "read_dns_names")]
    #[default(get_default_dns_names())]
    pub names: IndexMap<String, String>,
    /// Host files that give the TXT records.
    #[schemars(skip)]
    #[default(get_default_dns_txt())]
    pub txt: Vec<DnsTxtConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct HttpResponseConfig {
    /// HTTP verb of the requests that these files answer.
    pub verb: Option<HttpVerb>,
    /// Files that give the response data. by_ext matches the extension of the URL path.
    #[serde(deserialize_with = "read_files")]
    pub files: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault)]
#[serde(default, deny_unknown_fields)]
pub struct HttpConfig {
    /// Files that give the HTTP response data, by verb.
    #[default(get_default_http_responses())]
    pub responses: Vec<HttpResponseConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault)]
#[serde(default, deny_unknown_fields)]
pub struct WinsockConfig {
    /// Data that recv and recvfrom give on a socket. The emulator uses only the default entry.
    #[serde(deserialize_with = "read_files")]
    #[default(get_default_winsock_responses())]
    pub responses: Vec<FileEntry>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkAdapterConfig {
    /// Adapter name or GUID.
    pub name: Option<String>,
    /// Adapter description string.
    pub description: Option<String>,
    /// Adapter MAC address.
    #[serde(deserialize_with = "read_mac_address")]
    pub mac_address: Option<String>,
    /// Adapter media type.
    pub r#type: Option<String>,
    /// Adapter IPv4 address.
    #[serde(deserialize_with = "read_ip_address")]
    pub ip_address: Option<String>,
    /// Adapter subnet mask.
    #[serde(deserialize_with = "read_ip_address")]
    pub subnet_mask: Option<String>,
    /// If true, the adapter uses DHCP.
    pub dhcp_enabled: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct NetworkConfig {
    /// DNS emulation settings.
    pub dns: DnsConfig,
    /// HTTP emulation settings.
    #[schemars(skip)]
    pub http: HttpConfig,
    /// Winsock emulation settings.
    #[schemars(skip)]
    pub winsock: WinsockConfig,
    /// Network adapters that APIs such as GetAdaptersInfo give.
    #[schemars(skip)]
    #[default(get_default_adapters())]
    pub adapters: Vec<NetworkAdapterConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct ProcessConfig {
    /// Process name.
    pub name: String,
    /// Base address of the process image.
    #[serde(with = "hex_int")]
    pub base_addr: u64,
    /// Path of the process image.
    pub path: String,
    /// Process ID.
    pub pid: Option<i64>,
    /// Command line of the process. In the is_main_exe entry, the command line of the container process
    /// when process.command_line is null.
    pub command_line: Option<String>,
    /// If true, this entry gives the container process, in which a DLL or shellcode input runs.
    pub is_main_exe: Option<bool>,
    /// Session ID of the process.
    pub session: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeviceConfig {
    /// Device object name.
    pub name: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriverConfig {
    /// Driver object name.
    pub name: String,
    /// Device objects of the driver.
    #[serde(default)]
    pub devices: Vec<DeviceConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UserModuleConfig {
    /// Module name without the extension.
    pub name: String,
    /// Module base address.
    #[serde(with = "hex_int")]
    pub base_addr: u64,
    /// Module path.
    pub path: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SystemModuleConfig {
    /// Module name without the extension.
    pub name: String,
    /// Module base address.
    #[serde(with = "hex_int")]
    pub base_addr: u64,
    /// Module path.
    pub path: String,
    /// Driver object and device objects of the module.
    pub driver: Option<DriverConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ModulesConfig {
    /// Load an unknown module as an empty API module.
    #[default(true)]
    pub stubs: bool,
    /// Directory of x86 DLLs that the emulator loads in place of the synthetic API modules.
    pub directory_x86: Option<String>,
    /// Directory of x64 DLLs that the emulator loads in place of the synthetic API modules.
    pub directory_x64: Option<String>,
    /// User-mode modules that the emulator loads at their base addresses.
    #[schemars(skip)]
    #[default(get_default_user_modules())]
    pub user: Vec<UserModuleConfig>,
    /// Kernel-mode modules.
    #[schemars(skip)]
    #[default(get_default_system_modules())]
    pub system: Vec<SystemModuleConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsConfig {
    /// Limit of the execution time of each run, in seconds. 0 disables the limit.
    #[serde(deserialize_with = "read_seconds")]
    #[default(60.0)]
    pub per_run_time: f64,
    /// Limit of the execution time of all runs of one call to the emulator, in seconds. 0 disables the
    /// limit.
    #[serde(deserialize_with = "read_seconds")]
    #[default(0.0)]
    pub total_time: f64,
    /// Limit of the API calls of each run. 0 disables the limit.
    #[default(10000)]
    pub api_calls: u64,
    /// Limit of the API calls of a run with no call from a new call site (API and return address). The run
    /// then ends with an api_loop_limit error. 0 disables the limit.
    #[default(5000)]
    pub api_loop_calls: u64,
    /// Limit of the instructions of each run. 0 disables the limit.
    #[default(0)]
    pub instructions: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RunsConfig {
    /// Also run the exports of the PE input. For a driver, also send IRPs to its dispatch functions and run
    /// its unload routine.
    #[default(true)]
    pub exports: bool,
    /// After the PE input finishes, run the processes that it creates. Not in kernel mode.
    #[default(true)]
    pub children: bool,
    /// Size of the stack of the input in bytes. 0 uses max(SizeOfStackReserve, 0x12000) for a PE, and the
    /// stack_commit argument of run_shellcode (0x4000 if not given) for shellcode.
    #[serde(deserialize_with = "hex_int::deserialize")]
    #[default(0)]
    pub stack_size: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct DynamicCodeContentsConfig {
    /// Add the contents of each dynamic code region to the report, at the first time that code runs in it,
    /// and again each time that code runs in it after the region changes. Dynamic code is memory that the
    /// guest allocated and then ran.
    #[default(true)]
    pub enabled: bool,
    /// Maximum number of snapshots of each dynamic code region in one run, with the first snapshot.
    #[serde(deserialize_with = "read_snapshot_limit")]
    #[default(8)]
    pub limit: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct MemoryConfig {
    /// Add to the report the count of reads, writes and executes of each symbol and memory region. The
    /// emulator then hooks each instruction and each memory access.
    #[default(true)]
    pub accesses: bool,
    /// Add to the report the strings of the input file, and the strings that the guest decoded in memory.
    #[default(true)]
    pub strings: bool,
    /// Add to the report the contents of each region of guest memory at the end of each run. The stacks and
    /// the memory of the emulator get no contents. User mode only.
    #[default(true)]
    pub final_contents: bool,
    /// Snapshots of dynamic code regions.
    pub dynamic_code_contents: DynamicCodeContentsConfig,
    /// Keep a region that the guest frees mapped, so that its data can be read, and add freed to each
    /// region in the report. If false, the report leaves out the freed regions.
    #[default(true)]
    pub freed_regions: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct CodeConfig {
    /// Add to the report the address of each instruction that a run executes.
    #[default(true)]
    pub coverage: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ApisConfig {
    /// Resolve an API without a handler or a declaration to a stub that returns 1.
    #[default(true)]
    pub stubs: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ExceptionsConfig {
    /// Send CPU exceptions to the VEH and SEH handlers of the guest. If false, a fault ends the run.
    #[default(true)]
    pub dispatch: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SystemConfig {
    /// Windows version that the PEB and the version APIs give.
    pub os_ver: OsVersionConfig,
    /// Host name, for example for GetComputerName.
    #[default("speakeasy_host".to_owned())]
    pub hostname: String,
    /// Domain or workgroup of the user.
    #[default(Some("speakeasy_domain".to_owned()))]
    pub domain: Option<String>,
    /// System time when emulation starts, in ISO 8601 with a time zone. The emulated clock counts from it.
    /// The default is fixed so that runs repeat.
    #[serde(deserialize_with = "read_start_time")]
    #[default("2026-10-31T15:15:00Z".to_owned())]
    pub start_time: String,
    /// Seed of the random number generator that gives random bytes and GUIDs to the guest.
    #[default(0)]
    pub random_seed: i128,
    /// Drives that the drive APIs, such as GetLogicalDrives, give.
    #[schemars(skip)]
    #[default(get_default_drives())]
    pub drives: Vec<DriveConfig>,
    /// Object manager symbolic links.
    #[schemars(skip)]
    #[default(get_default_symlinks())]
    pub symlinks: Vec<SymlinkConfig>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct ProcessEnvironmentConfig {
    /// Command line of the process, for example for GetCommandLine. null gives the quoted path of the
    /// process image followed by argv. Do not set it together with argv.
    pub command_line: Option<String>,
    /// Current directory of the process.
    #[default("C:\\Windows\\system32".to_owned())]
    pub current_dir: String,
    /// Environment variables of the process. Names are not case-sensitive.
    #[serde(deserialize_with = "read_env")]
    #[default(get_default_env())]
    pub env: IndexMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, SmartDefault, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct SpeakeasyConfig {
    /// Configuration schema version.
    #[schemars(skip)]
    #[default(ConfigVersion::V2)]
    pub config_version: ConfigVersion,
    /// Emulation engine. The only value is unicorn.
    #[schemars(skip)]
    #[default(EmuEngine::Unicorn)]
    pub emu_engine: EmuEngine,
    /// Limits of the runs.
    pub limits: LimitsConfig,
    /// The runs that the emulator starts.
    pub runs: RunsConfig,
    /// Memory data that the report collects, and the handling of freed memory.
    pub memory: MemoryConfig,
    /// Code data that the report collects.
    pub code: CodeConfig,
    /// Resolution and handling of API calls.
    pub apis: ApisConfig,
    /// Module loading settings and module lists.
    pub modules: ModulesConfig,
    /// Exception dispatch settings.
    pub exceptions: ExceptionsConfig,
    /// Emulated system: OS version, host, clock, random numbers, drives and symbolic links.
    pub system: SystemConfig,
    /// User account of the process.
    pub user: UserConfig,
    /// Command line, current directory and environment of the process.
    pub process: ProcessEnvironmentConfig,
    /// Processes that the process enumeration APIs give, and the container process.
    #[schemars(skip)]
    #[default(get_default_processes())]
    pub processes: Vec<ProcessConfig>,
    /// Content of the files in the emulated file system.
    #[schemars(skip)]
    pub filesystem: FilesystemConfig,
    /// Registry keys and values that exist when emulation starts.
    #[schemars(skip)]
    pub registry: RegistryConfig,
    /// Network emulation settings.
    pub network: NetworkConfig,
}

impl SpeakeasyConfig {
    /// Read the config from JSON data. A key that the data leaves out gets its default.
    ///
    /// # Errors
    /// `EmuError::Config` with the path of the field, if the data has an unknown key or a wrong value.
    pub fn from_json(mut data: Value) -> Result<Self> {
        if !data.is_object() {
            return Err(EmuError::Config("Invalid config: the data is not a JSON object".to_owned()));
        }
        convert_whole_floats(&mut data);
        let config: Self = serde_path_to_error::deserialize(&data)
            .map_err(|error| EmuError::Config(format!("Invalid config: {error}")))?;
        let parsed = serde_json::to_value(&config).expect("a config has a JSON form");
        if let Some(path) = find_array_for_object(&data, &parsed) {
            return Err(EmuError::Config(format!("Invalid config: {path}: an array is not a JSON object")));
        }
        Ok(config)
    }
}

/// Get the path of the first array in `data` that `parsed`, the JSON form of the config of `data`, has as an object.
///
/// `serde` also reads a struct from an array with the values of its fields.
fn find_array_for_object(data: &Value, parsed: &Value) -> Option<String> {
    let join = |name: String, path: String| {
        let separator = if path.is_empty() || path.starts_with('[') { "" } else { "." };
        format!("{name}{separator}{path}")
    };
    match (data, parsed) {
        (Value::Array(_), Value::Object(_)) => Some(String::new()),
        (Value::Array(data), Value::Array(parsed)) => {
            let mut items = data.iter().zip(parsed).enumerate();
            items.find_map(|(index, (data, parsed))| {
                Some(join(format!("[{index}]"), find_array_for_object(data, parsed)?))
            })
        }
        (Value::Object(data), Value::Object(parsed)) => data.iter().find_map(|(name, data)| {
            Some(join(name.clone(), find_array_for_object(data, parsed.get(name)?)?))
        }),
        _ => None,
    }
}

/// Convert each number such as 1e6 or 10.0 to an integer, because an integer field accepts only integers.
fn convert_whole_floats(value: &mut Value) {
    match value {
        Value::Number(number) => {
            let whole = number.as_f64().filter(|whole| number.is_f64() && whole.fract() == 0.0);
            if let Some(whole) = whole.filter(|whole| whole.abs() < i64::MAX as f64) {
                *value = (whole as i64).into();
            }
        }
        Value::Array(items) => items.iter_mut().for_each(convert_whole_floats),
        Value::Object(items) => items.values_mut().for_each(convert_whole_floats),
        _ => {}
    }
}
