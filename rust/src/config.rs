//! The configuration of the emulator.
use std::sync::LazyLock;

use indexmap::IndexMap;
use regex::Regex;
use serde_json::json;

use crate::config_model;
use crate::errors::Result;
use crate::pyutil::datetime::DateTime;
use crate::pyutil::{Value, parse_int_with_prefix, repr_str};

pub mod schema;

use schema::{ADDRESS, BIG_INT, COUNT, INT, Kind, SIZE, UINT};
pub use schema::{ConfigValue, ValidationError};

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

fn get_default_symlinks() -> Value {
    json!([
        {
            "name": "\\??\\C:",
            "target": "\\Device\\HarddiskVolume1"
        },
        {
            "name": "\\??\\PhysicalDrive0",
            "target": "\\Device\\Harddisk0\\DR0"
        }
    ])
    .into()
}

fn get_default_drives() -> Value {
    json!([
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
    ])
    .into()
}

fn get_default_files() -> Value {
    json!([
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
    ])
    .into()
}

fn get_default_registry_keys() -> Value {
    json!([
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
    ]).into()
}

fn get_default_dns_names() -> Value {
    json!({
        "speakeasy_host": "127.0.0.1",
        "default": "10.1.2.3",
        "google.com": "8.8.8.8",
        "localhost": "127.0.0.1"
    })
    .into()
}

fn get_default_dns_txt() -> Value {
    json!([
        {
            "name": "default",
            "path": "$ROOT$/resources/web/default.bin"
        }
    ])
    .into()
}

fn get_default_http_responses() -> Value {
    json!([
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
    ])
    .into()
}

fn get_default_winsock_responses() -> Value {
    json!([
        {
            "mode": "default",
            "path": "$ROOT$/resources/web/stager.bin"
        }
    ])
    .into()
}

fn get_default_adapters() -> Value {
    json!([
        {
            "name": "{00000000-0000-0000-0000-000000000000}",
            "description": "Intel(R) PRO/1000 MT Network Connection",
            "mac_address": "00-13-CE-12-34-56",
            "type": "ethernet",
            "ip_address": "127.0.0.1",
            "subnet_mask": "255.0.0.0",
            "dhcp_enabled": true
        }
    ])
    .into()
}

fn get_default_env() -> Value {
    Value::Dict(DEFAULT_ENV.iter().map(|(name, value)| (name.to_string(), Value::from(*value))).collect())
}

fn get_default_processes() -> Value {
    let mut processes = vec![Value::from([
        ("name", "System".into()),
        ("base_addr", 0x80000000_u64.into()),
        ("pid", 4.into()),
        ("path", "[System Process]".into()),
    ])];
    processes.extend(DEFAULT_PROCESSES.iter().map(make_module));
    processes.push(Value::from([
        ("name", "main".into()),
        ("base_addr", 0x00400000.into()),
        ("path", "C:\\Windows\\system32\\svchost.exe".into()),
        ("is_main_exe", true.into()),
        ("session", 1.into()),
    ]));
    processes.into()
}

fn get_default_system_modules() -> Value {
    let make = |(name, base_addr, path, driver): &SystemModule| {
        let driver = driver.map(|(name, device)| {
            let devices = vec![Value::from([("name", device.into())])];
            Value::from([("name", name.into()), ("devices", devices.into())])
        });
        let mut module = make_module(&(name, *base_addr, path));
        if let Some(items) = module.as_dict_mut() {
            items.insert("driver".to_string(), driver.into());
        }
        module
    };
    DEFAULT_SYSTEM_MODULES.iter().map(make).collect::<Vec<_>>().into()
}

fn get_default_user_modules() -> Value {
    DEFAULT_USER_MODULES.iter().map(make_module).collect::<Vec<_>>().into()
}

fn make_module((name, base_addr, path): &(&str, u64, &str)) -> Value {
    [("name", (*name).into()), ("base_addr", (*base_addr).into()), ("path", (*path).into())].into()
}

/// Parse an ISO 8601 time with a time zone, such as 2026-10-31T15:15:00Z.
pub fn parse_start_time(text: &str) -> Result<DateTime> {
    let when = match text.strip_suffix('Z') {
        Some(time) => DateTime::fromisoformat(&format!("{time}+00:00"))?,
        None => DateTime::fromisoformat(text)?,
    };
    if when.utc_offset.is_none() {
        crate::bail!(Value, "start time {} has no time zone", repr_str(text));
    }
    Ok(when)
}

/// Check that a file entry gives its data from exactly one source.
fn validate_one_data_source(entry: &IndexMap<String, Value>) -> Result<(), String> {
    match (entry["path"] != Value::None, entry["byte_fill"] != Value::None) {
        (false, false) => Err("a file entry needs path or byte_fill".to_string()),
        (true, true) => Err("a file entry takes path or byte_fill, not both".to_string()),
        _ => Ok(()),
    }
}

fn validate_byte(value: Value) -> Result<Value, String> {
    static HEX_BYTE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"^(?i:0x)?[0-9a-fA-F]{1,2}$").expect("valid pattern"));
    match value.as_str() {
        Some(text) if HEX_BYTE.is_match(text) => Ok(value),
        _ => Err(format!("{value} is not a hex byte: use 00 to ff, or 0x00 to 0xff")),
    }
}

/// Remove a leading dot and convert to lower case, which is the form that the file manager compares.
fn normalize_ext(value: Value) -> Result<Value, String> {
    let ext = value.as_str().unwrap_or_default();
    Ok(ext.strip_prefix('.').unwrap_or(ext).to_lowercase().into())
}

fn validate_number_data(entry: &IndexMap<String, Value>) -> Result<(), String> {
    let kind = entry["type"].as_str().unwrap_or_default();
    let is_number = |text| parse_int_with_prefix(text).is_ok();
    if ["REG_DWORD", "REG_QWORD"].contains(&kind) && !entry["data"].as_str().is_some_and(is_number) {
        return Err(format!("{kind} data {} is not a number: use a number such as 3 or 0x3", entry["data"]));
    }
    Ok(())
}

fn validate_start_time(value: Value) -> Result<Value, String> {
    parse_start_time(value.as_str().unwrap_or_default()).map_err(|error| error.to_string())?;
    Ok(value)
}

/// Convert the names of environment variables to lower case, because Windows ignores their case. A later name wins
/// over an earlier name that differs only in case.
fn lowercase_env_names(value: Value) -> Result<Value, String> {
    let items = value.as_dict().cloned().unwrap_or_default();
    Ok(Value::Dict(items.into_iter().map(|(name, value)| (name.to_lowercase(), value)).collect()))
}

const DRIVE_TYPES: &[&str] = &[
    "DRIVE_UNKNOWN",
    "DRIVE_NO_ROOT_DIR",
    "DRIVE_REMOVABLE",
    "DRIVE_FIXED",
    "DRIVE_REMOTE",
    "DRIVE_CDROM",
    "DRIVE_RAMDISK",
];
const REGISTRY_TYPES: &[&str] =
    &["REG_SZ", "REG_EXPAND_SZ", "REG_MULTI_SZ", "REG_BINARY", "REG_DWORD", "REG_QWORD"];

config_model! {
    pub struct OsVersionConfig {
        name: String = Kind::Literal(&["windows"]), ["windows"],
            "Emulated operating system family.";
        major: Option<i64> = Kind::Optional(&INT), [6],
            "Emulated OS major version.";
        minor: Option<i64> = Kind::Optional(&INT), [1],
            "Emulated OS minor version.";
        build: Option<i64> = Kind::Optional(&INT), [7601],
            "Emulated OS build number.";
    }
}

config_model! {
    pub struct UserConfig {
        name: String = Kind::Str, ["speakeasy_user"],
            "User name, for example for GetUserName.";
        admin: bool = Kind::Bool, [true],
            "Give the user an elevated token.";
        sid: String = Kind::Str, ["S-1-5-21-1111111111-2222222222-3333333333-1001"],
            "SID of the emulated user.";
    }
}

config_model! {
    pub struct SymlinkConfig {
        name: String = Kind::Str, [required],
            "Object manager symlink name.";
        target: String = Kind::Str, [required],
            "Object manager symlink target.";
    }
}

config_model! {
    pub struct DriveConfig {
        root_path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Root path of the drive, such as C:\\.";
        drive_type: Option<String> = Kind::Optional(&Kind::Literal(DRIVE_TYPES)), [Value::None],
            "Drive type that GetDriveType returns, such as DRIVE_FIXED.";
        volume_guid_path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Volume GUID path of the drive.";
    }
}

config_model! {
    pub struct ByteFillConfig {
        byte: String = Kind::Checked(&Kind::Str, validate_byte), [required],
            "Byte that fills the content, in hex, such as 0x41.";
        size: u64 = SIZE, [required],
            "Size of the content in bytes.";
    }
}

config_model! {
    pub struct FileEntryFullPath if validate_one_data_source {
        mode: String = Kind::Literal(&["full_path"]), [required],
            "full_path matches the full path.";
        emu_path: String = Kind::Str, [required],
            "Path that this entry matches. It can have wildcards, such as *.";
        path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Host file that gives the data. $ROOT$ is the directory of the speakeasy package.";
        byte_fill: Option<ByteFillConfig> = Kind::Optional(&Kind::Model(&ByteFillConfig::MODEL)), [Value::None],
            "Data that the emulator makes, in place of a host file.";
    }
}

config_model! {
    pub struct FileEntryByExt if validate_one_data_source {
        mode: String = Kind::Literal(&["by_ext"]), [required],
            "by_ext matches all paths with the extension ext.";
        ext: String = Kind::Checked(&Kind::Str, normalize_ext), [required],
            "File extension that this entry matches, such as exe. Case and a leading dot do not matter.";
        path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Host file that gives the data. $ROOT$ is the directory of the speakeasy package.";
        byte_fill: Option<ByteFillConfig> = Kind::Optional(&Kind::Model(&ByteFillConfig::MODEL)), [Value::None],
            "Data that the emulator makes, in place of a host file.";
    }
}

config_model! {
    pub struct FileEntryDefault if validate_one_data_source {
        mode: String = Kind::Literal(&["default"]), [required],
            "default matches all paths that no other entry matches.";
        path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Host file that gives the data. $ROOT$ is the directory of the speakeasy package.";
        byte_fill: Option<ByteFillConfig> = Kind::Optional(&Kind::Model(&ByteFillConfig::MODEL)), [Value::None],
            "Data that the emulator makes, in place of a host file.";
    }
}

/// The content of the files that match a path.
#[derive(Clone, Debug, PartialEq)]
pub enum FileEntry {
    FullPath(FileEntryFullPath),
    ByExt(FileEntryByExt),
    Default(FileEntryDefault),
}

const FILE_ENTRY: Kind = Kind::Union {
    discriminator: "mode",
    models: &[
        ("full_path", &FileEntryFullPath::MODEL),
        ("by_ext", &FileEntryByExt::MODEL),
        ("default", &FileEntryDefault::MODEL),
    ],
};

impl FileEntry {
    pub fn mode(&self) -> &str {
        match self {
            Self::FullPath(entry) => &entry.mode,
            Self::ByExt(entry) => &entry.mode,
            Self::Default(entry) => &entry.mode,
        }
    }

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

impl ConfigValue for FileEntry {
    fn to_value(&self) -> Value {
        match self {
            Self::FullPath(entry) => entry.to_value(),
            Self::ByExt(entry) => entry.to_value(),
            Self::Default(entry) => entry.to_value(),
        }
    }

    fn from_value(value: &Value) -> Self {
        match value.as_dict().and_then(|items| items.get("mode")).and_then(Value::as_str) {
            Some("full_path") => Self::FullPath(FileEntryFullPath::from_value(value)),
            Some("by_ext") => Self::ByExt(FileEntryByExt::from_value(value)),
            _ => Self::Default(FileEntryDefault::from_value(value)),
        }
    }
}

config_model! {
    pub struct FilesystemConfig {
        files: Vec<FileEntry> = Kind::List(&FILE_ENTRY), [get_default_files()],
            "Entries that give the content of the files in the emulated file system.";
    }
}

config_model! {
    pub struct RegistryValueConfig if validate_number_data {
        name: String = Kind::Str, [required],
            "Value name. default is the unnamed default value.";
        r#type: String = Kind::Literal(REGISTRY_TYPES), [required],
            "Value type.";
        data: String = Kind::Str, [required],
            "Value data as a string. REG_DWORD and REG_QWORD data is a number, such as 0x3.";
    }
}

config_model! {
    pub struct RegistryKeyConfig {
        path: String = Kind::Str, [required],
            "Registry key path.";
        values: Vec<RegistryValueConfig> = Kind::List(&Kind::Model(&RegistryValueConfig::MODEL)), [Vec::<Value>::new()],
            "Values under this key.";
    }
}

config_model! {
    pub struct RegistryConfig {
        keys: Vec<RegistryKeyConfig> = Kind::List(&Kind::Model(&RegistryKeyConfig::MODEL)), [get_default_registry_keys()],
            "Registry keys and values that exist when emulation starts.";
    }
}

config_model! {
    pub struct DnsTxtConfig {
        name: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Domain name of this TXT record. default gives the TXT record of all other names.";
        path: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Host file that gives the TXT record.";
    }
}

config_model! {
    pub struct DnsConfig {
        names: IndexMap<String, String> = Kind::StrMap, [get_default_dns_names()],
            "IP address of each domain name. default gives the address of all other names.";
        txt: Vec<DnsTxtConfig> = Kind::List(&Kind::Model(&DnsTxtConfig::MODEL)), [get_default_dns_txt()],
            "Host files that give the TXT records.";
    }
}

config_model! {
    pub struct HttpResponseConfig {
        verb: Option<String> = Kind::Optional(&Kind::Literal(&["GET", "POST", "HEAD"])), [Value::None],
            "HTTP verb of the requests that these files answer.";
        files: Vec<FileEntry> = Kind::List(&FILE_ENTRY), [Vec::<Value>::new()],
            "Files that give the response data. by_ext matches the extension of the URL path.";
    }
}

config_model! {
    pub struct HttpConfig {
        responses: Vec<HttpResponseConfig> = Kind::List(&Kind::Model(&HttpResponseConfig::MODEL)), [get_default_http_responses()],
            "Files that give the HTTP response data, by verb.";
    }
}

config_model! {
    pub struct WinsockConfig {
        responses: Vec<FileEntry> = Kind::List(&FILE_ENTRY), [get_default_winsock_responses()],
            "Data that recv and recvfrom give on a socket. The emulator uses only the default entry.";
    }
}

config_model! {
    pub struct NetworkAdapterConfig {
        name: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter name or GUID.";
        description: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter description string.";
        mac_address: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter MAC address.";
        r#type: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter media type.";
        ip_address: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter IPv4 address.";
        subnet_mask: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Adapter subnet mask.";
        dhcp_enabled: Option<bool> = Kind::Optional(&Kind::Bool), [Value::None],
            "If true, the adapter uses DHCP.";
    }
}

config_model! {
    pub struct NetworkConfig {
        dns: DnsConfig = Kind::Model(&DnsConfig::MODEL), [DnsConfig::MODEL.get_default()],
            "DNS emulation settings.";
        http: HttpConfig = Kind::Model(&HttpConfig::MODEL), [HttpConfig::MODEL.get_default()],
            "HTTP emulation settings.";
        winsock: WinsockConfig = Kind::Model(&WinsockConfig::MODEL), [WinsockConfig::MODEL.get_default()],
            "Winsock emulation settings.";
        adapters: Vec<NetworkAdapterConfig> = Kind::List(&Kind::Model(&NetworkAdapterConfig::MODEL)), [get_default_adapters()],
            "Network adapters that APIs such as GetAdaptersInfo give.";
    }
}

config_model! {
    pub struct ProcessConfig {
        name: String = Kind::Str, [required],
            "Process name.";
        base_addr: u64 = ADDRESS, [required],
            "Base address of the process image.";
        path: String = Kind::Str, [required],
            "Path of the process image.";
        pid: Option<i64> = Kind::Optional(&INT), [Value::None],
            "Process ID.";
        command_line: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Command line of the process. In the is_main_exe entry, the command line of the container process when process.command_line is null.";
        is_main_exe: Option<bool> = Kind::Optional(&Kind::Bool), [Value::None],
            "If true, this entry gives the container process, in which a DLL or shellcode input runs.";
        session: Option<i64> = Kind::Optional(&INT), [Value::None],
            "Session ID of the process.";
    }
}

config_model! {
    pub struct DeviceConfig {
        name: String = Kind::Str, [required],
            "Device object name.";
    }
}

config_model! {
    pub struct DriverConfig {
        name: String = Kind::Str, [required],
            "Driver object name.";
        devices: Vec<DeviceConfig> = Kind::List(&Kind::Model(&DeviceConfig::MODEL)), [Vec::<Value>::new()],
            "Device objects of the driver.";
    }
}

config_model! {
    pub struct UserModuleConfig {
        name: String = Kind::Str, [required],
            "Module name without the extension.";
        base_addr: u64 = ADDRESS, [required],
            "Module base address.";
        path: String = Kind::Str, [required],
            "Module path.";
    }
}

config_model! {
    pub struct SystemModuleConfig {
        name: String = Kind::Str, [required],
            "Module name without the extension.";
        base_addr: u64 = ADDRESS, [required],
            "Module base address.";
        path: String = Kind::Str, [required],
            "Module path.";
        driver: Option<DriverConfig> = Kind::Optional(&Kind::Model(&DriverConfig::MODEL)), [Value::None],
            "Driver object and device objects of the module.";
    }
}

config_model! {
    pub struct ModulesConfig {
        stubs: bool = Kind::Bool, [true],
            "Load an unknown module as an empty API module.";
        directory_x86: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Directory of x86 DLLs that the emulator loads in place of the synthetic API modules.";
        directory_x64: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Directory of x64 DLLs that the emulator loads in place of the synthetic API modules.";
        user: Vec<UserModuleConfig> = Kind::List(&Kind::Model(&UserModuleConfig::MODEL)), [get_default_user_modules()],
            "User-mode modules that the emulator loads at their base addresses.";
        system: Vec<SystemModuleConfig> = Kind::List(&Kind::Model(&SystemModuleConfig::MODEL)), [get_default_system_modules()],
            "Kernel-mode modules.";
    }
}

config_model! {
    pub struct LimitsConfig {
        per_run_time: f64 = Kind::Float, [60],
            "Limit of the execution time of each run, in seconds. 0 disables the limit.";
        total_time: f64 = Kind::Float, [0],
            "Limit of the execution time of all runs of one call to the emulator, in seconds. 0 disables the limit.";
        api_calls: u64 = UINT, [10000],
            "Limit of the API calls of each run. 0 disables the limit.";
        api_loop_calls: u64 = UINT, [5000],
            "Limit of the API calls of a run with no call from a new call site (API and return address). The run then ends with an api_loop_limit error. 0 disables the limit.";
        instructions: u64 = UINT, [0],
            "Limit of the instructions of each run. 0 disables the limit.";
    }
}

config_model! {
    pub struct RunsConfig {
        exports: bool = Kind::Bool, [true],
            "Also run the exports of the PE input. For a driver, also send IRPs to its dispatch functions and run its unload routine.";
        children: bool = Kind::Bool, [true],
            "After the PE input finishes, run the processes that it creates. Not in kernel mode.";
        stack_size: u64 = SIZE, [0],
            "Size of the stack of the input in bytes. 0 uses max(SizeOfStackReserve, 0x12000) for a PE, and the stack_commit argument of run_shellcode (0x4000 if not given) for shellcode.";
    }
}

config_model! {
    pub struct DynamicCodeContentsConfig {
        enabled: bool = Kind::Bool, [true],
            "Add the contents of each dynamic code region to the report, at the first time that code runs in it, and again each time that code runs in it after the region changes. Dynamic code is memory that the guest allocated and then ran.";
        limit: u64 = COUNT, [8],
            "Maximum number of snapshots of each dynamic code region in one run, with the first snapshot.";
    }
}

config_model! {
    pub struct MemoryConfig {
        accesses: bool = Kind::Bool, [true],
            "Add to the report the count of reads, writes and executes of each symbol and memory region. The emulator then hooks each instruction and each memory access.";
        strings: bool = Kind::Bool, [true],
            "Add to the report the strings of the input file, and the strings that the guest decoded in memory.";
        final_contents: bool = Kind::Bool, [true],
            "Add to the report the contents of each region of guest memory at the end of each run. The stacks and the memory of the emulator get no contents. User mode only.";
        dynamic_code_contents: DynamicCodeContentsConfig = Kind::Model(&DynamicCodeContentsConfig::MODEL), [DynamicCodeContentsConfig::MODEL.get_default()],
            "Snapshots of dynamic code regions.";
        freed_regions: bool = Kind::Bool, [true],
            "Keep a region that the guest frees mapped, so that its data can be read, and add freed to each region in the report. If false, the report leaves out the freed regions.";
    }
}

config_model! {
    pub struct CodeConfig {
        coverage: bool = Kind::Bool, [true],
            "Add to the report the address of each instruction that a run executes.";
    }
}

config_model! {
    pub struct ApisConfig {
        stubs: bool = Kind::Bool, [true],
            "Resolve an API without a handler or a declaration to a stub that returns 1.";
    }
}

config_model! {
    pub struct ExceptionsConfig {
        dispatch: bool = Kind::Bool, [true],
            "Send CPU exceptions to the VEH and SEH handlers of the guest. If false, a fault ends the run.";
    }
}

config_model! {
    pub struct SystemConfig {
        os_ver: OsVersionConfig = Kind::Model(&OsVersionConfig::MODEL), [OsVersionConfig::MODEL.get_default()],
            "Windows version that the PEB and the version APIs give.";
        hostname: String = Kind::Str, ["speakeasy_host"],
            "Host name, for example for GetComputerName.";
        domain: Option<String> = Kind::Optional(&Kind::Str), ["speakeasy_domain"],
            "Domain or workgroup of the user.";
        start_time: String = Kind::Checked(&Kind::Str, validate_start_time), ["2026-10-31T15:15:00Z"],
            "System time when emulation starts, in ISO 8601 with a time zone. The emulated clock counts from it. The default is fixed so that runs repeat.";
        random_seed: i128 = BIG_INT, [0],
            "Seed of the random number generator that gives random bytes and GUIDs to the guest.";
        drives: Vec<DriveConfig> = Kind::List(&Kind::Model(&DriveConfig::MODEL)), [get_default_drives()],
            "Drives that the drive APIs, such as GetLogicalDrives, give.";
        symlinks: Vec<SymlinkConfig> = Kind::List(&Kind::Model(&SymlinkConfig::MODEL)), [get_default_symlinks()],
            "Object manager symbolic links.";
    }
}

config_model! {
    pub struct ProcessEnvironmentConfig {
        command_line: Option<String> = Kind::Optional(&Kind::Str), [Value::None],
            "Command line of the process, for example for GetCommandLine. null gives the quoted path of the process image followed by argv. Do not set it together with argv.";
        current_dir: String = Kind::Str, ["C:\\Windows\\system32"],
            "Current directory of the process.";
        env: IndexMap<String, String> = Kind::Checked(&Kind::StrMap, lowercase_env_names), [get_default_env()],
            "Environment variables of the process. Names are not case-sensitive.";
    }
}

config_model! {
    pub struct SpeakeasyConfig {
        config_version: String = Kind::Literal(&["2.0"]), ["2.0"],
            "Configuration schema version.";
        emu_engine: String = Kind::Literal(&["unicorn"]), ["unicorn"],
            "Emulation engine. The only value is unicorn.";
        limits: LimitsConfig = Kind::Model(&LimitsConfig::MODEL), [LimitsConfig::MODEL.get_default()],
            "Limits of the runs.";
        runs: RunsConfig = Kind::Model(&RunsConfig::MODEL), [RunsConfig::MODEL.get_default()],
            "The runs that the emulator starts.";
        memory: MemoryConfig = Kind::Model(&MemoryConfig::MODEL), [MemoryConfig::MODEL.get_default()],
            "Memory data that the report collects, and the handling of freed memory.";
        code: CodeConfig = Kind::Model(&CodeConfig::MODEL), [CodeConfig::MODEL.get_default()],
            "Code data that the report collects.";
        apis: ApisConfig = Kind::Model(&ApisConfig::MODEL), [ApisConfig::MODEL.get_default()],
            "Resolution and handling of API calls.";
        modules: ModulesConfig = Kind::Model(&ModulesConfig::MODEL), [ModulesConfig::MODEL.get_default()],
            "Module loading settings and module lists.";
        exceptions: ExceptionsConfig = Kind::Model(&ExceptionsConfig::MODEL), [ExceptionsConfig::MODEL.get_default()],
            "Exception dispatch settings.";
        system: SystemConfig = Kind::Model(&SystemConfig::MODEL), [SystemConfig::MODEL.get_default()],
            "Emulated system: OS version, host, clock, random numbers, drives and symbolic links.";
        user: UserConfig = Kind::Model(&UserConfig::MODEL), [UserConfig::MODEL.get_default()],
            "User account of the process.";
        process: ProcessEnvironmentConfig = Kind::Model(&ProcessEnvironmentConfig::MODEL), [ProcessEnvironmentConfig::MODEL.get_default()],
            "Command line, current directory and environment of the process.";
        processes: Vec<ProcessConfig> = Kind::List(&Kind::Model(&ProcessConfig::MODEL)), [get_default_processes()],
            "Processes that the process enumeration APIs give, and the container process.";
        filesystem: FilesystemConfig = Kind::Model(&FilesystemConfig::MODEL), [FilesystemConfig::MODEL.get_default()],
            "Content of the files in the emulated file system.";
        registry: RegistryConfig = Kind::Model(&RegistryConfig::MODEL), [RegistryConfig::MODEL.get_default()],
            "Registry keys and values that exist when emulation starts.";
        network: NetworkConfig = Kind::Model(&NetworkConfig::MODEL), [NetworkConfig::MODEL.get_default()],
            "Network emulation settings.";
    }
}

macro_rules! impl_default {
    ($($name:ident),+ $(,)?) => {$(
        impl Default for $name {
            fn default() -> Self {
                Self::from_value(&Self::MODEL.get_default())
            }
        }
    )+};
}

// The configs in which each field has a default.
impl_default!(
    OsVersionConfig,
    UserConfig,
    DriveConfig,
    FilesystemConfig,
    RegistryConfig,
    DnsTxtConfig,
    DnsConfig,
    HttpResponseConfig,
    HttpConfig,
    WinsockConfig,
    NetworkAdapterConfig,
    NetworkConfig,
    ModulesConfig,
    LimitsConfig,
    RunsConfig,
    DynamicCodeContentsConfig,
    MemoryConfig,
    CodeConfig,
    ApisConfig,
    ExceptionsConfig,
    SystemConfig,
    ProcessEnvironmentConfig,
    SpeakeasyConfig,
);

impl SpeakeasyConfig {
    /// Build the config from a dictionary. A key that the dictionary leaves out gets its default.
    pub fn model_validate(data: &Value) -> Result<Self, ValidationError> {
        Ok(Self::from_value(&Self::MODEL.model_validate(data)?))
    }

    pub fn model_dump(&self) -> Value {
        self.to_value()
    }

    /// Convert to a value for a JSON file. Addresses are hex strings.
    pub fn model_dump_json(&self) -> Value {
        Self::MODEL.to_json(&self.to_value())
    }
}

pub fn get_default_config() -> SpeakeasyConfig {
    SpeakeasyConfig::default()
}

/// The default config. A default such as 60 for a time stays an integer, as the schema gives it.
pub fn get_default_config_dict() -> Value {
    SpeakeasyConfig::MODEL.get_default()
}

/// The text that `--dump-default-config` prints.
pub fn render_default_config() -> String {
    crate::pyutil::json::dumps(&SpeakeasyConfig::MODEL.to_json(&get_default_config_dict()), Some(4), false)
}
