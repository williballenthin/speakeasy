//! The API handlers of advapi32.dll.
use std::collections::HashMap;

use base64::{Engine, prelude::BASE64_STANDARD};
use speakeasy_macros::api_handler;

use crate::{
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::MapOptions,
    profiler::ProcessEventDetails,
    profiler_events::EventType,
    report::RunType,
    shared::Shared,
    windows::{
        cryptman::{CIPHER_MODES, CryptoApiKey, HashAlgorithm, Hasher, ProviderType},
        objman::{Object, Process, Thread, Token},
        regman::{RegData, RegValue, RegistryManager},
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext, HandlerArg},
            state::{self, ModuleState},
            token::query_token_information,
        },
        defs::{
            enums::{
                ENUM_SERVICE_STATE, ENUM_SERVICE_TYPE, PROCESS_CREATION_FLAGS, REG_VALUE_TYPE,
                SERVICE_STATUS_CURRENT_STATE,
            },
            lookup::decode,
            nt::ddk,
            registry::reg as regdefs,
            windows::{advapi32 as adv32defs, kernel32 as k32defs, windows as windefs},
        },
    },
};

const MD5_INITIAL_STATE: [u32; 4] = [0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476];

/// Get the last error of GetTokenInformation for the status of a query that failed.
fn get_token_query_error(status: u32) -> u32 {
    match status {
        ddk::STATUS_BUFFER_TOO_SMALL => windefs::ERROR_INSUFFICIENT_BUFFER,
        ddk::STATUS_INFO_LENGTH_MISMATCH => windefs::ERROR_BAD_LENGTH,
        _ => windefs::ERROR_NOACCESS,
    }
}

fn get_hash_algorithm(algid: u64) -> Option<(&'static str, HashAlgorithm)> {
    Some(match algid {
        0x8004 => ("CALG_SHA1", HashAlgorithm::Sha1),
        0x800C => ("CALG_SHA_256", HashAlgorithm::Sha256),
        0x800D => ("CALG_SHA_384", HashAlgorithm::Sha384),
        0x800E => ("CALG_SHA_512", HashAlgorithm::Sha512),
        0x8003 => ("CALG_MD5", HashAlgorithm::Md5),
        _ => return None,
    })
}

struct AdvApi32State {
    /// The hash states of MD5Init, by the address of the MD5_CTX.
    md5_contexts: HashMap<u64, Hasher>,
    /// The names of the open services, by handle.
    services: HashMap<u64, String>,
}

impl ModuleState for AdvApi32State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { md5_contexts: HashMap::new(), services: HashMap::new() }
    }
}

const SID_TYPE_USER: u32 = 1;
const SID_TYPE_ALIAS: u32 = 4;
const SID_TYPE_WELL_KNOWN_GROUP: u32 = 5;
const SID_TYPE_LABEL: u32 = 10;

/// The SID, name, domain and SID_NAME_USE of accounts that each Windows computer has.
const WELL_KNOWN_ACCOUNTS: &[(&str, &str, &str, u32)] = &[
    ("S-1-1-0", "Everyone", "", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-3-0", "CREATOR OWNER", "", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-2", "NETWORK", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-4", "INTERACTIVE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-6", "SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-7", "ANONYMOUS LOGON", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-11", "Authenticated Users", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-18", "SYSTEM", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-19", "LOCAL SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-20", "NETWORK SERVICE", "NT AUTHORITY", SID_TYPE_WELL_KNOWN_GROUP),
    ("S-1-5-32-544", "Administrators", "BUILTIN", SID_TYPE_ALIAS),
    ("S-1-5-32-545", "Users", "BUILTIN", SID_TYPE_ALIAS),
    ("S-1-5-32-546", "Guests", "BUILTIN", SID_TYPE_ALIAS),
    ("S-1-5-32-555", "Remote Desktop Users", "BUILTIN", SID_TYPE_ALIAS),
    ("S-1-16-4096", "Low Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    ("S-1-16-8192", "Medium Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    ("S-1-16-12288", "High Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
    ("S-1-16-16384", "System Mandatory Level", "Mandatory Label", SID_TYPE_LABEL),
];

const FIRST_PRIVILEGE_LUID: u64 = 2;

/// The privileges in the order of their LUID.
const PRIVILEGE_NAMES: &[&str] = &[
    "SeCreateTokenPrivilege",
    "SeAssignPrimaryTokenPrivilege",
    "SeLockMemoryPrivilege",
    "SeIncreaseQuotaPrivilege",
    "SeMachineAccountPrivilege",
    "SeTcbPrivilege",
    "SeSecurityPrivilege",
    "SeTakeOwnershipPrivilege",
    "SeLoadDriverPrivilege",
    "SeSystemProfilePrivilege",
    "SeSystemtimePrivilege",
    "SeProfileSingleProcessPrivilege",
    "SeIncreaseBasePriorityPrivilege",
    "SeCreatePagefilePrivilege",
    "SeCreatePermanentPrivilege",
    "SeBackupPrivilege",
    "SeRestorePrivilege",
    "SeShutdownPrivilege",
    "SeDebugPrivilege",
    "SeAuditPrivilege",
    "SeSystemEnvironmentPrivilege",
    "SeChangeNotifyPrivilege",
    "SeRemoteShutdownPrivilege",
    "SeUndockPrivilege",
    "SeSyncAgentPrivilege",
    "SeEnableDelegationPrivilege",
    "SeManageVolumePrivilege",
    "SeImpersonatePrivilege",
    "SeCreateGlobalPrivilege",
    "SeTrustedCredManAccessPrivilege",
    "SeRelabelPrivilege",
    "SeIncreaseWorkingSetPrivilege",
    "SeTimeZonePrivilege",
    "SeCreateSymbolicLinkPrivilege",
    "SeDelegateSessionUserImpersonatePrivilege",
];

fn get_service_path(name: &str) -> String {
    format!("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\{name}")
}

/// Test if a service is one of EnumServicesStatus, and the guest did not delete it.
fn is_usual_service(emu: &WindowsEmulator, name: &str) -> bool {
    !emu.regman.deleted_paths.contains(&get_service_path(name).to_lowercase())
        && adv32defs::EMULATED_SERVICES.iter().any(|(known, ..)| known.eq_ignore_ascii_case(name))
}

/// Test if a service is one of EnumServicesStatus or has a registry key, and the guest did not delete it.
fn has_service(emu: &WindowsEmulator, name: &str) -> bool {
    let path = get_service_path(name).to_lowercase();
    is_usual_service(emu, name)
        || !emu.regman.deleted_paths.contains(&path)
            && emu.regman.get_key_paths().iter().any(|known| known.to_lowercase() == path)
}

/// Set the last error and return 0.
fn fail(emu: &mut WindowsEmulator, code: u32) -> Result<u32> {
    emu.set_last_error(code)?;
    Ok(0)
}

/// Set the last error to ERROR_SUCCESS and return 1.
fn succeed(emu: &mut WindowsEmulator) -> Result<u32> {
    emu.set_last_error(windefs::ERROR_SUCCESS)?;
    Ok(1)
}

/// Read the string at `address` and show it as the display of the argument `arg`. A NULL pointer gives an empty string.
fn read_arg_string(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    arg: &str,
    address: u64,
    cw: usize,
) -> Result<String> {
    if address == 0 {
        return Ok(String::new());
    }
    let text = emu.read_mem_string(address, cw, 0)?;
    ctx.arg(arg).set_display(&text);
    Ok(text)
}

fn count_chars(text: &str) -> u32 {
    text.chars().count() as u32
}

/// Open `lpSubKey` below `hKey` and write the new handle to `phkResult`.
///
/// Without a subkey, the handle is `hKey` itself, or a new handle to the same key when `new_handle` is set. `access` is
/// the REGSAM value of the call, for the event.
fn open_key(
    emu: &mut WindowsEmulator,
    hKey: u64,
    lpSubKey: u64,
    phkResult: u64,
    ctx: &ApiContext,
    new_handle: bool,
    access: u64,
) -> Result<u32> {
    let mut rv = windefs::ERROR_SUCCESS;

    let hkey_name = match regdefs::get_hkey_type(hKey) {
        Some(name) => {
            ctx.arg("hKey").set_display(name);
            name.to_owned()
        }
        None => {
            let Some(key) = RegistryManager::get_key(emu, hKey) else {
                return Ok(windefs::ERROR_INVALID_HANDLE);
            };
            key.borrow().path.clone()
        }
    };

    let mut hnd = Some(hKey);
    let cw = ctx.get_char_width();
    let sub_key = read_arg_string(emu, ctx, "lpSubKey", lpSubKey, cw)?;

    if !sub_key.is_empty() {
        let separator = if sub_key.starts_with('\\') { "" } else { "\\" };
        hnd = api::reg_open_key(emu, &format!("{hkey_name}{separator}{sub_key}"), false, 0, access)?;
        if hnd.is_none() {
            rv = windefs::ERROR_FILE_NOT_FOUND;
        }
    } else if new_handle {
        hnd = api::reg_open_key(emu, &hkey_name, false, 0, access)?;
    }

    if phkResult != 0 {
        api::write_ptr(emu, phkResult, hnd.unwrap_or(0))?;
    }

    Ok(rv)
}

fn write_value_type(emu: &mut WindowsEmulator, val: &RegValue, lpType: u64, arg: &HandlerArg) -> Result<()> {
    if lpType == 0 {
        return Ok(());
    }
    let code = val.get_type();
    api::write_dword(emu, lpType, code)?;
    arg.set_display(decode(&REG_VALUE_TYPE::TABLE, code.into()));
    Ok(())
}

/// Write the type, the data and the data size of `val` for a value query, and return the status.
///
/// `size` is the size of the `lpData` buffer. Without `lpData`, the function writes only the type and the size.
#[allow(clippy::too_many_arguments)]
fn write_value_data(
    emu: &mut WindowsEmulator,
    val: &Shared<RegValue>,
    cw: usize,
    lpType: u64,
    type_arg: &HandlerArg,
    lpData: u64,
    lpcbData: u64,
    size: u64,
) -> Result<u32> {
    let val = val.borrow().clone();
    write_value_type(emu, &val, lpType, type_arg)?;
    let output = val.get_bytes(cw as u64);
    if lpcbData != 0 {
        api::write_dword(emu, lpcbData, output.len() as u32)?;
    }
    if lpData == 0 {
        return Ok(windefs::ERROR_SUCCESS);
    }
    if lpcbData == 0 {
        return Ok(windefs::ERROR_INVALID_PARAMETER);
    }
    if output.len() as u64 > size {
        return Ok(windefs::ERROR_MORE_DATA);
    }
    emu.mem_write(lpData, &output)?;
    Ok(windefs::ERROR_SUCCESS)
}

/// Write the name of subkey `dwIndex` to `lpName`, a buffer of `cch` characters. Return the status and the name.
fn enum_key(
    emu: &mut WindowsEmulator,
    hKey: u64,
    dwIndex: u32,
    lpName: u64,
    cch: u32,
    ctx: &ApiContext,
) -> Result<(u32, String)> {
    let cw = ctx.get_char_width();
    let empty = String::new();
    if hKey == 0 {
        return Ok((windefs::ERROR_INVALID_HANDLE, empty));
    }
    let Some(key) = RegistryManager::get_key(emu, hKey) else {
        return Ok((windefs::ERROR_INVALID_HANDLE, empty));
    };
    ctx.arg("hKey").set_display(&key.borrow().path);
    let subkeys = RegistryManager::list_subkeys(emu, &key, hKey)?;
    let Some(name) = subkeys.into_iter().nth(dwIndex as usize) else {
        return Ok((windefs::ERROR_NO_MORE_ITEMS, empty));
    };
    if lpName == 0 {
        return Ok((windefs::ERROR_INVALID_PARAMETER, empty));
    }
    if cch < count_chars(&name) + 1 {
        return Ok((windefs::ERROR_MORE_DATA, name));
    }
    emu.write_mem_string(&name, lpName, cw)?;
    Ok((windefs::ERROR_SUCCESS, name))
}

/// Open a handle for `token` and write it to `address`. Set the last error and return the BOOL of the API.
fn write_token_handle(emu: &mut WindowsEmulator, token: Shared<Token>, address: u64) -> Result<u32> {
    let handle = emu.new_handle(token);
    if address == 0 {
        return fail(emu, windefs::ERROR_INVALID_PARAMETER);
    }
    api::write_ptr(emu, address, handle)?;
    succeed(emu)
}

/// Read a SID as a string such as `S-1-5-18`. Returns `None` if the address is not valid.
fn read_sid_text(emu: &mut WindowsEmulator, sid: u64) -> Result<Option<String>> {
    let length = get_sid_length(emu, sid)?;
    if length == 0 {
        return Ok(None);
    }
    let data = emu.mem_read(sid, length as usize)?;
    let authority = data[2..8].iter().fold(0_u64, |value, byte| value << 8 | u64::from(*byte));
    let mut text = format!("S-{}-{authority}", data[0]);
    for subauthority in data[8..].as_chunks::<4>().0 {
        text += &format!("-{}", u32::from_le_bytes(*subauthority));
    }
    Ok(Some(text))
}

/// Get the length of a SID, or 0 if the address is not valid.
fn get_sid_length(emu: &mut WindowsEmulator, sid: u64) -> Result<u32> {
    let count_address = sid.wrapping_add(1);
    if sid == 0 || !emu.is_address_valid(count_address) {
        return Ok(0);
    }
    let [count] = emu.mem_read_array(count_address)?;
    Ok(8 + 4 * u32::from(count))
}

/// Get the first 8 bytes of a SID: the revision, the number of subauthorities and the identifier authority.
fn read_sid_header(emu: &mut WindowsEmulator, count: u8, pIdentifierAuthority: u64) -> Result<Vec<u8>> {
    let authority: [u8; 6] = emu.mem_read_array(pIdentifierAuthority)?;
    Ok([&[1, count], authority.as_slice()].concat())
}

fn with_md5_context<T>(emu: &mut WindowsEmulator, address: u64, access: impl FnOnce(&mut Hasher) -> T) -> T {
    let contexts = &mut state::get_state::<AdvApi32State>(emu).md5_contexts;
    access(contexts.entry(address).or_insert_with(|| Hasher::new(HashAlgorithm::Md5)))
}

/// Write `value` to `pbData` and its size to `pdwDataLen`, and return the BOOL of a CryptoAPI query.
fn write_crypt_data(emu: &mut WindowsEmulator, value: &[u8], pbData: u64, pdwDataLen: u64) -> Result<u32> {
    let size = emu.read_u32(pdwDataLen)?;
    api::write_dword(emu, pdwDataLen, value.len() as u32)?;
    if pbData == 0 {
        return Ok(1);
    }
    if (size as usize) < value.len() {
        return fail(emu, windefs::ERROR_MORE_DATA);
    }
    emu.mem_write(pbData, value)?;
    Ok(1)
}

/// Read `size` bytes. The address does not matter if the size is 0.
fn read_data(emu: &mut WindowsEmulator, address: u64, size: u32) -> Result<Vec<u8>> {
    if size == 0 { Ok(Vec::new()) } else { emu.mem_read(address, size as usize) }
}

fn get_random_bytes(emu: &mut WindowsEmulator, size: usize) -> Vec<u8> {
    emu.rng.randbytes(size as u64).unwrap_or_default()
}

pub struct AdvApi32;

#[api_handler("advapi32")]
impl AdvApi32 {
    // LSTATUS RegOpenKey(HKEY hKey, LPCTSTR lpSubKey, PHKEY phkResult);
    #[apihook("RegOpenKey", argc = 3)]
    fn RegOpenKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpSubKey, phkResult] = argv else { unreachable!() };
        open_key(emu, hKey, lpSubKey, phkResult, ctx, false, 0)
    }

    // LSTATUS RegOpenKeyEx(HKEY hKey, LPCTSTR lpSubKey, DWORD ulOptions, REGSAM samDesired, PHKEY phkResult);
    #[apihook("RegOpenKeyEx", argc = 5)]
    fn RegOpenKeyEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpSubKey, _ulOptions, samDesired, phkResult] = argv else { unreachable!() };
        open_key(emu, hKey, lpSubKey, phkResult, ctx, true, samDesired)
    }

    // LSTATUS RegQueryValueEx(HKEY hKey, LPCTSTR lpValueName, LPDWORD lpReserved, LPDWORD lpType, LPBYTE lpData,
    //     LPDWORD lpcbData);
    #[apihook("RegQueryValueEx", argc = 6)]
    fn RegQueryValueEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpValueName, _lpReserved, lpType, lpData, lpcbData] = argv else { unreachable!() };

        let cw = ctx.get_char_width();
        let value_name = read_arg_string(emu, ctx, "lpValueName", lpValueName, cw)?;

        let mut length = 0;
        if lpcbData != 0 {
            length = emu.read_u32(lpcbData)?;
            ctx.arg("lpcbData").set_display(format!("{length:#x}"));
        }

        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };
        let size = u64::from(length);
        let val = RegistryManager::read_value(emu, &key, &value_name, cw as u64, hKey, lpData, Some(size))?;
        let Some(val) = val else { return Ok(windefs::ERROR_FILE_NOT_FOUND) };
        write_value_data(emu, &val, cw, lpType, &ctx.arg("lpType"), lpData, lpcbData, size)
    }

    // LSTATUS RegSetValueEx(HKEY hKey, LPCTSTR lpValueName, DWORD Reserved, DWORD dwType, const BYTE *lpData,
    //     DWORD cbData);
    #[apihook("RegSetValueEx", argc = 6)]
    fn RegSetValueEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpValueName, _Reserved, dwType, lpData, cbData] = argv else { unreachable!() };
        let (dwType, cbData) = (dwType as u32, cbData as u32);

        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };

        let cw = ctx.get_char_width();
        let value_name = read_arg_string(emu, ctx, "lpValueName", lpValueName, cw)?;

        let is_text = matches!(
            dwType,
            REG_VALUE_TYPE::REG_SZ | REG_VALUE_TYPE::REG_EXPAND_SZ | REG_VALUE_TYPE::REG_MULTI_SZ
        );
        let mut value_data = if is_text { RegData::Str(String::new()) } else { RegData::Bytes(Vec::new()) };
        let mut raw = Vec::new();
        if lpData != 0 && cbData != 0 {
            raw = emu.mem_read(lpData, cbData as usize)?;
            let to_int = |size: usize| {
                let bytes = raw.iter().take(size).rev();
                RegData::Int(bytes.fold(0, |value, byte| value << 8 | i128::from(*byte)))
            };
            value_data = match dwType {
                _ if is_text => {
                    let text = api::decode_string(&raw, cw)?.trim_end_matches('\0').to_owned();
                    ctx.arg("lpData").set_display(&text);
                    RegData::Str(text)
                }
                REG_VALUE_TYPE::REG_DWORD => to_int(4),
                REG_VALUE_TYPE::REG_QWORD => to_int(8),
                _ => RegData::Bytes(raw.clone()),
            };
        }

        RegistryManager::write_value(emu, &key, &value_name, dwType, value_data, &raw, hKey, lpData)?;

        Ok(windefs::ERROR_SUCCESS)
    }

    // LSTATUS RegCloseKey(HKEY hKey);
    #[apihook("RegCloseKey", argc = 1)]
    fn RegCloseKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let is_closed = RegistryManager::close_key(emu, argv[0]);
        Ok(if is_closed { windefs::ERROR_SUCCESS } else { windefs::ERROR_INVALID_HANDLE })
    }

    // LSTATUS RegEnumKey(HKEY hKey, DWORD dwIndex, LPTSTR lpName, DWORD cchName);
    #[apihook("RegEnumKey", argc = 4)]
    fn RegEnumKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, dwIndex, lpName, cchName] = argv else { unreachable!() };
        Ok(enum_key(emu, hKey, dwIndex as u32, lpName, cchName as u32, ctx)?.0)
    }

    // LSTATUS RegEnumKeyEx(HKEY hKey, DWORD dwIndex, LPTSTR lpName, LPDWORD lpcchName, LPDWORD lpReserved,
    //     LPTSTR lpClass, LPDWORD lpcchClass, PFILETIME lpftLastWriteTime);
    #[apihook("RegEnumKeyEx", argc = 8)]
    fn RegEnumKeyEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, dwIndex, lpName, lpcchName, ..] = argv else { unreachable!() };

        let cch = if lpcchName != 0 { emu.read_u32(lpcchName)? } else { 0 };
        let (rv, name) = enum_key(emu, hKey, dwIndex as u32, lpName, cch, ctx)?;
        if rv == windefs::ERROR_SUCCESS {
            api::write_dword(emu, lpcchName, count_chars(&name))?;
        }
        Ok(rv)
    }

    // LSTATUS RegEnumValue(HKEY hKey, DWORD dwIndex, LPTSTR lpValueName, LPDWORD lpcchValueName, LPDWORD lpReserved,
    //     LPDWORD lpType, LPBYTE lpData, LPDWORD lpcbData);
    /// The handler gives the values in the order in which the registry manager created them. The registry manager records
    /// a `reg_read_value` event for each value that the handler gives, also when the guest asks only for the name.
    #[apihook("RegEnumValue", argc = 8)]
    fn RegEnumValue(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, dwIndex, lpValueName, lpcchValueName, _lpReserved, lpType, lpData, lpcbData] = argv
        else {
            unreachable!()
        };

        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };
        ctx.arg("hKey").set_display(&key.borrow().path);

        let value = key.borrow().get_values().get(dwIndex as u32 as usize).cloned();
        let Some(value) = value else { return Ok(windefs::ERROR_NO_MORE_ITEMS) };
        if lpValueName == 0 || lpcchValueName == 0 || (lpData != 0 && lpcbData == 0) {
            return Ok(windefs::ERROR_INVALID_PARAMETER);
        }

        let name = value.borrow().name.clone();
        if emu.read_u32(lpcchValueName)? < count_chars(&name) + 1 {
            return Ok(windefs::ERROR_MORE_DATA);
        }
        let cw = ctx.get_char_width();
        emu.write_mem_string(&name, lpValueName, cw)?;
        api::write_dword(emu, lpcchValueName, count_chars(&name))?;

        let size = if lpcbData != 0 { emu.read_u32(lpcbData)?.into() } else { 0 };
        let val = RegistryManager::read_value(emu, &key, &name, cw as u64, hKey, lpData, Some(size))?;
        let val = val.unwrap_or(value);
        write_value_data(emu, &val, cw, lpType, &ctx.arg("lpType"), lpData, lpcbData, size)
    }

    // LSTATUS RegCreateKey(HKEY hKey, LPCTSTR lpSubKey, PHKEY phkResult);
    #[apihook("RegCreateKey", argc = 3)]
    fn RegCreateKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpSubKey, phkResult] = argv else { unreachable!() };
        if hKey == 0 {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        }
        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };
        let path = key.borrow().path.clone();
        ctx.arg("hKey").set_display(&path);
        let sub_key = read_arg_string(emu, ctx, "lpSubKey", lpSubKey, ctx.get_char_width())?;
        let mut hnd = hKey;
        if !sub_key.is_empty() {
            let sub_key_path = format!("{path}\\{}", sub_key.trim_start_matches('\\'));
            hnd = api::reg_open_key(emu, &sub_key_path, true, 0, 0)?.unwrap_or_default();
        }
        if phkResult != 0 {
            api::write_ptr(emu, phkResult, hnd)?;
        }
        Ok(windefs::ERROR_SUCCESS)
    }

    // LSTATUS RegCreateKeyEx(HKEY hKey, LPCTSTR lpSubKey, DWORD Reserved, LPTSTR lpClass, DWORD dwOptions,
    //     REGSAM samDesired, const LPSECURITY_ATTRIBUTES lpSecurityAttributes, PHKEY phkResult,
    //     LPDWORD lpdwDisposition);
    #[apihook("RegCreateKeyEx", argc = 9)]
    fn RegCreateKeyEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            hKey,
            lpSubKey,
            _Reserved,
            _lpClass,
            _dwOptions,
            samDesired,
            _lpSecurityAttributes,
            phkResult,
            lpdwDisposition,
        ] = argv
        else {
            unreachable!()
        };

        let mut key_path = match regdefs::get_hkey_type(hKey) {
            Some(name) => {
                ctx.arg("hKey").set_display(name);
                name.to_owned()
            }
            None => {
                let Some(key) = RegistryManager::get_key(emu, hKey) else {
                    return Ok(windefs::ERROR_INVALID_HANDLE);
                };
                key.borrow().path.clone()
            }
        };

        let sub_key = read_arg_string(emu, ctx, "lpSubKey", lpSubKey, ctx.get_char_width())?;
        if !key_path.is_empty() && !sub_key.is_empty() {
            if !sub_key.starts_with('\\') {
                key_path.push('\\');
            }
            key_path += &sub_key;
        }

        let disp = if emu.regman.get_key_from_path(&key_path).is_some() {
            regdefs::REG_OPENED_EXISTING_KEY
        } else {
            regdefs::REG_CREATED_NEW_KEY
        };
        let Some(hnd) = api::reg_open_key(emu, &key_path, true, disp.into(), samDesired)? else {
            return Ok(windefs::ERROR_PATH_NOT_FOUND);
        };

        if phkResult != 0 {
            api::write_ptr(emu, phkResult, hnd)?;
        }
        if lpdwDisposition != 0 {
            api::write_dword(emu, lpdwDisposition, disp)?;
        }

        Ok(windefs::ERROR_SUCCESS)
    }

    // LSTATUS RegDeleteValue(HKEY hKey, LPCTSTR lpValueName);
    #[apihook("RegDeleteValue", argc = 2)]
    fn RegDeleteValue(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, lpValueName] = argv else { unreachable!() };

        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };

        let value_name = read_arg_string(emu, ctx, "lpValueName", lpValueName, ctx.get_char_width())?;

        if !RegistryManager::delete_value(emu, &key, &value_name, hKey)? {
            return Ok(windefs::ERROR_FILE_NOT_FOUND);
        }
        Ok(windefs::ERROR_SUCCESS)
    }

    // LSTATUS RegQueryInfoKey(HKEY hKey, LPTSTR lpClass, LPDWORD lpcchClass, LPDWORD lpReserved, LPDWORD lpcSubKeys,
    //     LPDWORD lpcbMaxSubKeyLen, LPDWORD lpcbMaxClassLen, LPDWORD lpcValues, LPDWORD lpcbMaxValueNameLen,
    //     LPDWORD lpcbMaxValueLen, LPDWORD lpcbSecurityDescriptor, PFILETIME lpftLastWriteTime);
    /// The class is empty, and the security descriptor length and the last write time are 0.
    #[apihook("RegQueryInfoKey", argc = 12)]
    fn RegQueryInfoKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            hKey,
            lpClass,
            lpcchClass,
            _lpReserved,
            lpcSubKeys,
            lpcbMaxSubKeyLen,
            lpcbMaxClassLen,
            lpcValues,
            lpcbMaxValueNameLen,
            lpcbMaxValueLen,
            lpcbSecurityDescriptor,
            lpftLastWriteTime,
        ] = argv
        else {
            unreachable!()
        };

        ctx.arg("hKey").set_display(regdefs::get_hkey_type(hKey));

        let Some(key) = RegistryManager::get_key(emu, hKey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };

        let cw = ctx.get_char_width();
        let subkey_names = emu.regman.get_subkeys(&key);
        let values: Vec<RegValue> =
            key.borrow().get_values().iter().map(|value| value.borrow().clone()).collect();
        if lpClass != 0 {
            emu.write_mem_string("", lpClass, cw)?;
        }
        let max_name_length =
            |names: &mut dyn Iterator<Item = &str>| names.map(count_chars).max().unwrap_or(0);
        for (ptr, val) in [
            (lpcchClass, 0),
            (lpcSubKeys, subkey_names.len() as u32),
            (lpcbMaxSubKeyLen, max_name_length(&mut subkey_names.iter().map(String::as_str))),
            (lpcbMaxClassLen, 0),
            (lpcValues, values.len() as u32),
            (lpcbMaxValueNameLen, max_name_length(&mut values.iter().map(RegValue::get_name))),
            (
                lpcbMaxValueLen,
                values.iter().map(|value| value.get_bytes(cw as u64).len()).max().unwrap_or(0) as u32,
            ),
            (lpcbSecurityDescriptor, 0),
        ] {
            if ptr != 0 {
                api::write_dword(emu, ptr, val)?;
            }
        }
        if lpftLastWriteTime != 0 {
            emu.mem_write(lpftLastWriteTime, &[0; 8])?;
        }

        Ok(windefs::ERROR_SUCCESS)
    }

    // BOOL OpenProcessToken(HANDLE ProcessHandle, DWORD DesiredAccess, PHANDLE TokenHandle);
    #[apihook("OpenProcessToken", argc = 3)]
    fn OpenProcessToken(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, _DesiredAccess, TokenHandle] = argv else { unreachable!() };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };
        let token = process.borrow().token.clone();
        write_token_handle(emu, token, TokenHandle)
    }

    // BOOL OpenThreadToken(HANDLE ThreadHandle, DWORD DesiredAccess, BOOL OpenAsSelf, PHANDLE TokenHandle);
    #[apihook("OpenThreadToken", argc = 4)]
    fn OpenThreadToken(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, _DesiredAccess, _OpenAsSelf, TokenHandle] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };
        let token = thread.borrow().token.clone();
        write_token_handle(emu, token, TokenHandle)
    }

    // BOOL DuplicateTokenEx(HANDLE hExistingToken, DWORD dwDesiredAccess, LPSECURITY_ATTRIBUTES lpTokenAttributes,
    //     SECURITY_IMPERSONATION_LEVEL ImpersonationLevel, TOKEN_TYPE TokenType, PHANDLE phNewToken);
    #[apihook("DuplicateTokenEx", argc = 6)]
    fn DuplicateTokenEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let (hExistingToken, phNewToken) = (argv[0], argv[5]);
        if emu.get_handle_object::<Shared<Token>>(hExistingToken).is_none() {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }
        let new_token = Shared::new(Token::new(emu));
        emu.add_object(new_token.clone());
        write_token_handle(emu, new_token, phNewToken)
    }

    // BOOL SetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
    //     LPVOID TokenInformation, DWORD TokenInformationLength);
    #[apihook("SetTokenInformation", argc = 4)]
    fn SetTokenInformation(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // BOOL StartServiceCtrlDispatcher(const SERVICE_TABLE_ENTRY *lpServiceStartTable);
    #[apihook("StartServiceCtrlDispatcher", argc = 1)]
    fn StartServiceCtrlDispatcher(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let mut lpServiceStartTable = argv[0];

        let cw = ctx.get_char_width();

        let mut table = "lpServiceStartTable=[".to_owned();

        // The table ends at a NULL name; a name that cannot be read ends it too
        loop {
            let mut entry = adv32defs::SERVICE_TABLE_ENTRY::new(emu.ptr_size);
            emu.mem_cast(&mut entry, lpServiceStartTable)?;
            if entry.lpServiceName == 0 || !emu.is_address_valid(entry.lpServiceName) {
                break;
            }
            let service_name = emu.read_mem_string(entry.lpServiceName, cw, 0)?;
            table += &format!(" {{ lpServiceName={service_name}");

            if entry.lpServiceProc != 0 {
                let service_main = entry.lpServiceProc;
                table += &format!(", lpServiceProc={service_main:#x} }} ");
                let (argc, svc_argv) = emu.build_service_main_args(&service_name, cw)?;
                let args = [argc, svc_argv];
                api::queue_run(emu, RunType::ServiceMain, service_main, &args, Some(&service_name))?;
            } else {
                table += ", lpServiceProc=NULL } ";
            }

            lpServiceStartTable = lpServiceStartTable.wrapping_add(entry.sizeof() as u64);
        }

        table += "]";
        ctx.arg("lpServiceStartTable").set_display(table);

        succeed(emu)
    }

    // SERVICE_STATUS_HANDLE RegisterServiceCtrlHandler(LPCTSTR lpServiceName, LPHANDLER_FUNCTION lpHandlerProc);
    #[apihook("RegisterServiceCtrlHandler", argc = 2)]
    fn RegisterServiceCtrlHandler(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        // dummy SERVICE_STATUS_HANDLE
        let hnd = emu.handle_allocator.allocate_handle();
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(hnd)
    }

    // SERVICE_STATUS_HANDLE RegisterServiceCtrlHandlerEx(LPCTSTR lpServiceName, LPHANDLER_FUNCTION_EX lpHandlerProc,
    //     LPVOID lpContext);
    #[apihook("RegisterServiceCtrlHandlerEx", argc = 3)]
    fn RegisterServiceCtrlHandlerEx(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        Self::RegisterServiceCtrlHandler(emu, &argv[..2], ctx)
    }

    // BOOL SetServiceStatus(SERVICE_STATUS_HANDLE hServiceStatus, LPSERVICE_STATUS lpServiceStatus);
    #[apihook("SetServiceStatus", argc = 2)]
    fn SetServiceStatus(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        succeed(emu)
    }

    // BOOL RevertToSelf();
    #[apihook("RevertToSelf", argc = 0)]
    fn RevertToSelf(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // BOOL ImpersonateLoggedOnUser(HANDLE hToken);
    #[apihook("ImpersonateLoggedOnUser", argc = 1)]
    fn ImpersonateLoggedOnUser(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // SC_HANDLE OpenSCManager(LPCTSTR lpMachineName, LPCTSTR lpDatabaseName, DWORD dwDesiredAccess);
    #[apihook("OpenSCManager", argc = 3)]
    fn OpenSCManager(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let hScm = emu.mem_map(8, MapOptions::default())?;
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(hScm)
    }

    // SC_HANDLE CreateService(SC_HANDLE hSCManager, LPCTSTR lpServiceName, LPCTSTR lpDisplayName,
    //     DWORD dwDesiredAccess, DWORD dwServiceType, DWORD dwStartType, DWORD dwErrorControl, LPCTSTR lpBinaryPathName,
    //     LPCTSTR lpLoadOrderGroup, LPDWORD lpdwTagId, LPCTSTR lpDependencies, LPCTSTR lpServiceStartName,
    //     LPCTSTR lpPassword);
    #[apihook("CreateService", argc = 13)]
    fn CreateService(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            _hSCManager,
            lpServiceName,
            lpDisplayName,
            _dwDesiredAccess,
            dwServiceType,
            dwStartType,
            dwErrorControl,
            lpBinaryPathName,
            ..,
        ] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();

        let sname = read_arg_string(emu, ctx, "lpServiceName", lpServiceName, cw)?;
        let dname = read_arg_string(emu, ctx, "lpDisplayName", lpDisplayName, cw)?;
        let bpname = read_arg_string(emu, ctx, "lpBinaryPathName", lpBinaryPathName, cw)?;

        let path = get_service_path(&sname);
        if lpServiceName != 0 {
            let is_usual = is_usual_service(emu, &sname);
            let key = emu.regman.create_key(&path)?;
            let mut key = key.borrow_mut();
            // A program can create the registry key of its service before the service.
            if is_usual || key.get_value("ImagePath").is_some() {
                emu.set_last_error(windefs::ERROR_SERVICE_EXISTS)?;
                return Ok(0);
            }
            for (name, value) in
                [("Type", dwServiceType), ("Start", dwStartType), ("ErrorControl", dwErrorControl)]
            {
                key.create_value(name, REG_VALUE_TYPE::REG_DWORD, RegData::Int(value.into()))?;
            }
            key.create_value("ImagePath", REG_VALUE_TYPE::REG_EXPAND_SZ, RegData::Str(bpname))?;
            if lpDisplayName != 0 {
                key.create_value("DisplayName", REG_VALUE_TYPE::REG_SZ, RegData::Str(dname))?;
            }
        }

        let hSvc = emu.mem_map(8, MapOptions::default())?;
        state::get_state::<AdvApi32State>(emu).services.insert(hSvc, sname);
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(hSvc)
    }

    // BOOL StartService(SC_HANDLE hService, DWORD dwNumServiceArgs, LPCTSTR *lpServiceArgVectors);
    /// Speakeasy does not model the state of services. StartService only returns success.
    #[apihook("StartService", argc = 3)]
    fn StartService(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        succeed(emu)
    }

    // BOOL StartServiceA(SC_HANDLE hService, DWORD dwNumServiceArgs, LPCSTR *lpServiceArgVectors);
    #[apihook("StartServiceA", argc = 3)]
    fn StartServiceA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::StartService(emu, argv, ctx)
    }

    // BOOL ControlService(SC_HANDLE hService, DWORD dwControl, LPSERVICE_STATUS lpServiceStatus);
    /// Speakeasy does not model the state of services. ControlService only returns success.
    #[apihook("ControlService", argc = 3)]
    fn ControlService(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        succeed(emu)
    }

    // BOOL QueryServiceStatus(SC_HANDLE hService, LPSERVICE_STATUS lpServiceStatus);
    /// Speakeasy does not model the state of services. Each service is SERVICE_RUNNING.
    #[apihook("QueryServiceStatus", argc = 2)]
    fn QueryServiceStatus(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hService, lpServiceStatus] = argv else { unreachable!() };

        if hService == 0 {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }

        if lpServiceStatus != 0 {
            let service_status = [
                ENUM_SERVICE_TYPE::SERVICE_WIN32_OWN_PROCESS,
                SERVICE_STATUS_CURRENT_STATE::SERVICE_RUNNING,
                adv32defs::SERVICE_ACCEPT_STOP,
                0,
                0,
                0,
                0,
            ];
            emu.mem_write(lpServiceStatus, &pack_u32(&service_status))?;
        }

        succeed(emu)
    }

    // BOOL QueryServiceConfig(SC_HANDLE hService, LPQUERY_SERVICE_CONFIG lpServiceConfig, DWORD cbBufSize,
    //     LPDWORD pcbBytesNeeded);
    #[apihook("QueryServiceConfig", argc = 4)]
    fn QueryServiceConfig(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hService, lpServiceConfig, cbBufSize, pcbBytesNeeded] = argv else { unreachable!() };

        if hService == 0 {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }

        let required = 4 * 4 + 5 * emu.ptr_size;

        if pcbBytesNeeded != 0 {
            api::write_dword(emu, pcbBytesNeeded, required as u32)?;
        }

        if lpServiceConfig == 0 || cbBufSize < required as u64 {
            return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
        }

        // SERVICE_WIN32_OWN_PROCESS, SERVICE_AUTO_START, SERVICE_ERROR_NORMAL. The other members are 0.
        let mut buf = pack_u32(&[0x10, 0x2, 0x1]);
        buf.resize(required, 0);

        emu.mem_write(lpServiceConfig, &buf)?;
        succeed(emu)
    }

    // BOOL CloseServiceHandle(SC_HANDLE hSCObject);
    /// The handler accepts each value, and keeps the memory that CreateService gives as the handle.
    #[apihook("CloseServiceHandle", argc = 1)]
    fn CloseServiceHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        state::get_state::<AdvApi32State>(emu).services.remove(&argv[0]);
        succeed(emu)
    }

    // BOOL ChangeServiceConfig(SC_HANDLE hService, DWORD dwServiceType, DWORD dwStartType, DWORD dwErrorControl,
    //     LPCTSTR lpBinaryPathName, LPCTSTR lpLoadOrderGroup, LPDWORD lpdwTagId, LPCTSTR lpDependencies,
    //     LPCTSTR lpServiceStartName, LPCTSTR lpPassword, LPCTSTR lpDisplayName);
    #[apihook("ChangeServiceConfig", argc = 11)]
    fn ChangeServiceConfig(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            _hService,
            _dwServiceType,
            _dwStartType,
            _dwErrorControl,
            lpBinaryPathName,
            lpLoadOrderGroup,
            _lpdwTagId,
            lpDependencies,
            lpServiceStartName,
            lpPassword,
            lpDisplayName,
        ] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        for (arg, address) in [
            ("lpBinaryPathName", lpBinaryPathName),
            ("lpLoadOrderGroup", lpLoadOrderGroup),
            ("lpDependencies", lpDependencies),
            ("lpServiceStartName", lpServiceStartName),
            ("lpPassword", lpPassword),
            ("lpDisplayName", lpDisplayName),
        ] {
            read_arg_string(emu, ctx, arg, address, cw)?;
        }

        succeed(emu)
    }

    // BOOL ChangeServiceConfig2(SC_HANDLE hService, DWORD dwInfoLevel, LPVOID lpInfo);
    #[apihook("ChangeServiceConfig2", argc = 3)]
    fn ChangeServiceConfig2(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        succeed(emu)
    }

    // BOOLEAN SystemFunction036(PVOID RandomBuffer, ULONG RandomBufferLength);
    /// RtlGenRandom is the name in the SDK of the export SystemFunction036.
    #[apihook("SystemFunction036", argc = 2)]
    fn RtlGenRandom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[RandomBuffer, RandomBufferLength] = argv else { unreachable!() };

        if RandomBuffer == 0 || RandomBufferLength == 0 {
            return Ok(false);
        }
        let data = emu.rng.randbytes(RandomBufferLength)?;
        emu.mem_write(RandomBuffer, &data)?;
        Ok(true)
    }

    // BOOL CryptAcquireContext(HCRYPTPROV *phProv, LPCTSTR szContainer, LPCTSTR szProvider, DWORD dwProvType,
    //     DWORD dwFlags);
    #[apihook("CryptAcquireContext", argc = 5)]
    fn CryptAcquireContext(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[phProv, szContainer, szProvider, dwProvType, dwFlags] = argv else { unreachable!() };
        let cw = ctx.get_char_width();

        let cont_str = read_arg_string(emu, ctx, "szContainer", szContainer, cw)?;
        let prov_str = read_arg_string(emu, ctx, "szProvider", szProvider, cw)?;

        let ptype = ProviderType::Number(dwProvType);
        let hnd = emu.cryptman.crypt_open(Some(cont_str), Some(prov_str), Some(ptype), Some(dwFlags));

        if phProv == 0 {
            return Ok(false);
        }
        api::write_ptr(emu, phProv, hnd)?;
        emu.set_last_error(windefs::ERROR_SUCCESS)?;
        Ok(true)
    }

    // BOOL CryptGenRandom(HCRYPTPROV hProv, DWORD dwLen, BYTE *pbBuffer);
    #[apihook("CryptGenRandom", argc = 3)]
    fn CryptGenRandom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_hProv, dwLen, pbBuffer] = argv else { unreachable!() };

        if pbBuffer == 0 {
            return Ok(false);
        }
        let data = emu.rng.randbytes(dwLen)?;
        emu.mem_write(pbBuffer, &data)?;
        Ok(true)
    }

    // BOOL AllocateAndInitializeSid(PSID_IDENTIFIER_AUTHORITY pIdentifierAuthority, BYTE nSubAuthorityCount,
    //     DWORD nSubAuthority0, DWORD nSubAuthority1, DWORD nSubAuthority2, DWORD nSubAuthority3, DWORD nSubAuthority4,
    //     DWORD nSubAuthority5, DWORD nSubAuthority6, DWORD nSubAuthority7, PSID *pSid);
    #[apihook("AllocateAndInitializeSid", argc = 11)]
    fn AllocateAndInitializeSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[pIdentifierAuthority, nSubAuthorityCount, ref subauthorities @ .., pSid] = argv else {
            unreachable!()
        };
        let nSubAuthorityCount = nSubAuthorityCount as u8;
        if pSid == 0 || pIdentifierAuthority == 0 || nSubAuthorityCount > 8 {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
            return Ok(false);
        }

        let sid = emu.mem_alloc(0x100, "api.struct.SID")?;
        let mut data = read_sid_header(emu, nSubAuthorityCount, pIdentifierAuthority)?;
        for subauthority in &subauthorities[..nSubAuthorityCount.into()] {
            data.extend((*subauthority as u32).to_le_bytes());
        }
        emu.mem_write(sid, &data)?;
        api::write_ptr(emu, pSid, sid)?;
        Ok(true)
    }

    // BOOL InitializeSid(PSID Sid, PSID_IDENTIFIER_AUTHORITY pIdentifierAuthority, BYTE nSubAuthorityCount);
    #[apihook("InitializeSid", argc = 3)]
    fn InitializeSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[Sid, pIdentifierAuthority, nSubAuthorityCount] = argv else { unreachable!() };
        let nSubAuthorityCount = nSubAuthorityCount as u8;
        if Sid == 0 || pIdentifierAuthority == 0 || nSubAuthorityCount > 15 {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
            return Ok(false);
        }
        let data = read_sid_header(emu, nSubAuthorityCount, pIdentifierAuthority)?;
        emu.mem_write(Sid, &data)?;
        Ok(true)
    }

    // DWORD GetSidLengthRequired(UCHAR nSubAuthorityCount);
    #[apihook("GetSidLengthRequired", argc = 1)]
    fn GetSidLengthRequired(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(8 + 4 * u32::from(argv[0] as u8))
    }

    // DWORD GetLengthSid(PSID pSid);
    #[apihook("GetLengthSid", argc = 1)]
    fn GetLengthSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_sid_length(emu, argv[0])
    }

    // BOOL IsValidSid(PSID pSid);
    #[apihook("IsValidSid", argc = 1)]
    fn IsValidSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let pSid = argv[0];
        if get_sid_length(emu, pSid)? == 0 {
            return Ok(false);
        }
        let [revision, count] = emu.mem_read_array(pSid)?;
        Ok(revision == 1 && count <= 15)
    }

    // BOOL CopySid(DWORD nDestinationSidLength, PSID pDestinationSid, PSID pSourceSid);
    #[apihook("CopySid", argc = 3)]
    fn CopySid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[nDestinationSidLength, pDestinationSid, pSourceSid] = argv else { unreachable!() };
        let size = get_sid_length(emu, pSourceSid)?;
        if size == 0 {
            return fail(emu, windefs::ERROR_INVALID_SID);
        }
        if nDestinationSidLength < size.into() {
            return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
        }
        let data = emu.mem_read(pSourceSid, size as usize)?;
        emu.mem_write(pDestinationSid, &data)?;
        Ok(1)
    }

    // BOOL CheckTokenMembership(HANDLE TokenHandle, PSID SidToCheck, PBOOL IsMember);
    #[apihook("CheckTokenMembership", argc = 3)]
    fn CheckTokenMembership(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let IsMember = argv[2];
        if IsMember == 0 {
            return Ok(false);
        }
        api::write_dword(emu, IsMember, 1)?;
        Ok(true)
    }

    // PVOID FreeSid(PSID pSid);
    #[apihook("FreeSid", argc = 1)]
    fn FreeSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let pSid = argv[0];
        if pSid != 0 {
            emu.mem_free(pSid)?;
        }
        Ok(0)
    }

    // DWORD GetSecurityInfo(HANDLE handle, SE_OBJECT_TYPE ObjectType, SECURITY_INFORMATION SecurityInfo,
    //     PSID *ppsidOwner, PSID *ppsidGroup, PACL *ppDacl, PACL *ppSacl, PSECURITY_DESCRIPTOR *ppSecurityDescriptor);
    #[apihook("GetSecurityInfo", argc = 8)]
    fn GetSecurityInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        if argv[0] == 0 {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        }
        // Objects carry no security descriptor, so every requested part is NULL
        for out in &argv[3..] {
            if *out != 0 {
                api::write_ptr(emu, *out, 0)?;
            }
        }
        Ok(windefs::ERROR_SUCCESS)
    }

    // DWORD SetSecurityInfo(HANDLE handle, SE_OBJECT_TYPE ObjectType, SECURITY_INFORMATION SecurityInfo,
    //     PSID psidOwner, PSID psidGroup, PACL pDacl, PACL pSacl);
    #[apihook("SetSecurityInfo", argc = 7)]
    fn SetSecurityInfo(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(if argv[0] == 0 { windefs::ERROR_INVALID_HANDLE } else { windefs::ERROR_SUCCESS })
    }

    // BOOL CryptReleaseContext(HCRYPTPROV hProv, DWORD dwFlags);
    #[apihook("CryptReleaseContext", argc = 2)]
    fn CryptReleaseContext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        if !emu.cryptman.crypt_close(argv[0]) {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }
        Ok(1)
    }

    // BOOL GetCurrentHwProfile(LPHW_PROFILE_INFO lpHwProfileInfo);
    #[apihook("GetCurrentHwProfile", argc = 1)]
    fn GetCurrentHwProfile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let lpHwProfileInfo = argv[0];

        if lpHwProfileInfo == 0 {
            return fail(emu, windefs::ERROR_INVALID_PARAMETER);
        }

        let cw = ctx.get_char_width();
        // dwDockInfo, szHwProfileGuid[39], szHwProfileName[80]
        let mut out = vec![0; 4];
        for (text, length) in [("{00000000-0000-0000-0000-000000000000}", 39), ("Speakeasy HW Profile", 80)] {
            let mut field = api::encode_string(text, cw)?;
            field.resize(length * cw, 0);
            out.extend(field);
        }
        emu.mem_write(lpHwProfileInfo, &out)?;
        succeed(emu)
    }

    // BOOL GetUserName(LPTSTR lpBuffer, LPDWORD pcbBuffer);
    #[apihook("GetUserName", argc = 2)]
    fn GetUserName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpBuffer, pcbBuffer] = argv else { unreachable!() };
        let cw = ctx.get_char_width();

        let user_name = emu.config.user.name.clone();
        ctx.arg("lpBuffer").set_display(&user_name);

        let need = count_chars(&user_name) + 1;
        let mut size = 0;
        if pcbBuffer != 0 {
            size = emu.read_u32(pcbBuffer)?;
            api::write_dword(emu, pcbBuffer, need)?;
        }
        if lpBuffer == 0 || size < need {
            return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
        }

        emu.write_mem_string(&user_name, lpBuffer, cw)?;
        Ok(1)
    }

    // BOOL LookupPrivilegeValue(LPCTSTR lpSystemName, LPCTSTR lpName, PLUID lpLuid);
    #[apihook("LookupPrivilegeValue", argc = 3)]
    fn LookupPrivilegeValue(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpSystemName, lpName, lpLuid] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        read_arg_string(emu, ctx, "lpSystemName", lpSystemName, cw)?;
        let name = read_arg_string(emu, ctx, "lpName", lpName, cw)?;
        let Some(index) = PRIVILEGE_NAMES.iter().position(|known| known.eq_ignore_ascii_case(&name)) else {
            emu.set_last_error(windefs::ERROR_NO_SUCH_PRIVILEGE)?;
            return Ok(false);
        };
        api::write_qword(emu, lpLuid, index as u64 + FIRST_PRIVILEGE_LUID)?;
        Ok(true)
    }

    // BOOL AdjustTokenPrivileges(HANDLE TokenHandle, BOOL DisableAllPrivileges, PTOKEN_PRIVILEGES NewState,
    //     DWORD BufferLength, PTOKEN_PRIVILEGES PreviousState, PDWORD ReturnLength);
    /// The token has each privilege, so the last error is never ERROR_NOT_ALL_ASSIGNED. The handler does not write
    /// PreviousState and ReturnLength.
    #[apihook("AdjustTokenPrivileges", argc = 6)]
    fn AdjustTokenPrivileges(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        if emu.get_handle_object::<Shared<Token>>(argv[0]).is_none() {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }
        succeed(emu)
    }

    // BOOL GetTokenInformation(HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass,
    //     LPVOID TokenInformation, DWORD TokenInformationLength, PDWORD ReturnLength);
    #[apihook("GetTokenInformation", argc = 5)]
    fn GetTokenInformation(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength] =
            argv
        else {
            unreachable!()
        };

        let (status, size) =
            query_token_information(emu, TokenInformationClass, TokenInformation, TokenInformationLength)?;
        if ReturnLength != 0 {
            api::write_dword(emu, ReturnLength, size)?;
        }
        if status == ddk::STATUS_SUCCESS {
            return Ok(1);
        }
        fail(emu, get_token_query_error(status))
    }

    // BOOL ConvertSidToStringSid(PSID Sid, LPTSTR *StringSid);
    #[apihook("ConvertSidToStringSid", argc = 2)]
    fn ConvertSidToStringSid(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[Sid, StringSid] = argv else { unreachable!() };
        let Some(text) = read_sid_text(emu, Sid)? else { return fail(emu, windefs::ERROR_INVALID_SID) };
        if StringSid == 0 {
            return fail(emu, windefs::ERROR_INVALID_PARAMETER);
        }

        let cw = ctx.get_char_width();
        let buf = emu.heap_alloc((text.len() as u64 + 1) * cw as u64, "LocalAlloc")?;
        emu.write_mem_string(&text, buf, cw)?;
        api::write_ptr(emu, StringSid, buf)?;
        ctx.arg("Sid").set_display(text);
        Ok(1)
    }

    // BOOL EqualSid(PSID pSid1, PSID pSid2);
    #[apihook("EqualSid", argc = 2)]
    fn EqualSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[pSid1, pSid2] = argv else { unreachable!() };
        let (len1, len2) = (get_sid_length(emu, pSid1)?, get_sid_length(emu, pSid2)?);
        if len1 == 0 || len1 != len2 {
            return Ok(false);
        }
        Ok(emu.mem_read(pSid1, len1 as usize)? == emu.mem_read(pSid2, len2 as usize)?)
    }

    // PSID_IDENTIFIER_AUTHORITY GetSidIdentifierAuthority(PSID pSid);
    #[apihook("GetSidIdentifierAuthority", argc = 1)]
    fn GetSidIdentifierAuthority(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        // IdentifierAuthority is at offset 0x02 in the SID structure
        Ok(argv[0].wrapping_add(2))
    }

    // PUCHAR GetSidSubAuthorityCount(PSID pSid);
    #[apihook("GetSidSubAuthorityCount", argc = 1)]
    fn GetSidSubAuthorityCount(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let pSid = argv[0];
        Ok(if pSid == 0 { 0 } else { pSid.wrapping_add(1) })
    }

    // PDWORD GetSidSubAuthority(PSID pSid, DWORD nSubAuthority);
    #[apihook("GetSidSubAuthority", argc = 2)]
    fn GetSidSubAuthority(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[pSid, nSubAuthority] = argv else { unreachable!() };
        // SubAuthorities begin at offset 0x8
        Ok(pSid.wrapping_add(8).wrapping_add(nSubAuthority.wrapping_mul(4)))
    }

    // BOOL LookupAccountName(LPCTSTR lpSystemName, LPCTSTR lpAccountName, PSID Sid, LPDWORD cbSid,
    //     LPTSTR ReferencedDomainName, LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
    /// Only the user of the config has a SID.
    #[apihook("LookupAccountName", argc = 7)]
    fn LookupAccountName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpSystemName, lpAccountName, Sid, cbSid, ReferencedDomainName, cchReferencedDomainName, peUse] =
            argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        read_arg_string(emu, ctx, "lpSystemName", lpSystemName, cw)?;

        if lpAccountName == 0 {
            return Ok(0);
        }

        let acctname = read_arg_string(emu, ctx, "lpAccountName", lpAccountName, cw)?;
        let str_sid = emu.config.user.sid.clone();
        if emu.config.user.name != acctname || str_sid.is_empty() {
            return Ok(0);
        }

        ctx.arg("Sid").set_display(&str_sid);
        let sid = windefs::convert_sid_str_to_struct(emu.ptr_size, &str_sid)?.get_bytes();

        let cbsid = emu.read_u32(cbSid)?;
        ctx.arg("cbSid").set_display(format!("{cbsid:#x}"));

        let domain = emu.config.system.domain.clone().unwrap_or_default();
        let domain_length = count_chars(&domain);
        let cchdomname = emu.read_u32(cchReferencedDomainName)?;
        ctx.arg("cchReferencedDomainName").set_display(format!("{cchdomname:#x}"));

        if Sid == 0
            || (cbsid as usize) < sid.len()
            || ReferencedDomainName == 0
            || cchdomname < domain_length + 1
        {
            api::write_dword(emu, cbSid, sid.len() as u32)?;
            api::write_dword(emu, cchReferencedDomainName, domain_length + 1)?;
            return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
        }

        emu.mem_write(Sid, &sid)?;

        emu.write_mem_string(&domain, ReferencedDomainName, cw)?;
        api::write_dword(emu, cchReferencedDomainName, domain_length)?;
        ctx.arg("ReferencedDomainName").set_display(domain);

        api::write_dword(emu, peUse, SID_TYPE_USER)?;
        ctx.arg("peUse").set_display("0x1");

        Ok(1)
    }

    // BOOL LookupAccountSid(LPCTSTR lpSystemName, PSID Sid, LPTSTR Name, LPDWORD cchName, LPTSTR ReferencedDomainName,
    //     LPDWORD cchReferencedDomainName, PSID_NAME_USE peUse);
    /// Only the user of the config and the well-known SIDs of `WELL_KNOWN_ACCOUNTS` have a name.
    #[apihook("LookupAccountSid", argc = 7)]
    fn LookupAccountSid(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpSystemName, Sid, Name, cchName, ReferencedDomainName, cchReferencedDomainName, peUse] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        read_arg_string(emu, ctx, "lpSystemName", lpSystemName, cw)?;

        if cchName == 0 || cchReferencedDomainName == 0 {
            return Ok(0);
        }

        let Some(sid) = read_sid_text(emu, Sid)? else { return fail(emu, windefs::ERROR_INVALID_SID) };
        ctx.arg("Sid").set_display(&sid);
        let (user, domain, sid_type) = if sid == emu.config.user.sid {
            let domain = emu.config.system.domain.clone().unwrap_or_default();
            (emu.config.user.name.clone(), domain, SID_TYPE_USER)
        } else if let Some(account) = WELL_KNOWN_ACCOUNTS.iter().find(|account| account.0 == sid) {
            (account.1.to_owned(), account.2.to_owned(), account.3)
        } else {
            return fail(emu, windefs::ERROR_NONE_MAPPED);
        };

        let name_size = emu.read_u32(cchName)?;
        let dom_size = emu.read_u32(cchReferencedDomainName)?;

        let (user_length, domain_length) = (count_chars(&user), count_chars(&domain));
        if Name == 0
            || ReferencedDomainName == 0
            || name_size < user_length + 1
            || dom_size < domain_length + 1
        {
            api::write_dword(emu, cchName, user_length + 1)?;
            api::write_dword(emu, cchReferencedDomainName, domain_length + 1)?;
            return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
        }

        emu.write_mem_string(&user, Name, cw)?;
        emu.write_mem_string(&domain, ReferencedDomainName, cw)?;
        api::write_dword(emu, cchName, user_length)?;
        api::write_dword(emu, cchReferencedDomainName, domain_length)?;
        if peUse != 0 {
            api::write_dword(emu, peUse, sid_type)?;
        }
        Ok(1)
    }

    // BOOL CreateProcessAsUser(HANDLE hToken, LPCTSTR lpApplicationName, LPTSTR lpCommandLine,
    //     LPSECURITY_ATTRIBUTES lpProcessAttributes, LPSECURITY_ATTRIBUTES lpThreadAttributes, BOOL bInheritHandles,
    //     DWORD dwCreationFlags, LPVOID lpEnvironment, LPCTSTR lpCurrentDirectory, LPSTARTUPINFO lpStartupInfo,
    //     LPPROCESS_INFORMATION lpProcessInformation);
    #[apihook("CreateProcessAsUser", argc = 11)]
    fn CreateProcessAsUser(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            _hToken,
            lpApplicationName,
            lpCommandLine,
            _lpProcessAttributes,
            _lpThreadAttributes,
            _bInheritHandles,
            dwCreationFlags,
            _lpEnvironment,
            lpCurrentDirectory,
            _lpStartupInfo,
            lpProcessInformation,
        ] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        let appstr = read_arg_string(emu, ctx, "lpApplicationName", lpApplicationName, cw)?;
        let cmdstr = if lpCommandLine != 0 {
            read_arg_string(emu, ctx, "lpCommandLine", lpCommandLine, cw)?
        } else {
            appstr.clone()
        };
        let cdstr = read_arg_string(emu, ctx, "lpCurrentDirectory", lpCurrentDirectory, cw)?;

        let process = match emu.create_process(&appstr, &cmdstr, true, &cdstr) {
            Err(EmuError::IsADirectory(_)) => return fail(emu, windefs::ERROR_ACCESS_DENIED),
            Err(EmuError::FileSystem(_)) => return fail(emu, windefs::ERROR_FILE_NOT_FOUND),
            process => process?,
        };
        let mut get_object_handle = |object: Object| {
            let handle = emu.get_object_handle(&object);
            handle.ok_or_else(|| EmuError::Value("the object manager does not have the object".to_owned()))
        };
        let proc_hnd = get_object_handle(process.clone().into())?;

        let thread = process.borrow().threads[0].clone();
        let thread_hnd = get_object_handle(thread.clone().into())?;

        if dwCreationFlags & u64::from(PROCESS_CREATION_FLAGS::CREATE_SUSPENDED) != 0 {
            thread.borrow_mut().suspend_count = 1;
        }

        let mut info = k32defs::PROCESS_INFORMATION::new(emu.ptr_size);
        emu.mem_cast(&mut info, lpProcessInformation)?;
        info.hProcess = proc_hnd;
        info.hThread = thread_hnd;
        info.dwProcessId = process.borrow().pid();
        info.dwThreadId = thread.borrow().tid;

        emu.mem_write(lpProcessInformation, &info.get_bytes())?;

        api::record_process_event(emu, &process, EventType::ProcessCreate, ProcessEventDetails::default())?;
        Ok(1)
    }

    // BOOL CryptCreateHash(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTKEY hKey, DWORD dwFlags, HCRYPTHASH *phHash);
    #[apihook("CryptCreateHash", argc = 5)]
    fn CryptCreateHash(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hProv, Algid, hKey, _dwFlags, phHash] = argv else { unreachable!() };
        let algorithm = get_hash_algorithm(Algid);
        ctx.arg("Algid").set_display(algorithm.map(|(name, _)| name));

        if hKey != 0 {
            return Ok(0);
        }

        let Some((_, algorithm)) = algorithm else { return fail(emu, adv32defs::NTE_BAD_ALGID) };

        let hnd = emu.cryptman.create_hash(Hasher::new(algorithm));
        api::write_ptr(emu, phHash, hnd)?;
        Ok(1)
    }

    // BOOL CryptHashData(HCRYPTHASH hHash, const BYTE *pbData, DWORD dwDataLen, DWORD dwFlags);
    #[apihook("CryptHashData", argc = 4)]
    fn CryptHashData(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hHash, pbData, dwDataLen, _dwFlags] = argv else { unreachable!() };
        let Some(hash) = emu.cryptman.get_hash_object(hHash) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        if dwDataLen == 0 {
            return Ok(1);
        }

        let data = emu.mem_read(pbData, dwDataLen as usize)?;
        hash.borrow_mut().hasher.update(&data);
        Ok(1)
    }

    // BOOL CryptGetHashParam(HCRYPTHASH hHash, DWORD dwParam, BYTE *pbData, DWORD *pdwDataLen, DWORD dwFlags);
    #[apihook("CryptGetHashParam", argc = 5)]
    fn CryptGetHashParam(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hHash, dwParam, pbData, pdwDataLen, _dwFlags] = argv else { unreachable!() };

        let param_name = match dwParam {
            1 => Some("HP_ALGID"),
            2 => Some("HP_HASHVAL"),
            4 => Some("HP_HASHSIZE"),
            5 => Some("HP_HMAC_INFO"),
            _ => None,
        };
        ctx.arg("dwParam").set_display(param_name);

        let Some(hash) = emu.cryptman.get_hash_object(hHash) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let value = match u32::try_from(dwParam) {
            Ok(adv32defs::HP_HASHVAL) => hash.borrow().hasher.digest(),
            Ok(adv32defs::HP_HASHSIZE) => (hash.borrow().hasher.digest_size() as u32).to_le_bytes().to_vec(),
            _ => return Ok(1),
        };

        write_crypt_data(emu, &value, pbData, pdwDataLen)
    }

    // void MD5Init(MD5_CTX *context);
    #[apihook("MD5Init", argc = 1)]
    fn MD5Init(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let context = argv[0];
        with_md5_context(emu, context, |md5| *md5 = Hasher::new(HashAlgorithm::Md5));
        let mut data = vec![0; 8];
        data.extend(pack_u32(&MD5_INITIAL_STATE));
        data.resize(data.len() + 80, 0);
        emu.mem_write(context, &data)
    }

    // void MD5Update(MD5_CTX *context, const unsigned char *input, unsigned int inlen);
    /// Write the bit count and the input buffer into the context. The handler keeps the hash state in a hash object.
    #[apihook("MD5Update", argc = 3)]
    fn MD5Update(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[context, input, inlen] = argv else { unreachable!() };
        let bits = emu.read_u64(context)?;
        let block = if inlen != 0 { emu.mem_read(input, inlen as usize)? } else { Vec::new() };
        with_md5_context(emu, context, |md5| md5.update(&block));
        let buffer = context.wrapping_add(24);
        let buffered = (bits / 8 % 64) as usize;
        let mut pending = if buffered != 0 { emu.mem_read(buffer, buffered)? } else { Vec::new() };
        pending.extend(&block);
        let partial = &pending[pending.len() - pending.len() % 64..];
        api::write_qword(emu, context, bits.wrapping_add(inlen.wrapping_mul(8)))?;
        emu.mem_write(buffer, partial)
    }

    // void MD5Final(MD5_CTX *context);
    /// Write the digest into the buf and digest members of the context.
    #[apihook("MD5Final", argc = 1)]
    fn MD5Final(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let context = argv[0];
        let digest = with_md5_context(emu, context, |md5| md5.digest());
        emu.mem_write(context.wrapping_add(8), &digest)?;
        emu.mem_write(context.wrapping_add(88), &digest)?;
        state::get_state::<AdvApi32State>(emu).md5_contexts.remove(&context);
        Ok(())
    }

    // BOOL CryptDestroyHash(HCRYPTHASH hHash);
    #[apihook("CryptDestroyHash", argc = 1)]
    fn CryptDestroyHash(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        if !emu.cryptman.destroy_hash(argv[0]) {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }
        Ok(1)
    }

    // BOOL CryptDeriveKey(HCRYPTPROV hProv, ALG_ID Algid, HCRYPTHASH hBaseData, DWORD dwFlags, HCRYPTKEY *phKey);
    /// Derive RC4 keys only.
    #[apihook("CryptDeriveKey", argc = 5)]
    fn CryptDeriveKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hProv, Algid, hBaseData, dwFlags, phKey] = argv else { unreachable!() };

        if Algid != u64::from(adv32defs::CALG_RC4) {
            return fail(emu, adv32defs::NTE_BAD_ALGID);
        }

        let (prov, hash) = (emu.cryptman.get_context(hProv), emu.cryptman.get_hash_object(hBaseData));
        let (Some(prov), Some(hash)) = (prov, hash) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        // The upper 16 bits of dwFlags give the key length in bits.
        let digest = hash.borrow().hasher.digest();
        let key_bits = match dwFlags >> 16 {
            0 => prov.borrow().get_default_rc4_bits(),
            bits => bits,
        };
        let is_valid = key_bits > 40 && key_bits <= digest.len() as u64 * 8;
        let secret = digest[..if is_valid { key_bits as usize / 8 } else { 5 }].to_vec();
        let key = CryptoApiKey::new(&prov, adv32defs::CALG_RC4, dwFlags, secret, None);
        let hnd = emu.cryptman.add_key(key);
        api::write_ptr(emu, phKey, hnd)?;
        Ok(1)
    }

    // BOOL CryptImportKey(HCRYPTPROV hProv, const BYTE *pbData, DWORD dwDataLen, HCRYPTKEY hPubKey, DWORD dwFlags,
    //     HCRYPTKEY *phKey);
    #[apihook("CryptImportKey", argc = 6)]
    fn CryptImportKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hProv, pbData, dwDataLen, _hPubKey, dwFlags, phKey] = argv else { unreachable!() };

        let Some(prov) = emu.cryptman.get_context(hProv) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let blob = read_data(emu, pbData, dwDataLen as u32)?;
        let key = match CryptoApiKey::from_blob(&prov, &blob, dwFlags) {
            Ok(key) => key,
            Err(error) => return fail(emu, error.code),
        };
        let hnd = emu.cryptman.add_key(key);
        api::write_ptr(emu, phKey, hnd)?;
        Ok(1)
    }

    // BOOL CryptGenKey(HCRYPTPROV hProv, ALG_ID Algid, DWORD dwFlags, HCRYPTKEY *phKey);
    /// The key bytes come from the random number generator of the emulator.
    #[apihook("CryptGenKey", argc = 4)]
    fn CryptGenKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hProv, Algid, dwFlags, phKey] = argv else { unreachable!() };

        let Some(prov) = emu.cryptman.get_context(hProv) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let mut randbytes = |size| get_random_bytes(emu, size);
        let key = match CryptoApiKey::from_random(&prov, Algid, dwFlags, &mut randbytes) {
            Ok(key) => key,
            Err(error) => return fail(emu, error.code),
        };
        let hnd = emu.cryptman.add_key(key);
        api::write_ptr(emu, phKey, hnd)?;
        Ok(1)
    }

    // BOOL CryptExportKey(HCRYPTKEY hKey, HCRYPTKEY hExpKey, DWORD dwBlobType, DWORD dwFlags, BYTE *pbData,
    //     DWORD *pdwDataLen);
    #[apihook("CryptExportKey", argc = 6)]
    fn CryptExportKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hKey, _hExpKey, dwBlobType, _dwFlags, pbData, pdwDataLen] = argv else { unreachable!() };

        let Some(key) = emu.cryptman.get_crypto_api_key(hKey) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let blob = key.borrow().get_blob(dwBlobType);
        match blob {
            Ok(blob) => write_crypt_data(emu, &blob, pbData, pdwDataLen),
            Err(error) => fail(emu, error.code),
        }
    }

    // BOOL CryptSetKeyParam(HCRYPTKEY hKey, DWORD dwParam, const BYTE *pbData, DWORD dwFlags);
    /// Set KP_IV, KP_MODE and KP_PADDING. Other parameters do not change the key.
    #[apihook("CryptSetKeyParam", argc = 4)]
    fn CryptSetKeyParam(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hKey, dwParam, pbData, _dwFlags] = argv else { unreachable!() };

        let Some(key) = emu.cryptman.get_crypto_api_key(hKey) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        match u32::try_from(dwParam) {
            Ok(adv32defs::KP_IV) => {
                if key.borrow().block_len() != 0 {
                    let iv = emu.mem_read_array(pbData)?;
                    key.borrow_mut().iv = iv;
                }
            }
            Ok(adv32defs::KP_MODE) => {
                let mode = emu.read_u32(pbData)?;
                if !CIPHER_MODES.contains(&mode) {
                    return fail(emu, adv32defs::NTE_BAD_DATA);
                }
                key.borrow_mut().mode = mode;
            }
            Ok(adv32defs::KP_PADDING) if emu.read_u32(pbData)? != adv32defs::PKCS5_PADDING => {
                return fail(emu, adv32defs::NTE_BAD_DATA);
            }
            _ => return Ok(1),
        }
        key.borrow_mut().reset();
        Ok(1)
    }

    // BOOL CryptEncrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen,
    //     DWORD dwBufLen);
    #[apihook("CryptEncrypt", argc = 7)]
    fn CryptEncrypt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, hHash, Final, _dwFlags, pbData, pdwDataLen, dwBufLen] = argv else { unreachable!() };
        let dwBufLen = u64::from(dwBufLen as u32);
        let is_final = Final as u32 != 0;

        let (key, hash) = (emu.cryptman.get_crypto_api_key(hKey), emu.cryptman.get_hash_object(hHash));
        let Some(key) = key.filter(|_| hHash == 0 || hash.is_some()) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let size = emu.read_u32(pdwDataLen)?;
        let out_size = key.borrow().get_encrypted_size(size.into(), is_final);
        let out_size = match out_size {
            Ok(out_size) => out_size,
            Err(error) => return fail(emu, error.code),
        };
        if pbData == 0 {
            api::write_dword(emu, pdwDataLen, out_size as u32)?;
            return Ok(1);
        }
        if dwBufLen < out_size {
            api::write_dword(emu, pdwDataLen, out_size as u32)?;
            return fail(emu, windefs::ERROR_MORE_DATA);
        }
        let data = read_data(emu, pbData, size)?;
        let out = key.borrow_mut().encrypt(&data, is_final, &mut |size| get_random_bytes(emu, size));
        let out = match out {
            Ok(out) => out,
            Err(error) => return fail(emu, error.code),
        };

        if let Some(hash) = hash {
            hash.borrow_mut().hasher.update(&data);
        }
        ctx.arg("pbData").set_display(BASE64_STANDARD.encode(&data));
        if !out.is_empty() {
            emu.mem_write(pbData, &out)?;
        }
        api::write_dword(emu, pdwDataLen, out.len() as u32)?;
        Ok(1)
    }

    // BOOL CryptDecrypt(HCRYPTKEY hKey, HCRYPTHASH hHash, BOOL Final, DWORD dwFlags, BYTE *pbData, DWORD *pdwDataLen);
    #[apihook("CryptDecrypt", argc = 6)]
    fn CryptDecrypt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hKey, hHash, Final, _dwFlags, pbData, pdwDataLen] = argv else { unreachable!() };
        let is_final = Final as u32 != 0;

        let (key, hash) = (emu.cryptman.get_crypto_api_key(hKey), emu.cryptman.get_hash_object(hHash));
        let Some(key) = key.filter(|_| hHash == 0 || hash.is_some()) else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };

        let size = emu.read_u32(pdwDataLen)?;
        let data = read_data(emu, pbData, size)?;
        let out = key.borrow_mut().decrypt(&data, is_final);
        let out = match out {
            Ok(out) => out,
            Err(error) => return fail(emu, error.code),
        };

        if let Some(hash) = hash {
            hash.borrow_mut().hasher.update(&out);
        }
        ctx.arg("pbData").set_display(BASE64_STANDARD.encode(&out));
        if !out.is_empty() {
            emu.mem_write(pbData, &out)?;
        }
        api::write_dword(emu, pdwDataLen, out.len() as u32)?;
        Ok(1)
    }

    // BOOL CryptDestroyKey(HCRYPTKEY hKey);
    #[apihook("CryptDestroyKey", argc = 1)]
    fn CryptDestroyKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        if !emu.cryptman.destroy_crypto_api_key(argv[0]) {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        }
        Ok(1)
    }

    // LSTATUS RegGetValue(HKEY hkey, LPCTSTR lpSubKey, LPCTSTR lpValue, DWORD dwFlags, LPDWORD pdwType, PVOID pvData,
    //     LPDWORD pcbData);
    #[apihook("RegGetValue", argc = 7)]
    fn RegGetValue(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hkey, lpSubKey, lpValue, _dwFlags, pdwType, pvData, pcbData] = argv else { unreachable!() };

        let cw = ctx.get_char_width();
        let sub_key = read_arg_string(emu, ctx, "lpSubKey", lpSubKey, cw)?;
        let value_name = read_arg_string(emu, ctx, "lpValue", lpValue, cw)?;

        let length = if pcbData != 0 { emu.read_u32(pcbData)? } else { 0 };

        let Some(mut key) = RegistryManager::get_key(emu, hkey) else {
            return Ok(windefs::ERROR_INVALID_HANDLE);
        };
        let mut hnd = hkey;
        if !sub_key.is_empty() {
            let path = format!("{}\\{sub_key}", key.borrow().path);
            let Some(handle) = api::reg_open_key(emu, &path, false, 0, 0)? else {
                return Ok(windefs::ERROR_FILE_NOT_FOUND);
            };
            let Some(sub_key) = RegistryManager::get_key(emu, handle) else {
                return Ok(windefs::ERROR_INVALID_HANDLE);
            };
            (hnd, key) = (handle, sub_key);
        }
        let size = u64::from(length);
        let val = RegistryManager::read_value(emu, &key, &value_name, cw as u64, hnd, pvData, Some(size))?;
        let Some(val) = val else { return Ok(windefs::ERROR_FILE_NOT_FOUND) };
        write_value_data(emu, &val, cw, pdwType, &ctx.arg("pdwType"), pvData, pcbData, size)
    }

    // BOOL EnumServicesStatus(SC_HANDLE hSCManager, DWORD dwServiceType, DWORD dwServiceState,
    //     LPENUM_SERVICE_STATUS lpServices, DWORD cbBufSize, LPDWORD pcbBytesNeeded, LPDWORD lpServicesReturned,
    //     LPDWORD lpResumeHandle);
    #[apihook("EnumServicesStatus", argc = 8)]
    fn EnumServicesStatus(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            _hSCManager,
            dwServiceType,
            dwServiceState,
            lpServices,
            cbBufSize,
            pcbBytesNeeded,
            lpServicesReturned,
            lpResumeHandle,
        ] = argv
        else {
            unreachable!()
        };

        ctx.arg("dwServiceType").set_display(decode(&ENUM_SERVICE_TYPE::TABLE, dwServiceType));
        ctx.arg("dwServiceState").set_display(decode(&ENUM_SERVICE_STATE::TABLE, dwServiceState));

        let cw = ctx.get_char_width();
        let ptr_size = emu.ptr_size;
        let entry_size = (2 * ptr_size + 28).next_multiple_of(ptr_size);
        let is_running = |state: u32| state == SERVICE_STATUS_CURRENT_STATE::SERVICE_RUNNING;
        let start = if lpResumeHandle != 0 { emu.read_u32(lpResumeHandle)? } else { 0 };
        let mut services = Vec::new();
        for (name, display, service_type, state) in adv32defs::EMULATED_SERVICES {
            let service_state = if is_running(*state) {
                ENUM_SERVICE_STATE::SERVICE_ACTIVE
            } else {
                ENUM_SERVICE_STATE::SERVICE_INACTIVE
            };
            if u64::from(*service_type) & dwServiceType != 0 && u64::from(service_state) & dwServiceState != 0
            {
                let encode = |text: &str| api::encode_string(&format!("{text}\0"), cw);
                services.push(([encode(name)?, encode(display)?], *service_type, *state));
            }
        }
        services.drain(..services.len().min(start as usize));

        let sizes: Vec<u64> = services
            .iter()
            .map(|([name, display], ..)| (entry_size + name.len() + display.len()) as u64)
            .collect();
        let mut count = 0;
        while count < sizes.len() && sizes[..=count].iter().sum::<u64>() <= cbBufSize {
            count += 1;
        }

        let mut strings = lpServices.wrapping_add((count * entry_size) as u64);
        for (index, (texts, service_type, state)) in services[..count].iter().enumerate() {
            let mut entry = Vec::with_capacity(entry_size);
            for text in texts {
                emu.mem_write(strings, text)?;
                entry.extend(&strings.to_le_bytes()[..ptr_size]);
                strings = strings.wrapping_add(text.len() as u64);
            }
            let accepted = if is_running(*state) { adv32defs::SERVICE_ACCEPT_STOP } else { 0 };
            entry.extend(pack_u32(&[*service_type, *state, accepted, 0, 0, 0, 0]));
            entry.resize(entry_size, 0);
            emu.mem_write(lpServices.wrapping_add((index * entry_size) as u64), &entry)?;
        }

        let needed: u64 = sizes[count..].iter().sum();
        let resume = if needed != 0 { start.wrapping_add(count as u32) } else { 0 };
        for (ptr, value) in
            [(pcbBytesNeeded, needed as u32), (lpServicesReturned, count as u32), (lpResumeHandle, resume)]
        {
            if ptr != 0 {
                api::write_dword(emu, ptr, value)?;
            }
        }
        if needed != 0 {
            return fail(emu, windefs::ERROR_MORE_DATA);
        }
        Ok(1)
    }

    // SC_HANDLE OpenService(SC_HANDLE hSCManager, LPCTSTR lpServiceName, DWORD dwDesiredAccess);
    /// The known services are those of EnumServicesStatus and those with a registry key, for example in the config.
    #[apihook("OpenService", argc = 3)]
    fn OpenService(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let svcname = emu.read_mem_string(argv[1], ctx.get_char_width(), 0)?;
        ctx.arg("lpServiceName").set_display(&svcname);
        if !has_service(emu, &svcname) {
            emu.set_last_error(windefs::ERROR_SERVICE_DOES_NOT_EXIST)?;
            return Ok(0);
        }
        let hSvc = emu.handle_allocator.allocate_handle();
        state::get_state::<AdvApi32State>(emu).services.insert(hSvc, svcname);
        Ok(hSvc)
    }

    // BOOL DeleteService(SC_HANDLE hService);
    /// The registry key of the service goes at once, also when the service runs or has other open handles.
    #[apihook("DeleteService", argc = 1)]
    fn DeleteService(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let Some(name) = state::get_state::<AdvApi32State>(emu).services.get(&argv[0]).cloned() else {
            return fail(emu, windefs::ERROR_INVALID_HANDLE);
        };
        if !has_service(emu, &name) {
            return fail(emu, windefs::ERROR_SERVICE_MARKED_FOR_DELETE);
        }
        emu.regman.remove_key(&get_service_path(&name));
        Ok(1)
    }
}

fn pack_u32(values: &[u32]) -> Vec<u8> {
    values.iter().flat_map(|value| value.to_le_bytes()).collect()
}
