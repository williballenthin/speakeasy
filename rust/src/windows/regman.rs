//! The emulated registry: keys and values.
use std::collections::HashSet;

use base64::{Engine, prelude::BASE64_STANDARD};
use indexmap::IndexMap;

use crate::bail;
use crate::config::{OsVersionConfig, RegistryConfig};
use crate::errors::Result;
use crate::profiler::AccessDetails;
use crate::profiler_events::EventType;
use crate::shared::Shared;
use crate::util::parse_integer;
use crate::windows::objman::Object;
use crate::windows::winemu::WindowsEmulator;
use crate::winenv::codepage::encode_ansi;
use crate::winenv::defs::enums::{HKEY, REG_VALUE_TYPE};
use crate::winenv::defs::registry::reg::normalize_hkey;

pub const CURRENT_VERSION_KEY: &str = "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion";
pub const WINDOWS_CURRENT_VERSION_KEY: &str =
    "HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion";

fn get_product_name(os_ver: &OsVersionConfig) -> Option<(i64, i64, &'static str)> {
    let (major, minor) = (os_ver.major?, os_ver.minor?);
    let name = match (major, minor) {
        (6, 1) => "Windows 7 Professional",
        (6, 2) => "Windows 8 Pro",
        (6, 3) => "Windows 8.1 Pro",
        (10, 0) => "Windows 10 Pro",
        _ => return None,
    };
    Some((major, minor, name))
}

/// The name, type and data of a registry value.
pub type ValueEntry = (&'static str, u32, RegData);

/// Get the values of the Windows NT CurrentVersion key that Windows sets for the OS version.
pub fn get_current_version_values(os_ver: &OsVersionConfig) -> Vec<ValueEntry> {
    use REG_VALUE_TYPE::{REG_DWORD, REG_SZ};
    let Some((major, minor, product_name)) = get_product_name(os_ver) else { return Vec::new() };
    // Windows 10 and later keep CurrentVersion at 6.3 and give the real version as numbers.
    let version = if major >= 10 { "6.3".to_string() } else { format!("{major}.{minor}") };
    let mut values = vec![
        ("ProductName", REG_SZ, product_name.into()),
        ("CurrentVersion", REG_SZ, RegData::Str(version)),
        ("EditionID", REG_SZ, "Professional".into()),
        ("InstallationType", REG_SZ, "Client".into()),
    ];
    if major >= 10 {
        values.push(("CurrentMajorVersionNumber", REG_DWORD, RegData::Int(major.into())));
        values.push(("CurrentMinorVersionNumber", REG_DWORD, RegData::Int(minor.into())));
    }
    if let Some(build) = os_ver.build {
        values.push(("CurrentBuild", REG_SZ, RegData::Str(build.to_string())));
        values.push(("CurrentBuildNumber", REG_SZ, RegData::Str(build.to_string())));
    }
    values
}

/// Get the values of the Windows CurrentVersion key that give the program files directories.
pub fn get_program_files_values(env: &IndexMap<String, String>, is_x64: bool) -> Vec<ValueEntry> {
    let get = |name: &str, default: String| env.get(name).cloned().unwrap_or(default);
    let program_files = get("programfiles", "C:\\Program Files".to_string());
    let common_files = get("commonprogramfiles", format!("{program_files}\\Common Files"));
    let mut values =
        vec![("ProgramFilesDir", program_files.clone()), ("CommonFilesDir", common_files.clone())];
    if is_x64 {
        let common_files_x86 = format!("{program_files} (x86)\\Common Files");
        values.extend([
            ("ProgramFilesDir (x86)", get("programfiles(x86)", format!("{program_files} (x86)"))),
            ("CommonFilesDir (x86)", get("commonprogramfiles(x86)", common_files_x86)),
            ("ProgramW6432Dir", get("programw6432", program_files)),
            ("CommonW6432Dir", common_files),
        ]);
    }
    values.into_iter().map(|(name, data)| (name, REG_VALUE_TYPE::REG_SZ, RegData::Str(data))).collect()
}

/// The data of a registry value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegData {
    None,
    Str(String),
    /// A number. A number of more than 128 bits keeps its low 128 bits.
    Int(i128),
    Bytes(Vec<u8>),
}

impl From<&str> for RegData {
    fn from(text: &str) -> Self {
        Self::Str(text.to_string())
    }
}

#[derive(Clone, Debug)]
pub struct RegValue {
    pub name: String,
    pub r#type: u32,
    /// The data in the stored form of `normalize_value`.
    pub data: RegData,
}

impl RegValue {
    /// # Errors
    /// `EmuError::Registry` if the data does not have a type that the value type can hold. `EmuError::Value` if the
    /// data of a REG_DWORD or REG_QWORD value is a string that is not a number.
    pub fn new(name: &str, val_type: u32, data: RegData) -> Result<Self> {
        Ok(Self { name: name.to_string(), r#type: val_type, data: Self::normalize_value(val_type, data)? })
    }

    /// Convert value data to the stored form. REG_BINARY data is stored as base64.
    pub fn normalize_value(val_type: u32, data: RegData) -> Result<RegData> {
        use REG_VALUE_TYPE::*;
        Ok(match (val_type, data) {
            (REG_EXPAND_SZ | REG_MULTI_SZ | REG_SZ, data @ RegData::Str(_)) => data,
            (REG_EXPAND_SZ | REG_MULTI_SZ | REG_SZ, _) => {
                bail!(Registry, "Invalid registry value expected string")
            }
            (REG_DWORD | REG_QWORD, RegData::Str(text)) => {
                let Some(number) = parse_integer(&text) else {
                    bail!(Value, "the registry data {text:?} is not a 64-bit integer")
                };
                RegData::Int(number)
            }
            (REG_DWORD | REG_QWORD, data @ RegData::Int(_)) => data,
            (REG_DWORD | REG_QWORD, _) => RegData::None,
            (REG_BINARY, RegData::Bytes(data)) => RegData::Bytes(BASE64_STANDARD.encode(data).into_bytes()),
            (REG_BINARY, RegData::Str(text)) => RegData::Bytes(BASE64_STANDARD.encode(text).into_bytes()),
            (REG_BINARY, _) => bail!(Registry, "Invalid registry value expected bytes or string"),
            (_, data) => data,
        })
    }

    pub fn get_name(&self) -> &str {
        &self.name
    }

    pub fn get_type(&self) -> u32 {
        self.r#type
    }

    pub fn get_data(&self) -> &RegData {
        &self.data
    }

    /// Get the data as the registry APIs return it. Strings use characters of `width` bytes.
    pub fn get_bytes(&self, width: u64) -> Vec<u8> {
        use REG_VALUE_TYPE::*;
        match (self.r#type, &self.data) {
            (REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ, RegData::Str(text)) => {
                let end = if self.r#type == REG_MULTI_SZ { "\0\0" } else { "\0" };
                let text = format!("{text}{end}");
                if width == 2 {
                    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
                } else {
                    encode_ansi(&text)
                }
            }
            (REG_DWORD, RegData::Int(number)) => (*number as u32).to_le_bytes().to_vec(),
            (REG_QWORD, RegData::Int(number)) => (*number as u64).to_le_bytes().to_vec(),
            (REG_BINARY, RegData::Bytes(data)) => BASE64_STANDARD.decode(data).unwrap_or_default(),
            (_, RegData::Bytes(data)) => data.clone(),
            _ => Vec::new(),
        }
    }
}

#[derive(Debug)]
pub struct RegKey {
    pub path: String,
    pub values: Vec<Shared<RegValue>>,
}

impl RegKey {
    pub fn new(path: &str) -> Self {
        Self { path: path.to_string(), values: Vec::new() }
    }

    pub fn get_path(&self) -> &str {
        &self.path
    }

    /// # Errors
    /// The errors of `RegValue::new`.
    pub fn create_value(&mut self, name: &str, val_type: u32, data: RegData) -> Result<Shared<RegValue>> {
        let value = Shared::new(RegValue::new(name, val_type, data)?);
        self.values.push(value.clone());
        Ok(value)
    }

    pub fn get_values(&self) -> &[Shared<RegValue>] {
        &self.values
    }

    /// Get a value by its name. An empty name gives the default value.
    pub fn get_value(&self, name: &str) -> Option<Shared<RegValue>> {
        let name = name.to_lowercase();
        let names: &[&str] = if name.is_empty() { &["", "default"] } else { &[&name] };
        self.values.iter().find(|value| names.contains(&value.borrow().name.to_lowercase().as_str())).cloned()
    }
}

/// The keys and values of the emulated registry.
///
/// The handles of open keys go into the table of the current process. The predefined keys, such as
/// `HKEY_LOCAL_MACHINE`, are fixed values and not table entries. The functions that take the emulator mutably record
/// their events in the report.
#[derive(Debug)]
pub struct RegistryManager {
    pub predefined_keys: IndexMap<u64, Shared<RegKey>>,
    pub keys: Vec<Shared<RegKey>>,
    pub deleted_paths: HashSet<String>,
    pub config: RegistryConfig,
}

impl RegistryManager {
    /// Create the predefined keys and, with `os_ver`, the values of the OS version.
    ///
    /// # Errors
    /// The errors of `RegValue::new`, for config data that did not get a validation. The functions that open or create
    /// a key have the same errors.
    pub fn new(config: RegistryConfig, os_ver: Option<&OsVersionConfig>) -> Result<Self> {
        let mut manager = Self {
            predefined_keys: IndexMap::new(),
            keys: Vec::new(),
            deleted_paths: HashSet::new(),
            config,
        };
        for (name, hkey) in HKEY::TABLE.members {
            let key = manager.create_key(name)?;
            manager.predefined_keys.insert(u64::from(*hkey), key);
        }
        if let Some(os_ver) = os_ver {
            manager.add_default_values(CURRENT_VERSION_KEY, get_current_version_values(os_ver))?;
        }
        Ok(manager)
    }

    /// Add values to a key, except values that the config sets.
    pub fn add_default_values(&mut self, path: &str, values: Vec<ValueEntry>) -> Result<()> {
        if values.is_empty() {
            return Ok(());
        }
        let key = self.create_key(path)?;
        let mut key = key.borrow_mut();
        for (name, val_type, data) in values {
            if key.get_value(name).is_none() {
                key.create_value(name, val_type, data)?;
            }
        }
        Ok(())
    }

    pub fn normalize_reg_path(&self, path: &str) -> String {
        let mut path = path.to_string();
        for root in ["\\registry\\machine\\", "hklm\\"] {
            if path.to_lowercase().starts_with(root) {
                path = format!("HKEY_LOCAL_MACHINE\\{}", skip_chars(&path, root.len()));
                break;
            }
        }
        let prefix = "hkey_local_machine\\system\\controlset001\\";
        if path.to_lowercase().starts_with(prefix) {
            path =
                format!("HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\{}", skip_chars(&path, prefix.len()));
        }
        path.trim_end_matches('\\').to_string()
    }

    /// Get the key of a predefined key or an open key handle.
    pub fn get_key(emu: &WindowsEmulator, handle: u64) -> Option<Shared<RegKey>> {
        let handle = normalize_hkey(handle);
        if let Some(key) = emu.regman.predefined_keys.get(&handle) {
            return Some(key.clone());
        }
        if let Object::RegKey(key) = emu.get_handle_object(handle)? { Some(key) } else { None }
    }

    /// Get the key of a predefined key or an open key handle.
    pub fn get_key_from_handle(emu: &WindowsEmulator, handle: u64) -> Option<Shared<RegKey>> {
        Self::get_key(emu, handle)
    }

    /// Close an open key handle. Closing a predefined key does nothing.
    ///
    /// Returns false if the handle is not a predefined key and does not refer to an open key.
    pub fn close_key(emu: &mut WindowsEmulator, handle: u64) -> bool {
        let handle = normalize_hkey(handle);
        if emu.regman.predefined_keys.contains_key(&handle) {
            return true;
        }
        matches!(emu.get_handle_object(handle), Some(Object::RegKey(_))) && emu.close_handle(handle)
    }

    pub fn get_key_from_path(&self, path: &str) -> Option<Shared<RegKey>> {
        let path = self.normalize_reg_path(path).to_lowercase();
        self.keys.iter().find(|key| key.borrow().path.to_lowercase() == path).cloned()
    }

    /// Get the paths of the known keys and of the config keys that the guest did not delete.
    pub fn get_key_paths(&self) -> Vec<String> {
        let known = self.keys.iter().map(|key| key.borrow().path.clone());
        let configured = self.config.keys.iter().map(|key| key.path.clone());
        known.chain(configured.filter(|path| !self.deleted_paths.contains(&path.to_lowercase()))).collect()
    }

    pub fn is_key_a_parent_key(&self, path: &str) -> bool {
        let prefix = format!("{}\\", path.to_lowercase().trim_end_matches('\\'));
        self.get_key_paths().iter().any(|path| path.to_lowercase().starts_with(&prefix))
    }

    pub fn get_subkeys(&self, key: &Shared<RegKey>) -> Vec<String> {
        let parent_path = format!("{}\\", key.borrow().path.trim_end_matches('\\'));
        let prefix = parent_path.to_lowercase();
        let mut subkeys: Vec<String> = Vec::new();
        for path in self.get_key_paths() {
            if !path.to_lowercase().starts_with(&prefix) {
                continue;
            }
            let name = skip_chars(&path, parent_path.chars().count());
            let name = name.split_once('\\').map_or(name, |(name, _)| name);
            let key = name.to_lowercase();
            if !name.is_empty() && !subkeys.iter().any(|subkey| subkey.to_lowercase() == key) {
                subkeys.push(name.to_string());
            }
        }
        subkeys
    }

    /// Get a new key from the config entry of a path, or None if no entry has the path or the key is deleted.
    pub fn get_key_from_config(&self, path: &str) -> Result<Option<Shared<RegKey>>> {
        let lower = path.to_lowercase();
        if self.deleted_paths.contains(&lower) {
            return Ok(None);
        }
        let Some(entry) = self.config.keys.iter().find(|key| key.path.to_lowercase() == lower) else {
            return Ok(None);
        };
        let mut key = RegKey::new(path);
        for value in &entry.values {
            let mut members = REG_VALUE_TYPE::TABLE.members.iter();
            let Some((_, val_type)) = members.find(|(name, _)| *name == value.r#type.as_str()) else {
                bail!(Registry, "Unknown registry value type {}", value.r#type);
            };
            key.create_value(&value.name, *val_type, RegData::Str(value.data.clone()))?;
        }
        Ok(Some(Shared::new(key)))
    }

    /// Get the key of a path, and create the key if it does not exist.
    pub fn create_key(&mut self, path: &str) -> Result<Shared<RegKey>> {
        let path = self.normalize_reg_path(path);
        match self.find_key(&path)? {
            Some(key) => Ok(key),
            None => Ok(self.add_new_key(&path)),
        }
    }

    /// Get a known key or a config key. A config key becomes a known key.
    fn find_key(&mut self, path: &str) -> Result<Option<Shared<RegKey>>> {
        if let Some(key) = self.get_key_from_path(path) {
            return Ok(Some(key));
        }
        let key = self.get_key_from_config(path)?;
        self.keys.extend(key.clone());
        Ok(key)
    }

    fn add_new_key(&mut self, path: &str) -> Shared<RegKey> {
        let key = Shared::new(RegKey::new(path));
        self.keys.push(key.clone());
        self.deleted_paths.remove(&path.to_lowercase());
        key
    }

    /// Record a registry event for the path of a key.
    ///
    /// A failed open and a read of a missing value record their event too, because analysts look for these probes. The
    /// other key and value functions record an event only when the operation succeeds.
    pub fn record_event(
        emu: &mut WindowsEmulator,
        path: &str,
        event_type: EventType,
        details: AccessDetails,
    ) -> Result<()> {
        emu.record_registry_event(path, event_type, details)
    }

    /// Open or optionally create a registry key, and return a new handle.
    ///
    /// The event is reg_create_key when `create` is set, and reg_open_key when not. A failed open records the event
    /// with no handle and no disposition. `disposition` and `access` are the names of the disposition and of the access
    /// rights of the call, for the event.
    pub fn open_key(
        emu: &mut WindowsEmulator,
        path: &str,
        create: bool,
        disposition: Vec<String>,
        access: Vec<String>,
    ) -> Result<Option<u64>> {
        let handle = Self::get_key_handle(emu, path, create)?;
        let key = handle.and_then(|handle| Self::get_key(emu, handle));
        let key_path = match key {
            Some(key) => key.borrow().path.clone(),
            None => emu.regman.normalize_reg_path(path),
        };
        let event_type = if create { EventType::RegCreateKey } else { EventType::RegOpenKey };
        let details = AccessDetails {
            handle: handle.unwrap_or_default(),
            disposition: if handle.is_some() { disposition } else { Vec::new() },
            access,
            ..Default::default()
        };
        Self::record_event(emu, &key_path, event_type, details)?;
        Ok(handle)
    }

    /// Open or optionally create a registry key with no event, and return a new handle.
    pub fn get_key_handle(emu: &mut WindowsEmulator, path: &str, create: bool) -> Result<Option<u64>> {
        let path = emu.regman.normalize_reg_path(path);
        let key = match emu.regman.find_key(&path)? {
            Some(key) => key,
            // A key that is the parent of a known key exists, also when no config entry names it.
            None if create || emu.regman.is_key_a_parent_key(&path) => emu.regman.add_new_key(&path),
            None => return Ok(None),
        };
        Ok(Some(emu.new_handle(Object::RegKey(key))))
    }

    /// Remove the key of a path. After this, the configuration does not give the key.
    pub fn remove_key(&mut self, path: &str) {
        let path = self.normalize_reg_path(path).to_lowercase();
        self.keys.retain(|key| key.borrow().path.to_lowercase() != path);
        self.deleted_paths.insert(path);
    }

    /// Delete the key that a handle names. Returns false when the handle is not valid.
    ///
    /// The delete does not close the handle. After the delete, the configuration does not give the key.
    pub fn delete_key(emu: &mut WindowsEmulator, handle: u64) -> Result<bool> {
        let Some(key) = Self::get_key(emu, handle) else { return Ok(false) };
        let path = key.borrow().path.clone();
        emu.regman.remove_key(&path);
        Self::record_event(
            emu,
            &path,
            EventType::RegDeleteKey,
            AccessDetails { handle, ..Default::default() },
        )?;
        Ok(true)
    }

    /// Get the names of the subkeys of a key.
    pub fn list_subkeys(emu: &mut WindowsEmulator, key: &Shared<RegKey>, handle: u64) -> Result<Vec<String>> {
        let subkeys = emu.regman.get_subkeys(key);
        let path = key.borrow().path.clone();
        Self::record_event(
            emu,
            &path,
            EventType::RegListSubkeys,
            AccessDetails { handle, ..Default::default() },
        )?;
        Ok(subkeys)
    }

    /// Get a value of a key, or None when the key has no value with the name.
    ///
    /// `width` is the character width of the data in the event. `buffer` and `size` are the address and the size of the
    /// buffer that the caller gives, for the event. A read of a missing value records the event with no data.
    pub fn read_value(
        emu: &mut WindowsEmulator,
        key: &Shared<RegKey>,
        name: &str,
        width: u64,
        handle: u64,
        buffer: u64,
        size: Option<u64>,
    ) -> Result<Option<Shared<RegValue>>> {
        let value = key.borrow().get_value(name);
        let path = key.borrow().path.clone();
        let data = value.as_ref().map(|value| value.borrow().get_bytes(width)).unwrap_or_default();
        let value_name = Some(name.to_string());
        let details = AccessDetails { value_name, data: &data, handle, buffer, size, ..Default::default() };
        Self::record_event(emu, &path, EventType::RegReadValue, details)?;
        Ok(value)
    }

    /// Set a value of a key, and create the value when the key does not have it.
    ///
    /// `raw` is the data as the caller gives it, for the event.
    ///
    /// # Errors
    /// The errors of `RegValue::new`.
    #[allow(clippy::too_many_arguments)]
    pub fn write_value(
        emu: &mut WindowsEmulator,
        key: &Shared<RegKey>,
        name: &str,
        val_type: u32,
        data: RegData,
        raw: &[u8],
        handle: u64,
        buffer: u64,
    ) -> Result<Shared<RegValue>> {
        let known = key.borrow().get_value(name);
        let value = match known {
            Some(value) => {
                let mut target = value.borrow_mut();
                target.r#type = val_type;
                target.data = RegValue::normalize_value(val_type, data)?;
                drop(target);
                value
            }
            None => key.borrow_mut().create_value(name, val_type, data)?,
        };
        let path = key.borrow().path.clone();
        let value_name = Some(name.to_string());
        let size = Some(raw.len() as u64);
        let details = AccessDetails { value_name, data: raw, handle, buffer, size, ..Default::default() };
        Self::record_event(emu, &path, EventType::RegWriteValue, details)?;
        Ok(value)
    }

    /// Delete a value of a key. Returns false when the key has no value with the name.
    pub fn delete_value(
        emu: &mut WindowsEmulator,
        key: &Shared<RegKey>,
        name: &str,
        handle: u64,
    ) -> Result<bool> {
        let Some(value) = key.borrow().get_value(name) else { return Ok(false) };
        key.borrow_mut().values.retain(|other| *other != value);
        let path = key.borrow().path.clone();
        let details = AccessDetails { value_name: Some(name.to_string()), handle, ..Default::default() };
        Self::record_event(emu, &path, EventType::RegDeleteValue, details)?;
        Ok(true)
    }
}

/// Remove characters from the start of a text.
fn skip_chars(text: &str, count: usize) -> &str {
    text.char_indices().nth(count).map_or("", |(index, _)| &text[index..])
}
