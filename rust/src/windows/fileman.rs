//! The emulated file system: files, pipes, file mappings and directories.
use std::cell::OnceCell;
use std::collections::{BTreeMap, HashSet};
use std::ops::{Deref, DerefMut};
use std::rc::Rc;

use indexmap::IndexMap;
use sha2::{Digest, Sha256};

use crate::bail;
use crate::common::PERM_MEM_RWX;
use crate::config::{ByteFillConfig, FileEntry, FileEntryFullPath, SpeakeasyConfig};
use crate::errors::{EmuError, Result};
use crate::memmgr::{ALLOCATION_GRANULARITY, MapOptions, PAGE_SIZE};
use crate::pe::Pe;
use crate::profiler::{AccessDetails, StoredFile};
use crate::profiler_events::EventType;
use crate::resources::{does_config_file_exist, read_config_file};
use crate::shared::Shared;
use crate::util::{wildcard::matches_wildcard, winpath};
use crate::windows::objman::{Object, Process};
use crate::windows::winemu::WindowsEmulator;
use crate::winenv::api::usermode::shell32::split_command_line;
use crate::winenv::defs::{enums::PAGE_PROTECTION_FLAGS, nt::ddk};

const DIRECTORY_ENV_VARS: &[&str] = &[
    "allusersprofile",
    "appdata",
    "commonprogramfiles",
    "localappdata",
    "path",
    "programdata",
    "programfiles",
    "public",
    "systemroot",
    "temp",
    "tmp",
    "userprofile",
    "windir",
];

const WRITABLE_SECTION: u32 =
    PAGE_PROTECTION_FLAGS::PAGE_READWRITE | PAGE_PROTECTION_FLAGS::PAGE_EXECUTE_READWRITE;
/// The largest size to which a new file mapping extends its file.
const MAX_FILE_GROWTH: u64 = 0x1000_0000;

const NULL_DEVICE_PREFIXES: &[&str] = &["\\\\.\\", "\\??\\"];

pub fn is_null_device(path: &str) -> bool {
    let name = NULL_DEVICE_PREFIXES.iter().find_map(|prefix| path.strip_prefix(prefix)).unwrap_or(path);
    name.to_lowercase() == "nul"
}

pub fn get_path_key(path: &str) -> String {
    winpath::normalize(path).trim_end_matches('\\').to_lowercase()
}

/// Add the keys of `dir` and of its ancestors, if `dir` is a full path.
fn add_directory_keys(keys: &mut HashSet<String>, dir: &str) {
    if winpath::get_drive(dir).is_empty() || dir.contains(['*', '?']) {
        return;
    }
    let mut key = get_path_key(dir);
    while keys.insert(key.clone()) {
        key = get_path_key(winpath::dirname(&key));
    }
}

/// A view of a file mapping in guest memory.
#[derive(Clone, Debug)]
pub struct MapView {
    pub base: u64,
    pub offset: u64,
    pub size: u64,
    pub protect: u32,
    pub process: Option<Shared<Process>>,
}

pub fn get_object_name_key(name: &str) -> String {
    let name = name.to_lowercase();
    let mut name = name.split_once("basenamedobjects\\").map_or(name.as_str(), |(_, rest)| rest);
    for prefix in ["global\\", "local\\"] {
        name = name.strip_prefix(prefix).unwrap_or(name);
    }
    name.to_string()
}

/// A memory mapped file.
#[derive(Debug)]
pub struct FileMap {
    pub name: Option<String>,
    pub backed_file: Option<Shared<File>>,
    /// The views by their base address.
    pub views: IndexMap<u64, MapView>,
    /// The pages of a mapping without a file that removed views wrote, by their offset.
    pages: BTreeMap<u64, Vec<u8>>,
    pub size: u64,
    pub prot: u32,
}

impl FileMap {
    pub fn new(name: Option<String>, size: u64, prot: u32, backed_file: Option<Shared<File>>) -> Self {
        Self { name, backed_file, views: IndexMap::new(), pages: BTreeMap::new(), size, prot }
    }

    pub fn add_view(&mut self, base: u64, offset: u64, size: u64, protect: u32) {
        let view = MapView { base, offset, size, protect, process: None };
        self.views.insert(base, view);
    }
}

/// Where and how to map a view. `base_address` is 0 for any free address.
pub struct ViewRequest {
    pub offset: u64,
    pub size: u64,
    pub base_address: u64,
    pub perms: u32,
    /// The guest changes only its own copy of the view.
    pub is_copy: bool,
    pub process: Option<Shared<Process>>,
    /// Get the tag of the memory from the file name and the base address.
    pub get_tag: fn(Option<&str>, u64) -> String,
}

/// Test if a view shows the writes through the other views of the same bytes.
fn is_shared_view(emu: &WindowsEmulator, view: &MapView) -> bool {
    emu.get_address_map(view.base).is_some_and(|map| {
        let map = map.borrow();
        map.shared && map.base == view.base && map.size >= view.size
    })
}

/// The parameters of a named pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PipeInfo {
    pub name: String,
    pub mode: u32,
    pub num_instances: u32,
    pub out_size: u32,
    pub in_size: u32,
}

/// The contents of a file. A change drops `stored`.
#[derive(Debug, Default)]
pub struct FileData {
    bytes: Vec<u8>,
    stored: Option<StoredFile>,
}

impl FileData {
    /// Get the contents as the report has them. `store` adds them to the report if they changed since the last call.
    pub fn get_stored(&mut self, store: impl FnOnce(&[u8]) -> StoredFile) -> &StoredFile {
        self.stored.get_or_insert_with(|| store(&self.bytes))
    }
}

impl Deref for FileData {
    type Target = Vec<u8>;

    fn deref(&self) -> &Vec<u8> {
        &self.bytes
    }
}

impl DerefMut for FileData {
    fn deref_mut(&mut self) -> &mut Vec<u8> {
        self.stored = None;
        &mut self.bytes
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FileKind {
    File,
    /// The NUL device: reads give no data and writes discard the data.
    NullDevice,
    Pipe(PipeInfo),
}

/// An emulated file, pipe or NUL device.
#[derive(Debug)]
pub struct File {
    pub kind: FileKind,
    pub path: String,
    /// The contents. None until the first use loads them from the config entry. The duplicates of a file share them.
    pub data: Option<Shared<FileData>>,
    pub pos: u64,
    /// The file that this file object duplicates.
    pub origin: Option<Shared<File>>,
    pub bytes_written: u64,
    pub is_dir: bool,
    /// If true, each write goes to the end of the file.
    pub append: bool,
    pub config: Option<FileEntry>,
}

impl File {
    pub fn new(path: &str, config: Option<FileEntry>, data: Vec<u8>) -> Self {
        Self {
            kind: FileKind::File,
            path: path.to_string(),
            data: (!data.is_empty()).then(|| Shared::new(FileData { bytes: data, stored: None })),
            pos: 0,
            origin: None,
            bytes_written: 0,
            is_dir: false,
            append: false,
            config,
        }
    }

    pub fn new_null_device(path: &str) -> Self {
        Self { kind: FileKind::NullDevice, ..Self::new(path, None, Vec::new()) }
    }

    pub fn new_pipe(info: PipeInfo, config: Option<FileEntry>) -> Self {
        let path = info.name.clone();
        Self { kind: FileKind::Pipe(info), ..Self::new(&path, config, Vec::new()) }
    }

    pub fn is_pipe(&self) -> bool {
        matches!(self.kind, FileKind::Pipe(_))
    }

    pub fn is_null_device(&self) -> bool {
        self.kind == FileKind::NullDevice
    }

    /// Get the contents, and load them from the config entry at the first use.
    ///
    /// # Errors
    /// `EmuError::Value` if the config entry gives a host file that is not readable. The other data methods have the
    /// same error.
    pub fn get_buffer(&mut self) -> Result<Shared<FileData>> {
        if let Some(data) = &self.data {
            return Ok(data.clone());
        }
        let data = Shared::new(FileData { bytes: self.handle_file_data()?, stored: None });
        self.data = Some(data.clone());
        Ok(data)
    }

    /// Get a new file object for another handle: it shares the contents and has its own position.
    pub fn duplicate(file: &Shared<File>) -> Result<Shared<File>> {
        let mut source = file.borrow_mut();
        if source.is_null_device() {
            return Ok(Shared::new(Self::new_null_device(&source.path)));
        }
        let data = source.get_buffer()?;
        let mut new = Self::new(&source.path, source.config.clone(), Vec::new());
        new.data = Some(data);
        new.origin = Some(source.origin.clone().unwrap_or_else(|| file.clone()));
        new.is_dir = source.is_dir;
        Ok(Shared::new(new))
    }

    /// Get the SHA-256 of the contents in hex.
    pub fn get_hash(&mut self) -> Result<String> {
        let digest = Sha256::digest(&self.get_buffer()?.borrow().bytes);
        Ok(digest.iter().map(|byte| format!("{byte:02x}")).collect())
    }

    pub fn get_size(&mut self) -> Result<u64> {
        Ok(self.get_buffer()?.borrow().len() as u64)
    }

    /// Read up to `size` bytes at the file pointer, and move the file pointer past them.
    pub fn get_data(&mut self, size: u64) -> Result<Vec<u8>> {
        if self.is_null_device() {
            return Ok(Vec::new());
        }
        let buffer = self.get_buffer()?;
        let buffer = buffer.borrow();
        let start = self.pos.min(buffer.len() as u64) as usize;
        let size = size.min((buffer.len() - start) as u64) as usize;
        self.pos += size as u64;
        Ok(buffer[start..start + size].to_vec())
    }

    /// Get all the file data and keep the file pointer.
    pub fn get_contents(&mut self) -> Result<Vec<u8>> {
        Ok(self.get_buffer()?.borrow().bytes.clone())
    }

    pub fn seek(&mut self, position: u64) {
        self.pos = position;
    }

    pub fn tell(&self) -> u64 {
        self.pos
    }

    /// Add data at the end of the file. The file pointer does not move.
    pub fn add_data(&mut self, data: &[u8]) -> Result<()> {
        if self.is_null_device() {
            return Ok(());
        }
        let buffer = self.get_buffer()?;
        buffer.borrow_mut().extend_from_slice(data);
        self.count_written(data.len());
        Ok(())
    }

    /// Write data at the file pointer, or at the end for an append-only handle.
    ///
    /// The file pointer moves past the data.
    pub fn write_data(&mut self, data: &[u8]) -> Result<()> {
        if self.is_null_device() {
            return Ok(());
        }
        let buffer = self.get_buffer()?;
        let mut buffer = buffer.borrow_mut();
        if self.append {
            self.pos = buffer.len() as u64;
        }
        if data.is_empty() {
            return Ok(());
        }
        let start = usize::try_from(self.pos).unwrap_or(usize::MAX);
        let end = start.saturating_add(data.len());
        if end > buffer.len() {
            // The guest can move the file pointer to a position for which the host has no memory.
            let missing = end - buffer.len();
            if buffer.try_reserve(missing).is_err() {
                bail!(Value, "no memory for a file of {end} bytes");
            }
            buffer.resize(end, 0);
        }
        buffer[start..end].copy_from_slice(data);
        self.pos = end as u64;
        self.count_written(data.len());
        Ok(())
    }

    fn count_written(&mut self, size: usize) {
        self.bytes_written += size as u64;
        if let Some(origin) = &self.origin {
            origin.borrow_mut().bytes_written += size as u64;
        }
    }

    /// Extend the file with zeros to `size` bytes. A longer file keeps its size.
    fn extend(&mut self, size: u64) -> Result<()> {
        let buffer = self.get_buffer()?;
        let mut buffer = buffer.borrow_mut();
        let missing = usize::try_from(size).unwrap_or(0).saturating_sub(buffer.len());
        let size = buffer.len() + missing;
        buffer.resize(size, 0);
        self.count_written(missing);
        Ok(())
    }

    /// Write the changed pages of a view at their offsets, without a change of the file size.
    fn write_pages<'a>(&mut self, pages: impl Iterator<Item = (u64, &'a [u8])>) -> Result<()> {
        let buffer = self.get_buffer()?;
        let mut buffer = buffer.borrow_mut();
        for (offset, page) in pages {
            let start = usize::try_from(offset).map_or(buffer.len(), |start| start.min(buffer.len()));
            let end = (start + page.len()).min(buffer.len());
            let size = end - start;
            if buffer[start..end] != page[..size] {
                buffer[start..end].copy_from_slice(&page[..size]);
                self.count_written(size);
            }
        }
        Ok(())
    }

    pub fn remove_data(&mut self) -> Result<()> {
        self.get_buffer()?.borrow_mut().clear();
        self.pos = 0;
        Ok(())
    }

    /// Get the initial data of the file from its config entry: a host file, a byte fill, or no data.
    fn handle_file_data(&self) -> Result<Vec<u8>> {
        self.config.as_ref().map_or_else(|| Ok(Vec::new()), read_entry_data)
    }
}

/// Read the data of a config entry: a host file, a byte fill, or no data.
///
/// # Errors
/// `Value`: if the host file is not readable, or if there is not enough memory for the byte fill.
pub fn read_entry_data(entry: &FileEntry) -> Result<Vec<u8>> {
    if let Some(path) = entry.path().filter(|path| !path.is_empty()) {
        return read_config_file(path);
    }
    let Some(fill) = entry.byte_fill() else { return Ok(Vec::new()) };
    let digits = fill.byte.trim_start_matches("0x").trim_start_matches("0X");
    let Ok(byte) = u8::from_str_radix(digits, 16) else {
        bail!(Value, "the fill byte {:?} is not a hex byte", fill.byte);
    };
    let mut data = Vec::new();
    let size = usize::try_from(fill.size).unwrap_or(usize::MAX);
    if data.try_reserve_exact(size).is_err() {
        bail!(Value, "not enough memory for a byte_fill of {size} bytes");
    }
    data.resize(size, byte);
    Ok(data)
}

/// The emulated files, mappings and directories.
///
/// The functions that take the emulator open handles in the table of the current process and record the file events.
#[derive(Debug)]
pub struct FileManager {
    /// The file manager never removes a mapping, because a view keeps its mapping after the last handle closes.
    pub mappings: Vec<Shared<FileMap>>,
    pub config: Rc<SpeakeasyConfig>,
    /// The program name in the command line of the config.
    pub emulated_binname: String,
    /// When the input is a PE, `load_module` adds it as the first file.
    pub files: Vec<Shared<File>>,
    pub deleted_files: Vec<Shared<File>>,
    pub deleted_paths: HashSet<String>,
    pub created_dirs: HashSet<String>,
    pub removed_dirs: HashSet<String>,
    initial_dirs: OnceCell<HashSet<String>>,
    /// Pipe names are not case sensitive, so the keys are lowercase.
    pub named_pipes: IndexMap<String, Shared<File>>,
}

impl FileManager {
    pub fn new(config: Rc<SpeakeasyConfig>) -> Result<Self> {
        let cmdline = config.process.command_line.as_deref().unwrap_or_default();
        let emulated_binname = split_command_line(cmdline.trim_start()).swap_remove(0);

        let full_path_entries: Vec<&FileEntryFullPath> = config
            .filesystem
            .files
            .iter()
            .filter_map(|entry| if let FileEntry::FullPath(entry) = entry { Some(entry) } else { None })
            .collect();
        if !full_path_entries.is_empty() {
            log::info!("Emulated filesystem: {} full_path entries", full_path_entries.len());
            for entry in full_path_entries {
                let host_path = entry.path.as_deref().unwrap_or("None");
                log::debug!("  emu_path={}  host_path={host_path}", entry.emu_path);
            }
        }

        Ok(Self {
            mappings: Vec::new(),
            config,
            emulated_binname,
            files: Vec::new(),
            deleted_files: Vec::new(),
            deleted_paths: HashSet::new(),
            created_dirs: HashSet::new(),
            removed_dirs: HashSet::new(),
            initial_dirs: OnceCell::new(),
            named_pipes: IndexMap::new(),
        })
    }

    /// Create a mapping of the file of `hfile`, or of no file for NULL or INVALID_HANDLE_VALUE.
    ///
    /// Returns None if `hfile` is not an open file handle.
    pub fn file_create_mapping(
        emu: &mut WindowsEmulator,
        hfile: u64,
        name: Option<String>,
        size: u64,
        prot: u32,
    ) -> Option<u64> {
        let is_file = hfile != 0 && hfile as u32 != u32::MAX;
        let file = if is_file { Some(Self::get_file(emu, hfile)?) } else { None };
        if let Some(file) = &file
            && prot & WRITABLE_SECTION != 0
        {
            file.borrow_mut().extend(size.min(MAX_FILE_GROWTH)).ok()?;
        }
        let mapping = Shared::new(FileMap::new(name, size, prot, file));
        emu.fileman.mappings.push(mapping.clone());
        Some(emu.new_handle(Object::FileMap(mapping)))
    }

    /// Get the size of a new view of a mapping, or the NTSTATUS of an invalid range. The size 0 gives the rest of the
    /// section. The range of an image view is not checked, because the emulated file can be empty.
    pub fn get_view_size(
        mapping: &Shared<FileMap>,
        offset: u64,
        size: u64,
        base_address: u64,
    ) -> Result<std::result::Result<u64, u32>> {
        let mapping = mapping.borrow();
        if !(offset | base_address).is_multiple_of(ALLOCATION_GRANULARITY) {
            return Ok(Err(ddk::STATUS_MAPPED_ALIGNMENT));
        }
        let end = match &mapping.backed_file {
            Some(file) if mapping.size == 0 => file.borrow_mut().get_size()?,
            Some(_) => mapping.size,
            None => mapping.size.checked_next_multiple_of(PAGE_SIZE).unwrap_or(mapping.size),
        };
        let is_image = mapping.prot & PAGE_PROTECTION_FLAGS::SEC_IMAGE != 0;
        let rest = end.saturating_sub(offset);
        if !is_image && (rest == 0 || size > rest) {
            return Ok(Err(ddk::STATUS_INVALID_VIEW_SIZE));
        }
        Ok(Ok(if size != 0 { size } else { rest }))
    }

    /// Get the paths of the configured files, then the paths of the configured modules.
    pub fn walk_files(&self) -> Vec<&str> {
        let paths = self.config.filesystem.files.iter().filter_map(|entry| match entry {
            FileEntry::FullPath(entry) if !entry.emu_path.is_empty() => Some(entry.emu_path.as_str()),
            _ => None,
        });
        paths.chain(self.get_module_paths()).collect()
    }

    /// Get the paths of the configured user and system modules.
    pub fn get_module_paths(&self) -> Vec<&str> {
        let modules = &self.config.modules;
        let user = modules.user.iter().map(|module| module.path.as_str());
        let system = modules.system.iter().map(|module| module.path.as_str());
        user.chain(system).filter(|path| !path.is_empty()).collect()
    }

    /// Get the immediate children that match a search pattern.
    ///
    /// A pattern is for example `C:\*` or `C:\Windows\*.exe`. Each item is a name and whether it is a directory. The
    /// configured file paths give the directories. As on Windows, the end of a name without a dot matches a dot of the
    /// pattern, so `*.*` finds each entry.
    pub fn find_matching_entries(&self, search: &str) -> Vec<(String, bool)> {
        let search = search.replace('/', "\\").to_lowercase();
        let (search_dir, pattern) = (winpath::dirname(&search), winpath::basename(&search));
        let mut entries: Vec<(String, bool)> = Vec::new();
        if pattern.is_empty() {
            return entries;
        }
        let prefix = format!("{}\\", search_dir.trim_end_matches('\\'));
        for emu_path in self.walk_files() {
            let emu_path = emu_path.to_lowercase();
            let Some(remainder) = emu_path.strip_prefix(&prefix) else { continue };
            let (child, is_dir) = match remainder.split_once('\\') {
                Some((child, _)) => (child, true),
                None => (remainder, false),
            };
            let is_match = matches_wildcard(child, pattern)
                || !child.contains('.') && matches_wildcard(&format!("{child}."), pattern);
            if is_match && !entries.iter().any(|(name, _)| name == child) {
                entries.push((child.to_string(), is_dir));
            }
        }
        entries
    }

    /// Get the files that the guest wrote completely, also the files that the guest wrote and then deleted.
    ///
    /// A deleted file also has the writes of the handles that stay open after the delete.
    pub fn get_dropped_files(&self) -> Result<Vec<Shared<File>>> {
        let mut dropped = Vec::new();
        for file in self.deleted_files.iter().chain(&self.files) {
            let size = file.borrow_mut().get_size()?;
            if file.borrow().bytes_written >= size {
                dropped.push(file.clone());
            }
        }
        Ok(dropped)
    }

    /// Open a new handle to the named file mapping. Returns None when no mapping has the name.
    pub fn open_mapping(emu: &mut WindowsEmulator, name: &str) -> Option<u64> {
        let mapping = Self::find_mapping(emu, name)?;
        Some(emu.new_handle(Object::FileMap(mapping)))
    }

    /// Get the mapping with a name. Returns None when no mapping has the name.
    pub fn find_mapping(emu: &mut WindowsEmulator, name: &str) -> Option<Shared<FileMap>> {
        // A mapping exists until its last handle closes and its last view is unmapped.
        emu.fileman.mappings.retain(|mapping| mapping.is_shared() || !mapping.borrow().views.is_empty());
        let key = get_object_name_key(name);
        let has_name = |mapping: &&Shared<FileMap>| {
            let mapping = mapping.borrow();
            mapping.name.as_deref().is_some_and(|name| !name.is_empty() && get_object_name_key(name) == key)
        };
        emu.fileman.mappings.iter().find(has_name).cloned()
    }

    /// Map a view of a mapping, and return its base address and its size, or the NTSTATUS of a failure.
    ///
    /// A view of an image has the layout of the image in memory and ends with the image for each requested size. The guest can read, change and execute its own copy.
    pub fn map_view(
        emu: &mut WindowsEmulator,
        mapping: &Shared<FileMap>,
        request: ViewRequest,
    ) -> Result<std::result::Result<(u64, u64), u32>> {
        let ViewRequest { offset, size, base_address, mut perms, is_copy, process, get_tag } = request;
        let mut size = match Self::get_view_size(mapping, offset, size, base_address)? {
            Ok(size) => size,
            Err(status) => return Ok(Err(status)),
        };
        let file = mapping.borrow().backed_file.clone();
        let is_image = file.is_some() && mapping.borrow().prot & PAGE_PROTECTION_FLAGS::SEC_IMAGE != 0;
        for mapping in Self::get_related_mappings(emu, mapping)? {
            Self::save_views(emu, &mapping)?;
        }
        let mut data = Vec::new();
        if let Some(file) = &file {
            let buffer = file.borrow_mut().get_buffer()?;
            let buffer = buffer.borrow();
            let image = if is_image { Pe::parse(&buffer).ok() } else { None };
            if let Some(pe) = &image {
                size = pe.headers.image_size.saturating_sub(offset);
            }
            let source = image.as_ref().map_or(buffer.as_slice(), |pe| &pe.mapped);
            let start = usize::try_from(offset).map_or(source.len(), |start| start.min(source.len()));
            let rest = &source[start..];
            let end =
                usize::try_from(size).unwrap_or(rest.len()).checked_next_multiple_of(PAGE_SIZE as usize);
            data = rest[..end.map_or(rest.len(), |end| end.min(rest.len()))].to_vec();
        }
        if is_image {
            perms = PERM_MEM_RWX;
        }

        let range = if base_address == 0 {
            emu.get_valid_ranges(size, None, Some(ALLOCATION_GRANULARITY))
        } else {
            emu.get_valid_ranges(size, Some(base_address), None)
        };
        let (base, size) = match range {
            Err(EmuError::OutOfMemory(_)) => return Ok(Err(ddk::STATUS_NO_MEMORY)),
            range => range?,
        };
        if base_address != 0 && base != base_address {
            return Ok(Err(ddk::STATUS_CONFLICTING_ADDRESSES));
        }
        let name = file.map(|file| winpath::basename(&file.borrow().path).replace('.', "_"));
        let tag = get_tag(name.as_deref(), base);
        let options = MapOptions {
            base: Some(base),
            perms,
            tag: Some(&tag),
            shared: !is_image && !is_copy,
            process,
            ..Default::default()
        };
        emu.mem_map(size, options)?;
        emu.mem_write(base, &data)?;
        let pages: Vec<_> = {
            let mapping = mapping.borrow();
            let pages = mapping.pages.range(offset..offset.saturating_add(size));
            pages.map(|(start, page)| (base + (start - offset), page.clone())).collect()
        };
        for (address, page) in pages {
            emu.mem_write(address, &page)?;
        }
        Self::add_view(emu, mapping, base, offset, size, perms)?;
        Ok(Ok((base, size)))
    }

    /// Add a view of a mapping at mapped memory. It has the same memory as the shared views that show the same bytes, also
    /// those of the other mappings of the file.
    fn add_view(
        emu: &mut WindowsEmulator,
        mapping: &Shared<FileMap>,
        base: u64,
        offset: u64,
        size: u64,
        protect: u32,
    ) -> Result<()> {
        let mut views = Vec::new();
        for mapping in Self::get_related_mappings(emu, mapping)? {
            views.extend(mapping.borrow().views.values().filter(|view| is_shared_view(emu, view)).cloned());
        }
        mapping.borrow_mut().add_view(base, offset, size, protect);
        if !is_shared_view(emu, &mapping.borrow().views[&base]) {
            return Ok(());
        }
        for view in views {
            let (low, high) = (
                offset.max(view.offset),
                offset.saturating_add(size).min(view.offset.saturating_add(view.size)),
            );
            if low < high {
                let size = (high - low).next_multiple_of(PAGE_SIZE);
                emu.emu_eng
                    .share_pages(base + (low - offset), view.base + (low - view.offset), size)
                    .map_err(|error| EmuError::Cpu(error.to_string()))?;
            }
        }
        Ok(())
    }

    /// Unmap the view or the module at an address of the guest. Return false if there is none.
    pub fn unmap_view(emu: &mut WindowsEmulator, address: u64) -> Result<bool> {
        let map = emu.get_address_map(address).filter(|map| !map.borrow().free);
        let Some(base) = map.map(|map| map.borrow().base) else { return Ok(false) };
        if let Some(mapping) = emu.fileman.get_mapping_from_addr(base) {
            let view = mapping.borrow_mut().views.shift_remove(&base);
            if let Some(view) = view {
                Self::save_view(emu, &mapping, &view)?;
            }
        } else if emu.get_mod_from_addr(base).is_none() {
            return Ok(false);
        }
        emu.mem_free(base)?;
        Ok(true)
    }

    /// Get the mappings of a file, also those of the other handles of the file.
    fn get_file_mappings(emu: &WindowsEmulator, file: &Shared<File>) -> Result<Vec<Shared<FileMap>>> {
        let buffer = file.borrow_mut().get_buffer()?;
        let is_same = |mapping: &&Shared<FileMap>| {
            let mapping = mapping.borrow();
            mapping.backed_file.as_ref().is_some_and(|file| file.borrow().data.as_ref() == Some(&buffer))
        };
        Ok(emu.fileman.mappings.iter().filter(is_same).cloned().collect())
    }

    /// Get the mappings that show the same bytes as a mapping, and the mapping itself.
    fn get_related_mappings(
        emu: &WindowsEmulator,
        mapping: &Shared<FileMap>,
    ) -> Result<Vec<Shared<FileMap>>> {
        match &mapping.borrow().backed_file {
            Some(file) => Self::get_file_mappings(emu, file),
            None => Ok(vec![mapping.clone()]),
        }
    }

    /// Write the changes that the guest made through the views of a file to the file.
    pub fn save_file_views(emu: &WindowsEmulator, file: &Shared<File>) -> Result<()> {
        if emu.fileman.mappings.is_empty() {
            return Ok(());
        }
        Self::get_file_mappings(emu, file)?.iter().try_for_each(|mapping| Self::save_views(emu, mapping))
    }

    /// Write the changes that the guest made through the views of all files to the files.
    pub fn save_all_views(emu: &WindowsEmulator) -> Result<()> {
        let has_file = |mapping: &&Shared<FileMap>| mapping.borrow().backed_file.is_some();
        emu.fileman.mappings.iter().filter(has_file).try_for_each(|mapping| Self::save_views(emu, mapping))
    }

    fn save_views(emu: &WindowsEmulator, mapping: &Shared<FileMap>) -> Result<()> {
        let views: Vec<_> = mapping.borrow().views.values().cloned().collect();
        views.iter().try_for_each(|view| Self::save_view(emu, mapping, view))
    }

    /// Write the pages of a shared view to the file of its mapping, or keep them if the mapping has no file.
    fn save_view(emu: &WindowsEmulator, mapping: &Shared<FileMap>, view: &MapView) -> Result<()> {
        if mapping.borrow().prot & WRITABLE_SECTION == 0 || !is_shared_view(emu, view) {
            return Ok(());
        }
        let mapping = &mut *mapping.borrow_mut();
        let pages = emu.emu_eng.written_pages(view.base, view.size).into_iter().flatten();
        let pages = pages.map(|(address, page)| (view.offset + (address - view.base), page));
        match &mapping.backed_file {
            Some(file) => file.borrow_mut().write_pages(pages)?,
            None => mapping.pages.extend(pages.map(|(offset, page)| (offset, page.to_vec()))),
        }
        Ok(())
    }

    /// Get the contents of a file with the writes through its views. The file pointer does not move.
    pub fn read_contents(emu: &WindowsEmulator, file: &Shared<File>) -> Result<Vec<u8>> {
        Self::save_file_views(emu, file)?;
        file.borrow_mut().get_contents()
    }

    /// Get the mapping that has a view with the base address.
    pub fn get_mapping_from_addr(&self, addr: u64) -> Option<Shared<FileMap>> {
        self.mappings.iter().find(|mapping| mapping.borrow().views.contains_key(&addr)).cloned()
    }

    /// Get the file of a handle, or None for a pipe or a handle that is not a file.
    pub fn get_file_from_handle(emu: &WindowsEmulator, handle: u64) -> Option<Shared<File>> {
        Self::get_file(emu, handle)
    }

    /// Get the file of an open handle, or None if the handle is not open or refers to a pipe or another object.
    pub fn get_file(emu: &WindowsEmulator, handle: u64) -> Option<Shared<File>> {
        match emu.get_handle_object(handle)? {
            Object::File(file) if !file.borrow().is_pipe() => Some(file),
            _ => None,
        }
    }

    /// Get the pipe of an open handle, or None if the handle is not open or refers to another object.
    pub fn get_pipe(emu: &WindowsEmulator, handle: u64) -> Option<Shared<File>> {
        match emu.get_handle_object(handle)? {
            Object::File(file) if file.borrow().is_pipe() => Some(file),
            _ => None,
        }
    }

    /// Get the file mapping of an open handle, or None if the handle is not open or refers to another object.
    pub fn get_mapping(emu: &WindowsEmulator, handle: u64) -> Option<Shared<FileMap>> {
        if let Object::FileMap(mapping) = emu.get_handle_object(handle)? { Some(mapping) } else { None }
    }

    /// Resolve a relative path against the current directory.
    pub fn get_full_path(&self, path: &str) -> String {
        if winpath::is_absolute(path) {
            return path.to_string();
        }
        winpath::resolve(&self.config.process.current_dir, path)
    }

    pub fn get_file_from_path(emu: &WindowsEmulator, path: &str) -> Option<Shared<File>> {
        let fileman = &emu.fileman;
        let path = fileman.get_full_path(path);
        let key = path.to_lowercase();
        if let Some(file) = fileman.files.iter().find(|file| file.borrow().path.to_lowercase() == key) {
            return Some(file.clone());
        }
        if Self::is_image_alias(emu, &path) { fileman.files.first().cloned() } else { None }
    }

    /// Test if a full path names the sample by the program name of the command line.
    ///
    /// The sample is the first file. The name refers to it only when the sample is the image of the current process, so
    /// not in a DLL run.
    pub fn is_image_alias(emu: &WindowsEmulator, path: &str) -> bool {
        let fileman = &emu.fileman;
        let Some(sample) = fileman.files.first() else { return false };
        if fileman.emulated_binname.is_empty()
            || path.to_lowercase() != fileman.get_full_path(&fileman.emulated_binname).to_lowercase()
        {
            return false;
        }
        emu.get_current_process().is_some_and(|process| {
            process.borrow().path.to_lowercase() == sample.borrow().path.to_lowercase()
        })
    }

    /// Add a file with its data, for example the input module.
    pub fn add_existing_file(&mut self, path: &str, data: Vec<u8>) -> Shared<File> {
        self.add_file(File::new(path, None, data))
    }

    fn add_file(&mut self, file: File) -> Shared<File> {
        let file = Shared::new(file);
        self.files.push(file.clone());
        file
    }

    fn forget_file(&mut self, file: &Shared<File>) {
        if let Some(index) = self.files.iter().position(|other| other == file) {
            self.files.remove(index);
        }
    }

    pub fn create_file(emu: &mut WindowsEmulator, path: &str) -> Shared<File> {
        if let Some(file) = Self::get_file_from_path(emu, path) {
            emu.fileman.forget_file(&file);
        }
        let key = get_path_key(&emu.fileman.get_full_path(path));
        emu.fileman.deleted_paths.remove(&key);
        emu.fileman.add_file(File::new(path, None, Vec::new()))
    }

    /// Remove a file from the emulation space, and return the removed file.
    ///
    /// After the removal, the configuration does not serve the path.
    pub fn remove_file(emu: &mut WindowsEmulator, path: &str) -> Option<Shared<File>> {
        let key = get_path_key(&emu.fileman.get_full_path(path));
        emu.fileman.deleted_paths.insert(key);
        let file = Self::get_file_from_path(emu, path)?;
        emu.fileman.forget_file(&file);
        Some(file)
    }

    /// Delete a file. Returns false when no file has the path.
    pub fn delete_file(emu: &mut WindowsEmulator, path: &str) -> Result<bool> {
        let exists = Self::does_file_exist(emu, path);
        if let Some(file) = Self::remove_file(emu, path) {
            Self::save_file_views(emu, &file)?;
            // A file that the guest did not write is not a dropped file, and get_size on it can load host data.
            let is_written = file.borrow().bytes_written > 0;
            if is_written {
                emu.fileman.deleted_files.push(file);
            }
        }
        if exists {
            let path = emu.fileman.get_full_path(path);
            emu.record_file_event(&path, EventType::FileDelete, AccessDetails::default())?;
        }
        Ok(exists)
    }

    /// Copy the data of a file to a new file, and return the new file. Returns None when the source does not exist.
    ///
    /// # Errors
    /// `EmuError::FileSystem` if the configuration of the source names a host file that does not exist.
    pub fn copy_file(emu: &mut WindowsEmulator, src: &str, dst: &str) -> Result<Option<Shared<File>>> {
        let Some(source) = Self::get_file_by_path(emu, src)? else { return Ok(None) };
        let data = Self::read_contents(emu, &source)?;
        let path = emu.fileman.get_full_path(dst);
        let file = Self::create_file(emu, &path);
        file.borrow_mut().add_data(&data)?;
        emu.record_file_event(&path, EventType::FileCreate, AccessDetails::default())?;
        let details = AccessDetails { data: &data, size: Some(data.len() as u64), ..Default::default() };
        emu.record_file_event(&path, EventType::FileWrite, details)?;
        Ok(Some(file))
    }

    /// Copy a file to a new file and remove the source, and return the new file. Returns None when the source does not
    /// exist.
    ///
    /// # Errors
    /// `EmuError::FileSystem` if the configuration of the source names a host file that does not exist.
    pub fn move_file(emu: &mut WindowsEmulator, src: &str, dst: &str) -> Result<Option<Shared<File>>> {
        let file = Self::copy_file(emu, src, dst)?;
        if file.is_some() {
            Self::remove_file(emu, src);
        }
        Ok(file)
    }

    /// Record that a download writes a file.
    ///
    /// The emulator has no content for the download, so the file manager does not create the file.
    pub fn record_download(emu: &mut WindowsEmulator, path: &str) -> Result<()> {
        let path = emu.fileman.get_full_path(path);
        emu.record_file_event(&path, EventType::FileCreate, AccessDetails::default())?;
        emu.record_file_event(&path, EventType::FileWrite, AccessDetails::default())
    }

    /// Read data from the file pointer of a file, and move the file pointer past the data. `buffer` is the address of
    /// the guest buffer, for the event.
    pub fn read_file(
        emu: &mut WindowsEmulator,
        file: &Shared<File>,
        size: u64,
        buffer: u64,
    ) -> Result<Vec<u8>> {
        Self::save_file_views(emu, file)?;
        let data = file.borrow_mut().get_data(size)?;
        let path = file.borrow().path.clone();
        let details =
            AccessDetails { data: &data, buffer, size: Some(data.len() as u64), ..Default::default() };
        emu.record_file_event(&path, EventType::FileRead, details)?;
        Ok(data)
    }

    /// Write data to a file.
    ///
    /// The data goes to the file pointer, or to the end of an append-only handle, and the file pointer moves past the
    /// data. With `at_end`, the data goes to the end of the file and the file pointer does not move.
    pub fn write_file(
        emu: &mut WindowsEmulator,
        file: &Shared<File>,
        data: &[u8],
        buffer: u64,
        at_end: bool,
    ) -> Result<()> {
        Self::save_file_views(emu, file)?;
        let end = if at_end {
            file.borrow_mut().add_data(data)?;
            file.borrow_mut().get_size()?
        } else {
            file.borrow_mut().write_data(data)?;
            file.borrow().tell()
        };
        Self::update_views(emu, file, end.saturating_sub(data.len() as u64), data)?;
        let path = file.borrow().path.clone();
        let details = AccessDetails { data, buffer, size: Some(data.len() as u64), ..Default::default() };
        emu.record_file_event(&path, EventType::FileWrite, details)
    }

    /// Show data that a program wrote at `offset` of a file in the shared views of the file.
    fn update_views(emu: &mut WindowsEmulator, file: &Shared<File>, offset: u64, data: &[u8]) -> Result<()> {
        if data.is_empty() || file.borrow().is_null_device() || emu.fileman.mappings.is_empty() {
            return Ok(());
        }
        let end = offset + data.len() as u64;
        for mapping in Self::get_file_mappings(emu, file)? {
            let views: Vec<_> = mapping.borrow().views.values().cloned().collect();
            for view in views {
                let low = offset.max(view.offset);
                let high = end.min(view.offset.saturating_add(view.size));
                if low < high && is_shared_view(emu, &view) {
                    let range = (low - offset) as usize..(high - offset) as usize;
                    emu.mem_write(view.base + (low - view.offset), &data[range])?;
                }
            }
        }
        Ok(())
    }

    pub fn create_directory(emu: &mut WindowsEmulator, path: &str) -> Result<()> {
        let path = emu.fileman.get_full_path(path);
        let key = get_path_key(&path);
        emu.fileman.removed_dirs.remove(&key);
        emu.fileman.created_dirs.insert(key);
        emu.record_file_event(&path, EventType::DirectoryCreate, AccessDetails::default())
    }

    pub fn remove_directory(emu: &mut WindowsEmulator, path: &str) -> Result<()> {
        let path = emu.fileman.get_full_path(path);
        let key = get_path_key(&path);
        emu.fileman.created_dirs.remove(&key);
        emu.fileman.removed_dirs.insert(key);
        emu.record_file_event(&path, EventType::DirectoryDelete, AccessDetails::default())
    }

    /// Get the config entry that gives the content of a path.
    pub fn get_emu_file(&self, path: &str) -> Option<FileEntry> {
        let path = self.get_full_path(path);
        let key = get_path_key(&path);
        if self.deleted_paths.contains(&key) {
            return None;
        }

        // A full_path entry matches first, then a configured module, then a by_ext entry, then the default entry.
        let entries = &self.config.filesystem.files;
        let lower = path.to_lowercase();
        let matches_path = |entry: &&FileEntry| matches!(entry, FileEntry::FullPath(entry) if matches_wildcard(&lower, &entry.emu_path.to_lowercase()));
        if let Some(entry) = entries.iter().find(matches_path) {
            return Some(entry.clone());
        }

        // Configured modules exist on disk, without content.
        if self.get_module_paths().iter().any(|module_path| get_path_key(module_path) == key) {
            return Some(FileEntry::FullPath(FileEntryFullPath {
                emu_path: path,
                path: None,
                byte_fill: Some(ByteFillConfig { byte: "0x00".to_string(), size: 0 }),
            }));
        }

        let path_ext = winpath::split_extension(&path).1.trim_matches('.').to_lowercase();
        let matches_ext =
            |entry: &&FileEntry| matches!(entry, FileEntry::ByExt(entry) if entry.ext == path_ext);
        let by_ext = if path_ext.is_empty() { None } else { entries.iter().find(matches_ext) };
        by_ext.or_else(|| entries.iter().find(|entry| matches!(entry, FileEntry::Default(_)))).cloned()
    }

    pub fn pipe_open(
        emu: &mut WindowsEmulator,
        path: &str,
        mode: u32,
        num_instances: u32,
        out_size: u32,
        in_size: u32,
    ) -> u64 {
        let config = emu.fileman.get_emu_file(path);
        let info = PipeInfo { name: path.to_string(), mode, num_instances, out_size, in_size };
        let pipe = Shared::new(File::new_pipe(info, config));
        if !path.is_empty() {
            emu.fileman.named_pipes.insert(path.to_lowercase(), pipe.clone());
        }
        emu.new_handle(Object::File(pipe))
    }

    /// Open a handle to the pipe that CreateNamedPipe made with the name. Returns None if no pipe has the name.
    pub fn open_named_pipe(
        emu: &mut WindowsEmulator,
        path: &str,
        disposition: Vec<String>,
        access: Vec<String>,
    ) -> Result<Option<u64>> {
        let Some(pipe) = emu.fileman.named_pipes.get(&path.to_lowercase()).cloned() else { return Ok(None) };
        // The configured data stands for a client outside the process, so a client in the process replaces it.
        if pipe.borrow().data.is_none() {
            pipe.borrow_mut().config = None;
        }
        let handle = emu.new_handle(Object::File(pipe));
        Self::record_open(emu, path, EventType::FileOpen, Some(handle), disposition, access)?;
        Ok(Some(handle))
    }

    /// Get whether a directory exists.
    ///
    /// These directories exist: the current directory, the directories that the environment names, the parents of the
    /// known files, the directories that the program created, and their ancestors. A directory that the program removed
    /// does not exist.
    pub fn is_directory(&self, path: &str) -> bool {
        let key = get_path_key(&self.get_full_path(path));
        if self.removed_dirs.contains(&key) {
            return false;
        }
        let is_initial = self.initial_dirs.get_or_init(|| self.get_initial_directories()).contains(&key);
        is_initial || {
            let mut keys = HashSet::new();
            self.created_dirs.iter().for_each(|dir| add_directory_keys(&mut keys, dir));
            self.files
                .iter()
                .for_each(|file| add_directory_keys(&mut keys, winpath::dirname(&file.borrow().path)));
            keys.contains(&key)
        }
    }

    /// Get the keys of the directories that the configuration names, with their ancestors.
    fn get_initial_directories(&self) -> HashSet<String> {
        let process = &self.config.process;
        let mut keys = HashSet::new();
        add_directory_keys(&mut keys, &process.current_dir);
        for name in DIRECTORY_ENV_VARS {
            let value = process.env.get(*name).map_or("", String::as_str);
            value.split(';').for_each(|dir| add_directory_keys(&mut keys, dir));
        }
        self.walk_files().into_iter().for_each(|path| add_directory_keys(&mut keys, winpath::dirname(path)));
        keys
    }

    pub fn does_file_exist(emu: &WindowsEmulator, path: &str) -> bool {
        is_null_device(path)
            || Self::get_file_from_path(emu, path).is_some()
            || emu.fileman.get_emu_file(path).is_some()
    }

    /// Test if a file exists that the program created or that the configuration names.
    ///
    /// The configuration names the file by its full path. The by_ext and default handlers serve content for any
    /// matching path, so they do not count.
    pub fn does_file_exist_by_path(emu: &WindowsEmulator, path: &str) -> bool {
        Self::get_file_from_path(emu, path).is_some()
            || matches!(emu.fileman.get_emu_file(path), Some(FileEntry::FullPath(_)))
    }

    /// Get the file, pipe or file mapping of an open handle.
    pub fn get_object_from_handle(emu: &WindowsEmulator, handle: u64) -> Option<Object> {
        emu.get_handle_object(handle).filter(|object| matches!(object, Object::File(_) | Object::FileMap(_)))
    }

    /// Get the file that a path names, or None when no file or handler has the path.
    ///
    /// The configuration can give the file. The file manager then adds the file to the emulation space.
    ///
    /// # Errors
    /// `EmuError::FileSystem` if the configuration names a host file that does not exist.
    pub fn get_file_by_path(emu: &mut WindowsEmulator, path: &str) -> Result<Option<Shared<File>>> {
        let path = emu.fileman.get_full_path(path);
        if let Some(file) = Self::get_file_from_path(emu, &path) {
            return Ok(Some(file));
        }
        let Some(config) = emu.fileman.get_emu_file(&path) else {
            log::debug!("file_open: no handler for path {path:?}");
            return Ok(None);
        };
        if let Some(real_path) =
            config.path().filter(|path| !path.is_empty() && !does_config_file_exist(path))
        {
            bail!(FileSystem, "File path not found: {real_path}");
        }
        Ok(Some(emu.fileman.add_file(File::new(&path, Some(config), Vec::new()))))
    }

    /// Get the size of the file that a path names, or None when no file or handler has the path.
    ///
    /// # Errors
    /// `EmuError::FileSystem` if the configuration names a host file that does not exist.
    pub fn get_file_size(emu: &mut WindowsEmulator, path: &str) -> Result<Option<u64>> {
        Self::get_file_by_path(emu, path)?.map(|file| file.borrow_mut().get_size()).transpose()
    }

    /// Open or create a file, and return a new handle.
    ///
    /// Returns None when no file or handler has the path, and records the event with no handle.
    ///
    /// # Errors
    /// `EmuError::FileSystem` if the configuration names a host file that does not exist.
    pub fn file_open(emu: &mut WindowsEmulator, path: &str, options: OpenOptions) -> Result<Option<u64>> {
        let mut event_type = EventType::FileOpen;
        let file = if is_null_device(path) {
            Some(Shared::new(File::new_null_device(path)))
        } else if options.create || options.truncate {
            if options.create {
                event_type = EventType::FileCreate;
            }
            let path = emu.fileman.get_full_path(path);
            Some(Self::create_file(emu, &path))
        } else if let Some(file) = Self::get_file_from_path(emu, path) {
            // The new file object shares the data, but has its own file pointer.
            Some(File::duplicate(&file)?)
        } else {
            Self::get_file_by_path(emu, path)?
        };
        let handle = file.map(|file| emu.new_handle(Object::File(file)));
        Self::record_open(emu, path, event_type, handle, options.disposition, options.access)?;
        Ok(handle)
    }

    /// Record a file open or create in the report.
    ///
    /// A failed open records its event with no handle, because analysts look for these probes. The other file methods
    /// record an event only when the operation succeeds.
    pub fn record_open(
        emu: &mut WindowsEmulator,
        path: &str,
        event_type: EventType,
        handle: Option<u64>,
        disposition: Vec<String>,
        access: Vec<String>,
    ) -> Result<()> {
        let path = emu.fileman.get_full_path(path);
        let handle = handle.unwrap_or_default();
        emu.record_file_event(
            &path,
            event_type,
            AccessDetails { handle, disposition, access, ..Default::default() },
        )
    }
}

/// How `FileManager::file_open` opens a file.
#[derive(Clone, Debug, Default)]
pub struct OpenOptions {
    pub create: bool,
    /// Replace the file with an empty file. The event is an open and not a create, because the caller truncates only a
    /// file that exists.
    pub truncate: bool,
    /// The names of the disposition flags of the caller, for the event.
    pub disposition: Vec<String>,
    /// The names of the access rights of the caller, for the event.
    pub access: Vec<String>,
}
