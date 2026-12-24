//! A parser for PE files that accepts malformed files.
//!
//! Malware often has headers and tables that do not follow the format. The parser follows the rules of the
//! library `pefile`: it accepts and rejects the same files, and it stops at the same table entries. The names of the
//! structs, the fields and the methods are the names of `pefile`. The parser keeps only the values that Speakeasy
//! uses. It reads the other tables too, because their errors can reject a file and because `write` restores them.
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    fmt,
    ops::Range,
};

use indexmap::IndexMap;

use crate::{errors::EmuError, pyutil::repr_str};

pub const MAX_STRING_LENGTH: u64 = 0x100000;
/// The maximum number of imports to parse.
pub const MAX_IMPORT_SYMBOLS: u64 = 0x2000;
pub const MAX_IMPORT_NAME_LENGTH: u64 = 0x200;
pub const MAX_DLL_LENGTH: u64 = 0x200;
const MAX_SYMBOL_NAME_LENGTH: u64 = 0x200;
const MAX_SECTIONS: u16 = 0x800;
/// The maximum number of resource entries to parse in one file.
const MAX_RESOURCE_ENTRIES: u64 = 0x8000;
const MAX_RESOURCE_DEPTH: u32 = 32;
const MAX_SYMBOL_EXPORT_COUNT: usize = 0x2000;
const MAX_REPEATED_SYMBOL: u32 = 120;

pub const OPTIONAL_HEADER_MAGIC_PE: u16 = 0x10B;
pub const OPTIONAL_HEADER_MAGIC_PE_PLUS: u16 = 0x20B;

pub const IMAGE_FILE_MACHINE_I386: u16 = 0x14C;
pub const IMAGE_FILE_MACHINE_IA64: u16 = 0x200;
pub const IMAGE_FILE_MACHINE_AMD64: u16 = 0x8664;

pub const IMAGE_SUBSYSTEM_NATIVE: u16 = 1;
pub const IMAGE_SUBSYSTEM_NATIVE_WINDOWS: u16 = 8;

pub const IMAGE_DIRECTORY_ENTRY_EXPORT: usize = 0;
pub const IMAGE_DIRECTORY_ENTRY_IMPORT: usize = 1;
pub const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;
pub const IMAGE_DIRECTORY_ENTRY_EXCEPTION: usize = 3;
pub const IMAGE_DIRECTORY_ENTRY_BASERELOC: usize = 5;
pub const IMAGE_DIRECTORY_ENTRY_DEBUG: usize = 6;
pub const IMAGE_DIRECTORY_ENTRY_TLS: usize = 9;
pub const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG: usize = 10;
pub const IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT: usize = 11;
pub const IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT: usize = 13;

const IMAGE_FILE_EXECUTABLE_IMAGE: u16 = 0x0002;
const IMAGE_FILE_DLL: u16 = 0x2000;

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

const RT_STRING: u32 = 6;
const RT_VERSION: u16 = 16;

/// An error of the parser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PeError {
    /// The file is not a PE, or a part of it cannot be read (`PEFormatError`).
    Format(String),
    /// The file has a value that the emulator does not support (`ValueError`).
    Value(String),
    /// The parser cannot continue because of a value that it does not expect.
    Other(String),
}

pub type PeResult<T> = Result<T, PeError>;

impl fmt::Display for PeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Format(text) => f.write_str(&repr_str(text)),
            Self::Value(text) | Self::Other(text) => f.write_str(text),
        }
    }
}

impl std::error::Error for PeError {}

impl From<PeError> for EmuError {
    fn from(error: PeError) -> Self {
        EmuError::Value(error.to_string())
    }
}

fn format_error<T>(text: impl Into<String>) -> PeResult<T> {
    Err(PeError::Format(text.into()))
}

fn other_error<T>(text: impl Into<String>) -> PeResult<T> {
    Err(PeError::Other(text.into()))
}

/// Get the result of an operation, or `None` if it fails with a `PeError::Format`.
fn catch_format<T>(result: PeResult<T>) -> PeResult<Option<T>> {
    match result {
        Ok(value) => Ok(Some(value)),
        Err(PeError::Format(_)) => Ok(None),
        Err(error) => Err(error),
    }
}

/// Get the name of a machine type, for example `IMAGE_FILE_MACHINE_ARM64`.
pub fn get_machine_name(machine: u16) -> Option<&'static str> {
    Some(match machine {
        0x0000 => "IMAGE_FILE_MACHINE_UNKNOWN",
        0x014C => "IMAGE_FILE_MACHINE_I386",
        0x0162 => "IMAGE_FILE_MACHINE_R3000",
        0x0166 => "IMAGE_FILE_MACHINE_R4000",
        0x0168 => "IMAGE_FILE_MACHINE_R10000",
        0x0169 => "IMAGE_FILE_MACHINE_WCEMIPSV2",
        0x0184 => "IMAGE_FILE_MACHINE_ALPHA",
        0x01A2 => "IMAGE_FILE_MACHINE_SH3",
        0x01A3 => "IMAGE_FILE_MACHINE_SH3DSP",
        0x01A4 => "IMAGE_FILE_MACHINE_SH3E",
        0x01A6 => "IMAGE_FILE_MACHINE_SH4",
        0x01A8 => "IMAGE_FILE_MACHINE_SH5",
        0x01C0 => "IMAGE_FILE_MACHINE_ARM",
        0x01C2 => "IMAGE_FILE_MACHINE_THUMB",
        0x01C4 => "IMAGE_FILE_MACHINE_ARMNT",
        0x01D3 => "IMAGE_FILE_MACHINE_AM33",
        0x01F0 => "IMAGE_FILE_MACHINE_POWERPC",
        0x01F1 => "IMAGE_FILE_MACHINE_POWERPCFP",
        0x0200 => "IMAGE_FILE_MACHINE_IA64",
        0x0266 => "IMAGE_FILE_MACHINE_MIPS16",
        0x0284 => "IMAGE_FILE_MACHINE_AXP64",
        0x0366 => "IMAGE_FILE_MACHINE_MIPSFPU",
        0x0466 => "IMAGE_FILE_MACHINE_MIPSFPU16",
        0x0520 => "IMAGE_FILE_MACHINE_TRICORE",
        0x0CEF => "IMAGE_FILE_MACHINE_CEF",
        0x0EBC => "IMAGE_FILE_MACHINE_EBC",
        0x5032 => "IMAGE_FILE_MACHINE_RISCV32",
        0x5064 => "IMAGE_FILE_MACHINE_RISCV64",
        0x5128 => "IMAGE_FILE_MACHINE_RISCV128",
        0x6232 => "IMAGE_FILE_MACHINE_LOONGARCH32",
        0x6264 => "IMAGE_FILE_MACHINE_LOONGARCH64",
        0x8664 => "IMAGE_FILE_MACHINE_AMD64",
        0x9041 => "IMAGE_FILE_MACHINE_M32R",
        0xAA64 => "IMAGE_FILE_MACHINE_ARM64",
        0xC0EE => "IMAGE_FILE_MACHINE_CEE",
        _ => return None,
    })
}

/// Test whether each character of a DLL name is valid in a file name or a path.
pub fn is_valid_dos_filename(name: &[u8]) -> bool {
    name.iter().all(|c| c.is_ascii_alphanumeric() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c))
}

/// Test whether each character of an imported name is valid in a mangled function name.
pub fn is_valid_function_name(name: &[u8]) -> bool {
    name.iter().all(|c| c.is_ascii_alphanumeric() || b"._?@$()<>".contains(c))
}

/// Test an exported name. An export can have more characters than an import.
fn is_valid_export_name(name: &[u8]) -> bool {
    name.iter().all(|c| c.is_ascii_alphanumeric() || b"!\"#$%&'()*+,-./:<>?[\\]^_`{|}~@".contains(c))
}

/// Get the range between two indexes, where a negative index counts from the end.
fn slice_range(start: i128, end: i128, length: usize) -> Range<usize> {
    let clamp = |index: i128| {
        let index = if index < 0 { index + length as i128 } else { index };
        index.clamp(0, length as i128) as usize
    };
    let start = clamp(start);
    start..clamp(end).max(start)
}

fn get_u16(data: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes([data[offset], data[offset + 1]])
}

fn get_u32(data: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes([data[offset], data[offset + 1], data[offset + 2], data[offset + 3]])
}

fn get_uint(data: &[u8]) -> u64 {
    let mut bytes = [0; 8];
    bytes[..data.len()].copy_from_slice(data);
    u64::from_le_bytes(bytes)
}

fn trim_nulls(mut name: &[u8]) -> &[u8] {
    while let [rest @ .., 0] = name {
        name = rest;
    }
    name
}

#[allow(non_snake_case)]
#[derive(Clone, Debug, Default)]
pub struct FileHeader {
    pub Machine: u16,
    pub NumberOfSections: u16,
    pub TimeDateStamp: u32,
    pub SizeOfOptionalHeader: u16,
    pub Characteristics: u16,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[allow(non_snake_case)]
pub struct DataDirectory {
    pub VirtualAddress: u32,
    pub Size: u32,
}

/// The optional header of a PE32 or a PE32+ file.
#[allow(non_snake_case)]
#[derive(Clone, Debug, Default)]
pub struct OptionalHeader {
    pub Magic: u16,
    pub AddressOfEntryPoint: u32,
    pub ImageBase: u64,
    pub SectionAlignment: u32,
    pub FileAlignment: u32,
    pub SizeOfImage: u32,
    pub SizeOfHeaders: u32,
    pub Subsystem: u16,
    pub DllCharacteristics: u16,
    pub SizeOfStackReserve: u64,
    pub SizeOfStackCommit: u64,
    pub NumberOfRvaAndSizes: u32,
    pub DATA_DIRECTORY: Vec<DataDirectory>,
}

const OPTIONAL_HEADER_SIZE: usize = 96;
const OPTIONAL_HEADER64_SIZE: usize = 112;

impl OptionalHeader {
    fn from_bytes(data: &[u8], is_pe_plus: bool) -> Self {
        let (image_base, stack_reserve, stack_commit, rva_count) = if is_pe_plus {
            (get_uint(&data[24..32]), get_uint(&data[72..80]), get_uint(&data[80..88]), get_u32(data, 108))
        } else {
            (get_uint(&data[28..32]), get_uint(&data[72..76]), get_uint(&data[76..80]), get_u32(data, 92))
        };
        Self {
            Magic: get_u16(data, 0),
            AddressOfEntryPoint: get_u32(data, 16),
            ImageBase: image_base,
            SectionAlignment: get_u32(data, 32),
            FileAlignment: get_u32(data, 36),
            SizeOfImage: get_u32(data, 56),
            SizeOfHeaders: get_u32(data, 60),
            Subsystem: get_u16(data, 68),
            DllCharacteristics: get_u16(data, 70),
            SizeOfStackReserve: stack_reserve,
            SizeOfStackCommit: stack_commit,
            NumberOfRvaAndSizes: rva_count,
            DATA_DIRECTORY: Vec::new(),
        }
    }
}

/// A section header.
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct Section {
    pub Name: [u8; 8],
    pub Misc_VirtualSize: u32,
    pub VirtualAddress: u32,
    pub SizeOfRawData: u32,
    pub PointerToRawData: u32,
    pub Characteristics: u32,
    PointerToRawData_adj: u32,
    VirtualAddress_adj: u32,
    /// The address of the next section. The outer `None` means that the parser did not sort the sections yet.
    next_section_virtual_address: Option<Option<u32>>,
    /// The RVAs that `contains_rva` calculated.
    extent: Cell<Option<(u64, u64)>>,
}

impl Section {
    /// Get the range in the file of `length` bytes at an RVA. The default start is the start of the section, and the
    /// default length is the size of the raw data.
    fn get_range(&self, start: Option<u64>, length: Option<i128>, file_size: usize) -> Range<usize> {
        let mut offset = i128::from(self.PointerToRawData_adj);
        if let Some(start) = start {
            offset += i128::from(start) - i128::from(self.VirtualAddress_adj);
        }
        let end = offset + length.unwrap_or(i128::from(self.SizeOfRawData));
        // The raw data ends at the unaligned address, so the alignment of the start adds no bytes at the end.
        let raw_end = i128::from(self.PointerToRawData) + i128::from(self.SizeOfRawData);
        slice_range(offset, end.min(raw_end), file_size)
    }

    fn contains_offset(&self, offset: u64) -> bool {
        let start = u64::from(self.PointerToRawData_adj);
        (start..start + u64::from(self.SizeOfRawData)).contains(&offset)
    }

    fn contains_rva(&self, rva: u64, file_size: usize) -> PeResult<bool> {
        if let Some((start, end)) = self.extent.get() {
            return Ok(start <= rva && rva < end);
        }
        let start = u64::from(self.VirtualAddress_adj);
        // If the raw data goes past the end of the file, the file is truncated or the size is wrong.
        let available = file_size as i64 - i64::from(self.PointerToRawData_adj);
        let mut size = if available < i64::from(self.SizeOfRawData) {
            u64::from(self.Misc_VirtualSize)
        } else {
            u64::from(self.SizeOfRawData.max(self.Misc_VirtualSize))
        };
        let Some(next) = self.next_section_virtual_address else {
            return other_error("'SectionStructure' object has no attribute 'next_section_virtual_address'");
        };
        // A section ends where the next section starts.
        if let Some(next) = next
            && next > self.VirtualAddress
            && start + size > u64::from(next)
        {
            size = u64::from(next) - start;
        }
        self.extent.set(Some((start, start + size)));
        Ok(start <= rva && rva < start + size)
    }
}

/// A symbol of an import descriptor.
#[derive(Clone, Debug)]
pub struct ImportData {
    pub import_by_ordinal: bool,
    pub ordinal: Option<u16>,
    pub name: Option<Vec<u8>>,
    /// The virtual address of the IAT slot.
    pub address: u64,
    /// The RVA of the entry in the import lookup table, or in the IAT if the parser reads the names from the IAT.
    pub thunk_rva: Option<u64>,
    record: Option<usize>,
}

/// An import descriptor and its symbols.
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct ImportDescData {
    pub OriginalFirstThunk: u32,
    pub FirstThunk: u32,
    pub Name: u32,
    pub file_offset: u64,
    pub dll: Vec<u8>,
    pub imports: Vec<ImportData>,
}

/// A delay import descriptor and its symbols. The fields are RVAs, also if the file has virtual addresses.
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct DelayImportDescData {
    pub szName: u32,
    pub pIAT: u32,
    pub pINT: u32,
    pub dll: Vec<u8>,
    pub imports: Vec<ImportData>,
}

#[derive(Clone, Debug)]
pub struct ExportData {
    pub ordinal: u64,
    pub address: Option<u32>,
    pub name: Option<Vec<u8>>,
}

#[derive(Clone, Debug)]
pub struct ExportDirData {
    pub symbols: Vec<ExportData>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RelocationData {
    pub rva: u64,
    pub r#type: u8,
}

#[derive(Clone, Debug, Default)]
pub struct ResourceDirData {
    pub entries: Vec<ResourceDirEntryData>,
}

/// An entry of a resource directory. It has a directory or data.
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct ResourceDirEntryData {
    /// The low 16 bits of the name field.
    pub Id: u16,
    pub name: Option<String>,
    pub id: Option<u32>,
    pub directory: Option<ResourceDirData>,
    pub data: Option<ResourceDataEntryData>,
}

#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct ResourceDataEntryData {
    pub OffsetToData: u32,
    pub Size: u32,
    pub file_offset: u64,
}

/// The fields of a structure: the size in bytes and the name of each field.
type Format = &'static [(usize, &'static str)];

/// A structure with fields that `relocate_image` changes.
#[derive(Clone, Debug)]
struct Structure {
    /// The name, the size and the value of each field.
    fields: IndexMap<&'static str, (usize, i128)>,
    record: Option<usize>,
}

impl Structure {
    fn get(&self, name: &str) -> PeResult<i128> {
        match self.fields.get(name) {
            Some((_, value)) => Ok(*value),
            None => other_error(format!("'Structure' object has no attribute '{name}'")),
        }
    }
}

/// The place of a structure in the file. `write` puts the structures back in the file.
#[derive(Clone, Debug)]
struct Record {
    offset: u64,
    size: usize,
    /// The bytes of the structure, if they are not the bytes of the file.
    bytes: Option<Box<[u8]>>,
}

/// What `write` does with the structures of the file.
#[derive(Clone, Debug, Default)]
struct Records {
    /// Only a file with an image base of 0 is written, so the parser does not keep the records of other files.
    enabled: bool,
    records: Vec<Record>,
    /// The fields that changed: the index of the record, the offset and the size of the field, and the value.
    changes: HashMap<usize, Vec<(usize, usize, i128)>>,
    /// The records of unwind information that the parser could not read completely.
    incomplete: HashSet<usize>,
    /// The strings of the version resource, as offsets in the file and values.
    strings: Vec<(u64, Vec<u8>)>,
}

impl Records {
    fn add(&mut self, offset: u64, size: usize) -> Option<usize> {
        self.enabled.then(|| {
            self.records.push(Record { offset, size, bytes: None });
            self.records.len() - 1
        })
    }

    fn change(&mut self, record: Option<usize>, offset: usize, size: usize, value: i128) {
        if let Some(record) = record {
            self.changes.entry(record).or_default().push((offset, size, value));
        }
    }
}

/// A PE file.
#[allow(non_snake_case)]
#[derive(Clone, Debug, Default)]
pub struct Pe {
    pub data: Vec<u8>,
    pub PE_TYPE: Option<u16>,
    pub FILE_HEADER: FileHeader,
    pub OPTIONAL_HEADER: OptionalHeader,
    /// The sections, sorted by their virtual address.
    pub sections: Vec<Section>,
    pub DIRECTORY_ENTRY_IMPORT: Option<Vec<ImportDescData>>,
    pub DIRECTORY_ENTRY_EXPORT: Option<ExportDirData>,
    pub DIRECTORY_ENTRY_RESOURCE: Option<ResourceDirData>,
    /// The entries of each block of the base relocation table.
    pub DIRECTORY_ENTRY_BASERELOC: Option<Vec<Vec<RelocationData>>>,
    pub DIRECTORY_ENTRY_DELAY_IMPORT: Option<Vec<DelayImportDescData>>,
    DIRECTORY_ENTRY_TLS: Option<Structure>,
    DIRECTORY_ENTRY_LOAD_CONFIG: Option<Structure>,
    /// Whether `is_driver` also uses the rules of `is_speakeasy_driver`.
    uses_driver_rules: bool,
    /// The number of bytes from the start of the file to the first section.
    header_size: Option<usize>,
    /// The bytes of the file before `relocate_image`.
    original_data: Option<Vec<u8>>,
    last_used_section: Cell<Option<usize>>,
    total_resource_entries_count: u64,
    total_import_symbols: u64,
    records: Records,
}

impl Pe {
    /// Parse a file. With `fast_load`, parse only the headers and the section table.
    pub fn new(data: Vec<u8>, fast_load: bool) -> PeResult<Self> {
        let mut pe = Self::default();
        pe.parse(data, fast_load)?;
        Ok(pe)
    }

    /// Parse all of a file, and test drivers with the rules of `PeParser::is_driver`.
    pub(crate) fn new_with_driver_rules(data: Vec<u8>) -> PeResult<Self> {
        let mut pe = Self { uses_driver_rules: true, ..Self::default() };
        pe.parse(data, false)?;
        Ok(pe)
    }

    /// Parse the file again after a change. The directories that the new data does not have keep their old value.
    pub(crate) fn parse(&mut self, data: Vec<u8>, fast_load: bool) -> PeResult<()> {
        self.data = data;
        self.PE_TYPE = None;
        self.sections.clear();
        self.last_used_section.set(None);
        self.original_data = None;
        self.records = Records { enabled: true, ..Records::default() };
        self.total_resource_entries_count = 0;
        self.total_import_symbols = 0;

        if self.data.len() < 64 {
            return format_error("Unable to read the DOS Header, possibly a truncated file.");
        }
        self.records.add(0, 64);
        match get_u16(&self.data, 0) {
            0x4D5A => return format_error("Probably a ZM Executable (not a PE file)."),
            0x5A4D => {}
            _ => return format_error("DOS Header magic not found."),
        }
        let nt_headers_offset = get_u32(&self.data, 0x3C) as usize;
        if nt_headers_offset > self.data.len() {
            return format_error("Invalid e_lfanew value, probably not a PE file");
        }

        let signature =
            self.data.get(nt_headers_offset..nt_headers_offset + 4).map_or(0, |data| get_u32(data, 0));
        self.records.add(nt_headers_offset as u64, 4);
        match (signature, signature as u16) {
            (0, _) => return format_error("NT Headers not found."),
            (_, 0x454E) => return format_error("Invalid NT Headers signature. Probably a NE file"),
            (_, 0x454C) => return format_error("Invalid NT Headers signature. Probably a LE file"),
            (_, 0x584C) => return format_error("Invalid NT Headers signature. Probably a LX file"),
            (_, 0x5A56) => return format_error("Invalid NT Headers signature. Probably a TE file"),
            (0x4550, _) => {}
            _ => return format_error("Invalid NT Headers signature."),
        }

        let file_header_offset = nt_headers_offset + 4;
        let Some(header) = self.data.get(file_header_offset..file_header_offset + 20) else {
            return format_error("File Header missing");
        };
        self.FILE_HEADER = FileHeader {
            Machine: get_u16(header, 0),
            NumberOfSections: get_u16(header, 2),
            TimeDateStamp: get_u32(header, 4),
            SizeOfOptionalHeader: get_u16(header, 16),
            Characteristics: get_u16(header, 18),
        };
        self.records.add(file_header_offset as u64, 20);

        let optional_header_offset = file_header_offset + 20;
        let sections_offset = optional_header_offset + usize::from(self.FILE_HEADER.SizeOfOptionalHeader);
        let optional_header_size = self.parse_optional_header(optional_header_offset)?;
        self.parse_data_directory_table(optional_header_offset, optional_header_size);
        self.records.enabled = self.OPTIONAL_HEADER.ImageBase == 0;

        let sections_end = self.parse_sections(sections_offset)?;
        let lowest_section_offset = self
            .sections
            .iter()
            .filter(|section| section.PointerToRawData > 0)
            .map(|section| self.adjust_PointerToRawData(section.PointerToRawData) as usize)
            .min()
            .unwrap_or(0);
        let header_size = if lowest_section_offset == 0 || lowest_section_offset < sections_end {
            sections_end
        } else {
            lowest_section_offset
        };
        self.header_size = Some(header_size.min(self.data.len()));

        self.get_section_by_rva(self.OPTIONAL_HEADER.AddressOfEntryPoint.into())?;
        if !fast_load {
            self.parse_data_directories(None)?;
            self.parse_rich_header(optional_header_offset)?;
        }
        Ok(())
    }

    /// Parse the optional header, and return its size without the data directories. Windows loads a file that ends
    /// after the `Subsystem` field, so the missing bytes of a truncated header are zeros.
    fn parse_optional_header(&mut self, offset: usize) -> PeResult<usize> {
        let read = |this: &mut Self, size: usize, minimum: usize| {
            let data = &this.data[slice_range(offset as i128, (offset + 0x200) as i128, this.data.len())];
            let mut header = data.to_vec();
            if header.len() < size {
                if header.len() < minimum {
                    return None;
                }
                header.resize(header.len() + 128, 0);
            }
            header.truncate(size);
            this.records.records.push(Record {
                offset: offset as u64,
                size,
                bytes: Some(header.clone().into()),
            });
            Some(header)
        };
        let missing = || PeError::Format("No Optional Header found, invalid PE32 or PE32+ file.".to_owned());

        let mut header = read(self, OPTIONAL_HEADER_SIZE, 69).ok_or_else(missing)?;
        let magic = get_u16(&header, 0);
        let is_pe_plus = magic == OPTIONAL_HEADER_MAGIC_PE_PLUS;
        if is_pe_plus {
            header = read(self, OPTIONAL_HEADER64_SIZE, 69 + 4).ok_or_else(missing)?;
        }
        if is_pe_plus || magic == OPTIONAL_HEADER_MAGIC_PE {
            self.PE_TYPE = Some(magic);
        }
        self.OPTIONAL_HEADER = OptionalHeader::from_bytes(&header, is_pe_plus);
        Ok(header.len())
    }

    fn parse_data_directory_table(&mut self, optional_header_offset: usize, optional_header_size: usize) {
        let start = optional_header_offset + optional_header_size;
        let count = (self.OPTIONAL_HEADER.NumberOfRvaAndSizes & 0x7FFF_FFFF).min(16) as usize;
        for index in 0..count {
            let offset = start + 8 * index;
            if offset == self.data.len() {
                break;
            }
            let mut entry = [0; 8];
            let data = &self.data[offset.min(self.data.len())..(offset + 8).min(self.data.len())];
            entry[..data.len()].copy_from_slice(data);
            self.records.records.push(Record { offset: offset as u64, size: 8, bytes: Some(entry.into()) });
            self.OPTIONAL_HEADER
                .DATA_DIRECTORY
                .push(DataDirectory { VirtualAddress: get_u32(&entry, 0), Size: get_u32(&entry, 4) });
        }
    }

    /// Check the Rich header. Its values are not used.
    fn parse_rich_header(&self, optional_header_offset: usize) -> PeResult<()> {
        const DANS: u32 = 0x536E_6144;
        const RICH: u32 = 0x6863_6952;
        let end = optional_header_offset.min(self.data.len());
        let Some(area) = self.data.get(0x80..end) else { return Ok(()) };
        let Some(index) = area.windows(4).position(|window| window == b"Rich") else { return Ok(()) };
        let data: Vec<u32> = self.data[0x80..(0x80 + index + 8).min(self.data.len())]
            .chunks_exact(4)
            .map(|chunk| get_u32(chunk, 0))
            .collect();
        let Some(position) = data.iter().position(|value| *value == RICH) else { return Ok(()) };
        let get = |index: usize| match data.get(index) {
            Some(value) => Ok(*value),
            None => other_error("list index out of range"),
        };
        let checksum = get(position + 1)?;
        if get(0)? ^ checksum == DANS && get(1)? == checksum && get(2)? == checksum {
            get(3)?;
        }
        Ok(())
    }

    /// Get the offset of the raw data of a section. Windows ignores the low 9 bits.
    #[allow(non_snake_case)]
    pub fn adjust_PointerToRawData(&self, value: u32) -> u32 {
        value & !0x1FF
    }

    /// Align the virtual address of a section. If the section alignment is less than a page, the file alignment applies.
    #[allow(non_snake_case)]
    pub fn adjust_SectionAlignment(&self, value: u32) -> u32 {
        let header = &self.OPTIONAL_HEADER;
        let alignment =
            if header.SectionAlignment < 0x1000 { header.FileAlignment } else { header.SectionAlignment };
        if alignment == 0 { value } else { value / alignment * alignment }
    }

    /// Parse the section table, and return the offset of its end.
    fn parse_sections(&mut self, offset: usize) -> PeResult<usize> {
        const HEADER_SIZE: usize = 40;
        for index in 0..self.FILE_HEADER.NumberOfSections.min(MAX_SECTIONS) {
            let start = offset + HEADER_SIZE * usize::from(index);
            let data = &self.data[start.min(self.data.len())..(start + HEADER_SIZE).min(self.data.len())];
            if data.is_empty() {
                break;
            }
            if data.len() == HEADER_SIZE && data.iter().all(|byte| *byte == 0) {
                break;
            }
            if data.len() < HEADER_SIZE {
                return format_error("Data length less than expected header length.");
            }
            let raw_data = get_u32(data, 20);
            let virtual_address = get_u32(data, 12);
            let mut section = Section {
                Name: data[..8].try_into().expect("the name has 8 bytes"),
                Misc_VirtualSize: get_u32(data, 8),
                VirtualAddress: virtual_address,
                SizeOfRawData: get_u32(data, 16),
                PointerToRawData: raw_data,
                Characteristics: get_u32(data, 36),
                PointerToRawData_adj: self.adjust_PointerToRawData(raw_data),
                VirtualAddress_adj: self.adjust_SectionAlignment(virtual_address),
                next_section_virtual_address: None,
                extent: Cell::new(None),
            };
            self.records.add(start as u64, HEADER_SIZE);

            let file_size = self.data.len() as u64;
            let file_alignment = self.OPTIONAL_HEADER.FileAlignment;
            let errors = [
                u64::from(section.SizeOfRawData) + u64::from(raw_data) > file_size,
                u64::from(section.PointerToRawData_adj) > file_size,
                section.Misc_VirtualSize > 0x1000_0000,
                section.VirtualAddress_adj > 0x1000_0000,
                file_alignment != 0 && !raw_data.is_multiple_of(file_alignment),
            ];
            if errors.iter().filter(|error| **error).count() >= 3 {
                break;
            }

            // `is_driver` parses the import directory. This fails if the parser does not have all sections yet.
            let writable_code = IMAGE_SCN_MEM_WRITE | IMAGE_SCN_MEM_EXECUTE;
            if section.Characteristics & writable_code == writable_code
                && trim_nulls(&section.Name) == b"PAGE"
            {
                self.is_driver_in_parse()?;
            }
            // Windows reads the raw data at the virtual address if the two are equal and the alignment is small.
            if self.OPTIONAL_HEADER.SectionAlignment < 0x1000 && raw_data == virtual_address {
                section.PointerToRawData_adj = virtual_address;
            }
            self.sections.push(section);
        }

        self.sections.sort_by_key(|section| section.VirtualAddress);
        let mut next = None;
        for section in self.sections.iter_mut().rev() {
            section.next_section_virtual_address = Some(next);
            next = Some(section.VirtualAddress);
        }
        if self.sections.is_empty() {
            return Ok(offset);
        }
        Ok(offset + HEADER_SIZE * usize::from(self.FILE_HEADER.NumberOfSections))
    }

    /// Test for a driver before the parser has the sections and the entry point.
    fn is_driver_in_parse(&mut self) -> PeResult<()> {
        if self.is_driver()? || !self.uses_driver_rules || self.is_speakeasy_driver() {
            return Ok(());
        }
        if self.OPTIONAL_HEADER.Subsystem == IMAGE_SUBSYSTEM_NATIVE {
            return other_error("'_PeParser' object has no attribute 'ep'");
        }
        Ok(())
    }

    /// Parse the data directories with the given indexes, or all of them.
    pub fn parse_data_directories(&mut self, directories: Option<&[usize]>) -> PeResult<()> {
        const ORDER: [usize; 10] = [
            IMAGE_DIRECTORY_ENTRY_IMPORT,
            IMAGE_DIRECTORY_ENTRY_EXPORT,
            IMAGE_DIRECTORY_ENTRY_RESOURCE,
            IMAGE_DIRECTORY_ENTRY_DEBUG,
            IMAGE_DIRECTORY_ENTRY_BASERELOC,
            IMAGE_DIRECTORY_ENTRY_TLS,
            IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG,
            IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT,
            IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT,
            IMAGE_DIRECTORY_ENTRY_EXCEPTION,
        ];
        for index in ORDER {
            // The first directory that the header does not have ends the parse.
            let Some(directory) = self.OPTIONAL_HEADER.DATA_DIRECTORY.get(index) else { break };
            let (rva, size) = (u64::from(directory.VirtualAddress), u64::from(directory.Size));
            if directories.is_some_and(|directories| !directories.contains(&index)) || rva == 0 {
                continue;
            }
            match self.parse_data_directory(index, rva, size) {
                Ok(()) | Err(PeError::Format(_)) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn parse_data_directory(&mut self, index: usize, rva: u64, size: u64) -> PeResult<()> {
        match index {
            IMAGE_DIRECTORY_ENTRY_IMPORT => {
                let imports = self.parse_import_directory(rva, false)?;
                if !imports.is_empty() {
                    self.DIRECTORY_ENTRY_IMPORT = Some(imports);
                }
            }
            IMAGE_DIRECTORY_ENTRY_EXPORT => {
                if let Some(exports) = self.parse_export_directory(rva, size)? {
                    self.DIRECTORY_ENTRY_EXPORT = Some(exports);
                }
            }
            IMAGE_DIRECTORY_ENTRY_RESOURCE => {
                if let Some(resources) = self.parse_resources_directory(rva, rva, 0, &[rva])? {
                    self.DIRECTORY_ENTRY_RESOURCE = Some(resources);
                }
            }
            IMAGE_DIRECTORY_ENTRY_DEBUG => self.parse_debug_directory(rva, size)?,
            IMAGE_DIRECTORY_ENTRY_BASERELOC => {
                let relocations = self.parse_image_base_relocation_list(rva, size, None)?;
                if !relocations.is_empty() {
                    self.DIRECTORY_ENTRY_BASERELOC = Some(relocations);
                }
            }
            IMAGE_DIRECTORY_ENTRY_TLS => {
                if let Some(tls) = self.parse_directory_tls(rva)? {
                    self.DIRECTORY_ENTRY_TLS = Some(tls);
                }
            }
            IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG => {
                if let Some(load_config) = self.parse_directory_load_config(rva)? {
                    self.DIRECTORY_ENTRY_LOAD_CONFIG = Some(load_config);
                }
            }
            IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT => {
                let imports = self.parse_delay_import_directory(rva)?;
                if !imports.is_empty() {
                    self.DIRECTORY_ENTRY_DELAY_IMPORT = Some(imports);
                }
            }
            IMAGE_DIRECTORY_ENTRY_BOUND_IMPORT => self.parse_directory_bound_imports(rva)?,
            IMAGE_DIRECTORY_ENTRY_EXCEPTION => self.parse_exceptions_directory(rva, size)?,
            _ => unreachable!("the parser has no function for data directory {index}"),
        }
        Ok(())
    }

    // Access to the data.

    /// Get the section that contains an RVA.
    pub fn get_section_by_rva(&self, rva: u64) -> PeResult<Option<&Section>> {
        let file_size = self.data.len();
        // Sections can overlap, and the section of the last lookup comes first.
        if let Some(section) = self.last_used_section.get().and_then(|index| self.sections.get(index))
            && section.contains_rva(rva, file_size)?
        {
            return Ok(Some(section));
        }
        for (index, section) in self.sections.iter().enumerate() {
            if section.contains_rva(rva, file_size)? {
                self.last_used_section.set(Some(index));
                return Ok(Some(section));
            }
        }
        Ok(None)
    }

    fn get_section_by_offset(&self, offset: u64) -> Option<&Section> {
        self.sections.iter().find(|section| section.contains_offset(offset))
    }

    /// Get the range in the file of the bytes at an RVA. The range can be shorter than `length`.
    fn get_data_range(&self, rva: u64, length: Option<i128>) -> PeResult<Range<usize>> {
        if let Some(section) = self.get_section_by_rva(rva)? {
            return Ok(section.get_range(Some(rva), length, self.data.len()));
        }
        let Some(header_size) = self.header_size else {
            let class = if self.uses_driver_rules { "_PeParser" } else { "PE" };
            return other_error(format!("'{class}' object has no attribute 'header'"));
        };
        let start = i128::from(rva);
        let size = if start < header_size as i128 { header_size } else { self.data.len() };
        if start >= size as i128 {
            return format_error("data at RVA can't be fetched. Corrupt header?");
        }
        Ok(slice_range(start, length.map_or(size as i128, |length| start + length), size))
    }

    /// Get up to `length` bytes at an RVA.
    pub fn get_data(&self, rva: u64, length: u64) -> PeResult<&[u8]> {
        Ok(&self.data[self.get_data_range(rva, Some(length.into()))?])
    }

    /// Get the raw data of a section. The file can end before the raw data does.
    pub fn get_section_data(&self, section: &Section) -> &[u8] {
        &self.data[section.get_range(None, None, self.data.len())]
    }

    /// Get the RVA of an offset in the file.
    pub fn get_rva_from_offset(&self, offset: u64) -> Option<u64> {
        if let Some(section) = self.get_section_by_offset(offset) {
            return Some(
                offset - u64::from(section.PointerToRawData_adj) + u64::from(section.VirtualAddress_adj),
            );
        }
        // An offset before the first section is in the headers, where the RVA is equal to the offset.
        let lowest = self.sections.iter().map(|section| u64::from(section.VirtualAddress_adj)).min();
        lowest.is_none_or(|lowest| offset < lowest).then_some(offset)
    }

    /// Get the offset in the file of an RVA.
    pub fn get_offset_from_rva(&self, rva: u64) -> PeResult<u64> {
        if let Some(section) = self.get_section_by_rva(rva)? {
            return Ok(rva - u64::from(section.VirtualAddress_adj) + u64::from(section.PointerToRawData_adj));
        }
        if rva < self.data.len() as u64 {
            return Ok(rva);
        }
        format_error(format!("data at RVA 0x{rva:x} can't be fetched"))
    }

    /// Get the bytes at an RVA up to the first NUL byte.
    fn get_string_at_rva(&self, rva: u64, max_length: u64) -> PeResult<&[u8]> {
        let range = match self.get_section_by_rva(rva)? {
            Some(section) => section.get_range(Some(rva), Some(max_length.into()), self.data.len()),
            None => slice_range(rva.into(), i128::from(rva) + i128::from(max_length), self.data.len()),
        };
        let data = &self.data[range];
        Ok(data.split(|byte| *byte == 0).next().unwrap_or_default())
    }

    /// Get the UTF-16 code units at an RVA, up to the first NUL character.
    fn get_string_u_at_rva(&self, rva: u64, max_length: i64) -> PeResult<Vec<u16>> {
        if max_length == 0 {
            return Ok(Vec::new());
        }
        self.get_data_range(rva, Some(2))?;
        let max_length = i128::from(max_length) * 2;
        let mut requested = max_length.min(256);
        let mut data = self.data[self.get_data_range(rva, Some(requested))?].to_vec();
        let mut start = 0;
        let length = loop {
            let found =
                data.get(start..).and_then(|data| data.windows(2).position(|window| window == [0, 0]));
            match found.map(|position| start + position) {
                None => {
                    let size = data.len() as i128;
                    if size < requested || size == max_length {
                        break data.len() / 2;
                    }
                    let rest = self.get_data_range(rva + data.len() as u64, Some(max_length - size))?;
                    data.extend_from_slice(&self.data[rest]);
                    start = requested as usize;
                    requested = max_length;
                }
                Some(position) if position % 2 == 0 => break position / 2,
                Some(position) => start = position + 1,
            }
        };
        Ok(data.chunks_exact(2).take(length).map(|unit| get_u16(unit, 0)).collect())
    }

    /// Get the `N` bytes of a structure at an RVA, or `None` if the file ends before.
    fn unpack_at_rva<const N: usize>(&mut self, rva: u64) -> PeResult<Option<([u8; N], Option<usize>)>> {
        let range = self.get_data_range(rva, Some(N as i128))?;
        let offset = self.get_offset_from_rva(rva)?;
        Ok(self.unpack(range, offset))
    }

    /// Get the `N` bytes of a structure from a range in the file, and the record of the structure.
    fn unpack<const N: usize>(
        &mut self,
        range: Range<usize>,
        offset: u64,
    ) -> Option<([u8; N], Option<usize>)> {
        let bytes = self.data[range].first_chunk::<N>().copied()?;
        Some((bytes, self.records.add(offset, N)))
    }

    fn unpack_at_offset<const N: usize>(&mut self, offset: u64) -> Option<([u8; N], Option<usize>)> {
        let range = slice_range(offset.into(), i128::from(offset) + N as i128, self.data.len());
        self.unpack(range, offset)
    }

    fn unpack_format(&mut self, rva: u64, format: &[(usize, &'static str)]) -> PeResult<Option<Structure>> {
        let size: usize = format.iter().map(|(size, _)| size).sum();
        let range = self.get_data_range(rva, Some(size as i128))?;
        let offset = self.get_offset_from_rva(rva)?;
        if range.len() < size {
            return Ok(None);
        }
        let mut position = range.start;
        let mut fields = IndexMap::new();
        for (size, name) in format {
            fields.insert(*name, (*size, i128::from(get_uint(&self.data[position..position + size]))));
            position += size;
        }
        Ok(Some(Structure { fields, record: self.records.add(offset, size) }))
    }

    // The data directories.

    /// Parse the import directory. With `dllnames_only`, the descriptors have no symbols.
    pub fn parse_import_directory(
        &mut self,
        mut rva: u64,
        dllnames_only: bool,
    ) -> PeResult<Vec<ImportDescData>> {
        let mut descriptors = Vec::new();
        let mut error_count = 0;
        while let Some(range) = catch_format(self.get_data_range(rva, Some(20)))? {
            let file_offset = self.get_offset_from_rva(rva)?;
            let Some((data, _)) = self.unpack::<20>(range, file_offset) else { break };
            if data == [0; 20] {
                break;
            }
            rva += 20;
            let original_first_thunk = get_u32(&data, 0);
            let first_thunk = get_u32(&data, 16);
            let max_length = self.get_max_table_length(rva, file_offset, original_first_thunk, first_thunk);

            let mut imports = Vec::new();
            if !dllnames_only {
                let table =
                    self.parse_imports(original_first_thunk.into(), first_thunk.into(), max_length, false);
                imports = catch_format(table)?.unwrap_or_default();
                if error_count > 5 {
                    break;
                }
                if imports.is_empty() {
                    error_count += 1;
                    continue;
                }
            }
            if let Some(dll) = self.get_dll_name(get_u32(&data, 12))? {
                descriptors.push(ImportDescData {
                    OriginalFirstThunk: original_first_thunk,
                    FirstThunk: first_thunk,
                    Name: get_u32(&data, 12),
                    file_offset,
                    dll,
                    imports,
                });
            }
        }
        Ok(descriptors)
    }

    /// Get the maximum length of a thunk table. A table before its descriptor ends at the descriptor.
    fn get_max_table_length(&self, rva: u64, file_offset: u64, names: u32, addresses: u32) -> i64 {
        let distance = (rva as i64 - i64::from(names)).max(rva as i64 - i64::from(addresses));
        if distance > 0 { distance } else { self.data.len() as i64 - file_offset as i64 }
    }

    fn get_dll_name(&self, rva: u32) -> PeResult<Option<Vec<u8>>> {
        let name = self.get_string_at_rva(rva.into(), MAX_DLL_LENGTH)?;
        let name = if is_valid_dos_filename(name) { name } else { b"*invalid*" };
        Ok((!name.is_empty()).then(|| name.to_vec()))
    }

    fn parse_imports(
        &mut self,
        original_first_thunk: u64,
        first_thunk: u64,
        max_length: i64,
        contains_addresses: bool,
    ) -> PeResult<Vec<ImportData>> {
        let mut table = self.get_import_table(original_first_thunk, max_length, contains_addresses)?;
        let addresses = self.get_import_table(first_thunk, max_length, contains_addresses)?;
        if table.is_empty() {
            table = addresses;
        }

        let is_pe_plus = self.PE_TYPE == Some(OPTIONAL_HEADER_MAGIC_PE_PLUS);
        let (width, ordinal_flag) = if is_pe_plus { (8, 1 << 63) } else { (4, 1 << 31) };
        let mut imports = Vec::new();
        let mut invalid_count = 0;
        for (index, thunk) in table.iter().enumerate() {
            let value = thunk.address_of_data;
            if value == 0 {
                return format_error("Invalid entries, aborting parsing.");
            }
            let import_by_ordinal = value & ordinal_flag != 0;
            let mut name = None;
            if !import_by_ordinal {
                name = self.read_import_name(value & (ordinal_flag - 1), value)?;
                if name.is_none() {
                    return format_error("Invalid entries, aborting parsing.");
                }
            }
            let thunk_rva = self.get_rva_from_offset(thunk.file_offset);
            if name.as_ref().is_some_and(|name| !is_valid_function_name(name)) {
                if invalid_count > 1000 && invalid_count == index {
                    return format_error("Too many invalid names, aborting parsing.");
                }
                invalid_count += 1;
                continue;
            }
            let ordinal = import_by_ordinal.then_some(value as u16);
            if ordinal.is_some_and(|ordinal| ordinal != 0)
                || name.as_ref().is_some_and(|name| !name.is_empty())
            {
                let address = first_thunk.wrapping_add(self.OPTIONAL_HEADER.ImageBase) + index as u64 * width;
                imports.push(ImportData {
                    import_by_ordinal,
                    ordinal,
                    name,
                    address,
                    thunk_rva,
                    record: thunk.record,
                });
            }
        }
        Ok(imports)
    }

    /// Read the name of an import. Return `None` if the hint before the name cannot be read.
    fn read_import_name(&self, hint_rva: u64, value: u64) -> PeResult<Option<Vec<u8>>> {
        if catch_format(self.get_data_range(hint_rva, Some(2)))?.is_none() {
            return Ok(None);
        }
        Ok(Some(self.get_string_at_rva(value + 2, MAX_IMPORT_NAME_LENGTH)?.to_vec()))
    }

    /// Read a thunk table. Return an empty table if its entries are not those of a table of names and ordinals.
    fn get_import_table(
        &mut self,
        mut rva: u64,
        max_length: i64,
        contains_addresses: bool,
    ) -> PeResult<Vec<Thunk>> {
        const MAX_ADDRESS_SPREAD: u64 = 128 << 20;
        const MAX_REPEATED_ADDRESSES: u32 = 15;
        let is_pe_plus = self.PE_TYPE == Some(OPTIONAL_HEADER_MAGIC_PE_PLUS);
        let (width, ordinal_flag) = if is_pe_plus { (8, 1 << 63) } else { (4, 1 << 31) };
        let mut table = Vec::new();
        let mut repeated_address = 0;
        let mut addresses_64 = AddressSet::default();
        let mut addresses_32 = AddressSet::default();
        let start_rva = rva;
        while rva != 0 {
            if rva as i64 >= start_rva as i64 + max_length || self.total_import_symbols > MAX_IMPORT_SYMBOLS {
                break;
            }
            self.total_import_symbols += 1;
            if repeated_address >= MAX_REPEATED_ADDRESSES
                || addresses_32.diff() > MAX_ADDRESS_SPREAD
                || addresses_64.diff() > MAX_ADDRESS_SPREAD
            {
                return Ok(Vec::new());
            }
            let Some(range) = catch_format(self.get_data_range(rva, Some(width as i128)))? else {
                return Ok(Vec::new());
            };
            if range.len() != width {
                return Ok(Vec::new());
            }
            let value = get_uint(&self.data[range]);
            let file_offset = self.get_offset_from_rva(rva)?;
            let record = self.records.add(file_offset, width);
            let address_of_data = if contains_addresses { self.normalize_import_va(value) } else { value };

            // A name in the part of the table before this entry is not valid.
            if start_rva <= address_of_data && address_of_data <= rva {
                break;
            }
            if address_of_data & ordinal_flag != 0 {
                if address_of_data & 0x7FFF_FFFF > 0xFFFF {
                    return Ok(Vec::new());
                }
            } else if address_of_data != 0 {
                let addresses =
                    if address_of_data >> 32 != 0 { &mut addresses_64 } else { &mut addresses_32 };
                if !addresses.add(address_of_data) {
                    repeated_address += 1;
                }
            }
            if value == 0 {
                break;
            }
            rva += width as u64;
            table.push(Thunk { address_of_data, file_offset, record });
        }
        Ok(table)
    }

    /// Get the RVA of a virtual address in the image. Return an address outside the image unchanged.
    fn normalize_import_va(&self, address: u64) -> u64 {
        match address.checked_sub(self.OPTIONAL_HEADER.ImageBase) {
            Some(rva) if rva < u64::from(self.OPTIONAL_HEADER.SizeOfImage) => rva,
            _ => address,
        }
    }

    fn parse_delay_import_directory(&mut self, mut rva: u64) -> PeResult<Vec<DelayImportDescData>> {
        let mut descriptors = Vec::new();
        let mut error_count = 0;
        while let Some(range) = catch_format(self.get_data_range(rva, Some(32)))? {
            let file_offset = self.get_offset_from_rva(rva)?;
            let Some((data, record)) = self.unpack::<32>(range, file_offset) else { break };
            if data == [0; 32] {
                break;
            }
            let [attributes, mut name, _, mut addresses, mut names, bound, unload, _] =
                std::array::from_fn(|index| get_u32(&data, index * 4));
            // Old linkers write virtual addresses.
            let contains_addresses = attributes == 0 && self.FILE_HEADER.Machine == IMAGE_FILE_MACHINE_I386;
            if contains_addresses {
                let normalize = |address: u32| self.normalize_import_va(address.into()) as u32;
                let [new_name, new_addresses, new_names, new_bound, new_unload] =
                    [name, addresses, names, bound, unload].map(normalize);
                // `pefile` writes the address of the unload table also in the field of the module handle.
                let values =
                    [new_name, normalize(new_unload), new_addresses, new_names, new_bound, new_unload];
                (name, addresses, names) = (new_name, new_addresses, new_names);
                for (index, value) in values.into_iter().enumerate() {
                    self.records.change(record, 4 + 4 * index, 4, value.into());
                }
            }
            rva += 32;
            let max_length = self.get_max_table_length(rva, file_offset, names, addresses);
            let table = self.parse_imports(names.into(), addresses.into(), max_length, contains_addresses);
            let imports = catch_format(table)?.unwrap_or_default();
            if error_count > 5 {
                break;
            }
            if imports.is_empty() {
                error_count += 1;
                continue;
            }
            if self.total_import_symbols > MAX_IMPORT_SYMBOLS {
                break;
            }
            if let Some(dll) = self.get_dll_name(name)? {
                descriptors.push(DelayImportDescData {
                    szName: name,
                    pIAT: addresses,
                    pINT: names,
                    dll,
                    imports,
                });
            }
        }
        Ok(descriptors)
    }

    fn parse_export_directory(&mut self, rva: u64, size: u64) -> PeResult<Option<ExportDirData>> {
        let Some(directory) = catch_format(self.unpack_at_rva::<40>(rva))? else { return Ok(None) };
        let Some((directory, _)) = directory else { return Ok(None) };
        let [base, function_count, name_count, functions_rva, names_rva, ordinals_rva] =
            std::array::from_fn(|index| get_u32(&directory, 16 + index * 4));

        let read_table = |rva: u32, count: u32| {
            let available = self.data.len() as i128 - i128::from(self.get_offset_from_rva(rva.into())?);
            self.get_data_range(rva.into(), Some(available.min(i128::from(count) * 4)))
        };
        let Some(names) = catch_format(read_table(names_rva, name_count))? else { return Ok(None) };
        let Some(ordinals) = catch_format(read_table(ordinals_rva, name_count))? else { return Ok(None) };
        let Some(functions) = catch_format(read_table(functions_rva, function_count))? else {
            return Ok(None);
        };
        let (names, ordinals, functions) = (&self.data[names], &self.data[ordinals], &self.data[functions]);
        let get_dword =
            |table: &[u8], index: usize| table.get(index * 4..index * 4 + 4).map(|data| get_u32(data, 0));

        // The number of entries between the start of a table and the end of the raw data of its section.
        let get_limit = |rva: u32, count: u32| -> PeResult<usize> {
            let available = match self.get_section_by_rva(rva.into())? {
                Some(section) => {
                    let raw_size = section.get_range(None, None, self.data.len()).len() as i64;
                    i64::from(section.VirtualAddress) + raw_size - i64::from(rva)
                }
                None => self.data.len() as i64,
            };
            Ok((available / 4).clamp(0, count.into()) as usize)
        };
        let in_directory = |address: u32| (rva..rva + size).contains(&address.into());

        let mut exports = Vec::new();
        let mut failures_left = 10;
        let mut symbol_counts: HashMap<(&[u8], u32), u32> = HashMap::new();
        for index in 0..get_limit(names_rva, name_count)? {
            let ordinal = ordinals.get(index * 2..index * 2 + 2).map(|data| usize::from(get_u16(data, 0)));
            let Some(ordinal) = ordinal.filter(|ordinal| ordinal * 4 < functions.len()) else {
                return Ok(None);
            };
            let Some(address) = get_dword(functions, ordinal).filter(|address| *address != 0) else {
                continue;
            };
            if in_directory(address) {
                self.get_string_at_rva(address.into(), MAX_STRING_LENGTH)?;
                if catch_format(self.get_offset_from_rva(address.into()))?.is_none() {
                    continue;
                }
            }
            let Some(name_rva) = get_dword(names, index) else { break };
            let name = self.get_string_at_rva(name_rva.into(), MAX_SYMBOL_NAME_LENGTH)?;
            if !is_valid_export_name(name) {
                break;
            }
            if catch_format(self.get_offset_from_rva(name_rva.into()))?.is_none() {
                // Each name without an offset counts as two failures.
                failures_left -= 2;
                if failures_left <= 0 {
                    break;
                }
                continue;
            }
            // A table with many copies of one export is corrupt.
            let count = symbol_counts.entry((name, address)).or_default();
            *count += 1;
            if *count > 10 || symbol_counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                break;
            }
            self.get_offset_from_rva(u64::from(ordinals_rva) + 2 * index as u64)?;
            self.get_offset_from_rva(u64::from(functions_rva) + 4 * ordinal as u64)?;
            exports.push(ExportData {
                ordinal: u64::from(base) + ordinal as u64,
                address: Some(address),
                name: Some(name.to_vec()),
            });
        }

        let used: HashSet<u64> = exports.iter().map(|export| export.ordinal).collect();
        let mut failures_left = 10;
        let mut symbol_counts: HashMap<Option<u32>, u32> = HashMap::new();
        for index in 0..get_limit(functions_rva, function_count)? {
            let ordinal = u64::from(base) + index as u64;
            if used.contains(&ordinal) {
                continue;
            }
            let address = get_dword(functions, index);
            if address.is_none() {
                failures_left -= 1;
                if failures_left <= 0 {
                    return Ok(None);
                }
            }
            if address == Some(0) {
                continue;
            }
            if let Some(address) = address.filter(|address| in_directory(*address)) {
                self.get_string_at_rva(address.into(), MAX_STRING_LENGTH)?;
            }
            let count = symbol_counts.entry(address).or_default();
            *count += 1;
            if *count > MAX_REPEATED_SYMBOL || symbol_counts.len() > MAX_SYMBOL_EXPORT_COUNT {
                break;
            }
            exports.push(ExportData { ordinal, address, name: None });
        }
        if exports.is_empty() && directory == [0; 40] {
            return Ok(None);
        }
        self.get_string_at_rva(get_u32(&directory, 12).into(), MAX_STRING_LENGTH)?;
        Ok(Some(ExportDirData { symbols: exports }))
    }

    /// Parse a table of relocation blocks. `entry_size` is the size of an entry of a dynamic relocation table, whose
    /// entries have only an offset in the low 12 bits.
    fn parse_image_base_relocation_list(
        &mut self,
        mut rva: u64,
        size: u64,
        entry_size: Option<usize>,
    ) -> PeResult<Vec<Vec<RelocationData>>> {
        let end = rva + size;
        let mut blocks = Vec::new();
        while rva < end {
            let Some(Some((header, _))) = catch_format(self.unpack_at_rva::<8>(rva))? else { break };
            let (block_rva, block_size) = (get_u32(&header, 0), get_u32(&header, 4));
            let image_size = self.OPTIONAL_HEADER.SizeOfImage;
            if block_rva > image_size || block_size > image_size {
                break;
            }
            blocks.push(self.parse_relocations(
                rva + 8,
                block_rva,
                i128::from(block_size) - 8,
                entry_size,
            )?);
            if block_size == 0 {
                break;
            }
            rva += u64::from(block_size);
        }
        Ok(blocks)
    }

    fn parse_relocations(
        &mut self,
        data_rva: u64,
        rva: u32,
        size: i128,
        entry_size: Option<usize>,
    ) -> PeResult<Vec<RelocationData>> {
        let Some(range) = catch_format(self.get_data_range(data_rva, Some(size)))? else {
            return Ok(Vec::new());
        };
        let Some(file_offset) = catch_format(self.get_offset_from_rva(data_rva))? else {
            return Ok(Vec::new());
        };
        // Two equal entries in one block are not valid. An entry of the base relocation table is its offset and type.
        let key_mask = if entry_size.is_none() { 0xFFFF } else { 0xFFF };
        let entry_size = entry_size.unwrap_or(2);
        let mut seen = HashSet::new();
        let mut entries = Vec::with_capacity(range.len() / entry_size);
        for (index, entry) in self.data[range].chunks_exact(entry_size).enumerate() {
            self.records.add(file_offset + (index * entry_size) as u64, entry_size);
            let word = get_u16(entry, 0);
            if !seen.insert(word & key_mask) {
                break;
            }
            entries.push(RelocationData {
                rva: u64::from(word & 0xFFF) + u64::from(rva),
                r#type: (word >> 12) as u8,
            });
        }
        Ok(entries)
    }

    fn parse_directory_tls(&mut self, rva: u64) -> PeResult<Option<Structure>> {
        let is_pe_plus = self.PE_TYPE == Some(OPTIONAL_HEADER_MAGIC_PE_PLUS);
        let format = if is_pe_plus { TLS_DIRECTORY64 } else { TLS_DIRECTORY };
        Ok(catch_format(self.unpack_format(rva, format))?.flatten())
    }

    fn parse_directory_load_config(&mut self, rva: u64) -> PeResult<Option<Structure>> {
        let format = match self.PE_TYPE {
            Some(OPTIONAL_HEADER_MAGIC_PE) => LOAD_CONFIG_DIRECTORY,
            Some(OPTIONAL_HEADER_MAGIC_PE_PLUS) => LOAD_CONFIG_DIRECTORY64,
            _ => return Ok(None),
        };
        let size = catch_format(self.get_data_range(rva, Some(4)))?.and_then(|range| {
            self.data[range].first_chunk::<4>().map(|data| u32::from_le_bytes(*data) as usize)
        });
        // An old structure has only the first fields. If the size is not the end of a field, use all fields.
        let mut end = 0;
        let last = format.iter().position(|(field_size, _)| {
            end += field_size;
            Some(end) == size
        });
        let count = last.map_or(format.len(), |last| last + 1);
        let Some(Some(load_config)) = catch_format(self.unpack_format(rva, &format[..count]))? else {
            return Ok(None);
        };
        if count > 35 {
            let offset = load_config.get("DynamicValueRelocTableOffset")?;
            let section = load_config.get("DynamicValueRelocTableSection")?;
            self.parse_dynamic_relocations(offset as u64, section as usize)?;
        }
        Ok(Some(load_config))
    }

    fn parse_dynamic_relocations(&mut self, offset: u64, section: usize) -> PeResult<()> {
        if offset == 0 || section == 0 || section > self.sections.len() {
            return Ok(());
        }
        let mut rva = u64::from(self.sections[section - 1].VirtualAddress) + offset;
        let Some(table) = catch_format(self.unpack_at_rva::<8>(rva))? else { return Ok(()) };
        let Some((table, _)) = table else {
            return other_error("'NoneType' object has no attribute 'Version'");
        };
        if get_u32(&table, 0) != 1 {
            return Ok(());
        }
        rva += 8;
        let end = rva + u64::from(get_u32(&table, 4));
        while rva < end {
            let (symbol, size) = if self.PE_TYPE == Some(OPTIONAL_HEADER_MAGIC_PE_PLUS) {
                let Some(Some((entry, _))) = catch_format(self.unpack_at_rva::<12>(rva))? else { break };
                rva += 12;
                (get_uint(&entry[..8]), u64::from(get_u32(&entry, 8)))
            } else {
                let Some(Some((entry, _))) = catch_format(self.unpack_at_rva::<8>(rva))? else { break };
                rva += 8;
                (u64::from(get_u32(&entry, 0)), u64::from(get_u32(&entry, 4)))
            };
            match symbol {
                0..=2 => {}
                3 => drop(self.parse_image_base_relocation_list(rva, size, Some(4))?),
                4 | 5 => drop(self.parse_image_base_relocation_list(rva, size, Some(2))?),
                7 => self.parse_function_override_data(rva)?,
                _ => drop(self.parse_image_base_relocation_list(rva, size, None)?),
            }
            rva += size;
        }
        Ok(())
    }

    fn parse_function_override_data(&mut self, mut rva: u64) -> PeResult<()> {
        let Some((header, _)) = self.unpack_at_rva::<4>(rva)? else { return Ok(()) };
        rva += 4;
        let end = rva + u64::from(get_u32(&header, 0));
        while rva < end {
            let Some((info, _)) = self.unpack_at_rva::<16>(rva)? else { return Ok(()) };
            rva += 16;
            for _ in 0..get_u32(&info, 8) / 4 {
                if self.get_data_range(rva, Some(4))?.len() < 4 {
                    return other_error("unpack requires a buffer of 4 bytes");
                }
                rva += 4;
            }
            let size = u64::from(get_u32(&info, 12));
            self.parse_image_base_relocation_list(rva, size, None)?;
            rva += size;
        }
        let Some((info, _)) = self.unpack_at_rva::<8>(rva)? else { return Ok(()) };
        rva += 8;
        for _ in 0..get_u32(&info, 4) / 8 {
            if self.unpack_at_rva::<8>(rva)?.is_none() {
                break;
            }
            rva += 8;
        }
        Ok(())
    }

    fn parse_debug_directory(&mut self, rva: u64, size: u64) -> PeResult<()> {
        for index in 0..size / 28 {
            let Some(range) = catch_format(self.get_data_range(rva + 28 * index, Some(28)))? else {
                return Ok(());
            };
            let file_offset = self.get_offset_from_rva(rva + 28 * index)?;
            let Some((entry, _)) = self.unpack::<28>(range, file_offset) else { return Ok(()) };
            let data_size = get_u32(&entry, 16) as usize;
            let offset = u64::from(get_u32(&entry, 24));
            let range = slice_range(offset.into(), i128::from(offset) + data_size as i128, self.data.len());
            let data = &self.data[range];
            // Record a structure with a header and a variable part of the given total size.
            let mut unpack =
                |size: usize| (data.len() >= size).then(|| self.records.add(offset, size)).is_some();
            match get_u32(&entry, 12) {
                2 if data.starts_with(b"RSDS") => {
                    unpack(data_size.max(24));
                }
                2 if data.starts_with(b"NB10") => {
                    unpack(data_size.max(16));
                }
                4 => {
                    if unpack(12) && data[8] <= 1 {
                        unpack(data_size.max(12));
                    }
                }
                20 => {
                    if !unpack(4) {
                        return other_error("'NoneType' object has no attribute 'ExDllCharacteristics'");
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn parse_directory_bound_imports(&mut self, start: u64) -> PeResult<()> {
        let mut rva = start;
        loop {
            let Some((descriptor, _)) = self.unpack_at_offset::<8>(rva) else { return Ok(()) };
            if descriptor == [0; 8] {
                return Ok(());
            }
            rva += 8;

            let file_offset = self.get_offset_from_rva(rva)? as i64;
            let boundary = if let Some(section) = self.get_section_by_offset(rva) {
                let raw_size = section.get_range(None, None, self.data.len()).len() as i64;
                i64::from(section.PointerToRawData) + raw_size - file_offset
            } else {
                // The table can end at the first section after it.
                let next = self.sections.iter().map(|section| section.PointerToRawData);
                let next = next.filter(|pointer| i64::from(*pointer) > file_offset).min();
                let Some(section) = next.and_then(|pointer| self.get_section_by_offset(pointer.into()))
                else {
                    return Ok(());
                };
                i64::from(section.PointerToRawData) - file_offset
            };
            for _ in 0..i64::from(get_u16(&descriptor, 6)).min(boundary / 8) {
                let Some((reference, _)) = self.unpack_at_offset::<8>(rva) else {
                    return format_error("IMAGE_BOUND_FORWARDER_REF cannot be read");
                };
                rva += 8;
                if !self.is_module_name(start + u64::from(get_u16(&reference, 4))).unwrap_or(true) {
                    break;
                }
            }
            if !self.is_module_name(start + u64::from(get_u16(&descriptor, 4))).unwrap_or(false) {
                return Ok(());
            }
        }
    }

    /// Test whether the string at an offset can be a module name. Return `None` for an empty string.
    fn is_module_name(&self, offset: u64) -> Option<bool> {
        let range = slice_range(offset.into(), i128::from(offset + MAX_STRING_LENGTH), self.data.len());
        let name = self.data[range].split(|byte| *byte == 0).next().unwrap_or_default();
        let is_printable = |c: &u8| (b' '..=b'~').contains(c) || (b'\t'..=b'\r').contains(c);
        (!name.is_empty()).then(|| name.len() <= 256 && name.iter().all(is_printable))
    }

    fn parse_exceptions_directory(&mut self, mut rva: u64, size: u64) -> PeResult<()> {
        if ![IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_IA64].contains(&self.FILE_HEADER.Machine) {
            return Ok(());
        }
        // Functions can share their unwind information.
        let mut unwind_infos: HashMap<u32, UnwindInfo> = HashMap::new();
        for _ in 0..size / 12 {
            let Some((function, _)) = self.unpack_at_rva::<12>(rva)? else { break };
            let unwind_rva = get_u32(&function, 8);
            if unwind_rva & 1 == 0 {
                let mut info = match unwind_infos.remove(&unwind_rva) {
                    Some(info) => info,
                    None => UnwindInfo::new(self.get_offset_from_rva(unwind_rva.into())?),
                };
                // The first call gets the full size, and the second call reads the structure.
                for _ in 0..2 {
                    let range = self.get_data_range(unwind_rva.into(), Some(info.size as i128))?;
                    if !info.unpack_in_stages(&self.data[range])? {
                        return Ok(());
                    }
                }
                if let Some(record) = self.records.add(info.file_offset, info.size) {
                    match &info.bytes {
                        Some(bytes) => self.records.records[record].bytes = Some(bytes.clone()),
                        None => drop(self.records.incomplete.insert(record)),
                    }
                }
                unwind_infos.insert(unwind_rva, info);
            }
            rva += 12;
        }
        Ok(())
    }

    fn parse_resources_directory(
        &mut self,
        mut rva: u64,
        base_rva: u64,
        level: u32,
        directories: &[u64],
    ) -> PeResult<Option<ResourceDirData>> {
        const MAX_ALLOWED_ENTRIES: u64 = 4096;
        if level > MAX_RESOURCE_DEPTH {
            return Ok(None);
        }
        let Some(Some((header, _))) = catch_format(self.unpack_at_rva::<16>(rva))? else { return Ok(None) };
        rva += 16;
        let entry_count = u64::from(get_u16(&header, 12)) + u64::from(get_u16(&header, 14));
        if entry_count > MAX_ALLOWED_ENTRIES {
            return Ok(None);
        }
        self.total_resource_entries_count += entry_count;
        if self.total_resource_entries_count > MAX_RESOURCE_ENTRIES {
            return Ok(None);
        }

        let mut entries: Vec<ResourceDirEntryData> = Vec::new();
        // The RVA of each name, and the index of the name of each entry.
        let mut names: Vec<Option<u64>> = Vec::new();
        let mut name_indexes = Vec::new();
        let mut last_name: Option<(u64, u64)> = None;
        for _ in 0..entry_count {
            let Some(Some((entry, _))) = catch_format(self.unpack_at_rva::<8>(rva))? else { break };
            let (name, offset) = (get_u32(&entry, 0), get_u32(&entry, 4));
            let is_directory = offset & 0x8000_0000 != 0;
            let target = base_rva + u64::from(offset & 0x7FFF_FFFF);

            let mut entry_id = Some(name);
            let mut name_index = None;
            if name & 0x8000_0000 != 0 {
                entry_id = None;
                let name_rva = base_rva + u64::from(name & 0x7FFF_FFFF);
                let end = name_rva + self.get_pascal_16_length(name_rva)?;
                // Names that overlap are corrupt. The name before this one is not valid either.
                if last_name.is_some_and(|(start, end)| start < name_rva && end >= name_rva) {
                    if let Some(last) = names.last_mut() {
                        *last = None;
                    }
                    break;
                }
                last_name = Some((name_rva, end));
                names.push(Some(name_rva));
                name_index = Some(names.len() - 1);
            }

            let mut resource = ResourceDirEntryData {
                Id: name as u16,
                name: None,
                id: entry_id,
                directory: None,
                data: None,
            };
            if is_directory {
                // A directory that contains itself has no end.
                if directories.contains(&target) {
                    break;
                }
                let directories = [directories, &[target]].concat();
                let Some(directory) =
                    self.parse_resources_directory(target, base_rva, level + 1, &directories)?
                else {
                    break;
                };
                if entry_id == Some(RT_STRING) {
                    self.read_resource_strings(&directory)?;
                }
                resource.directory = Some(directory);
            } else {
                let Some(data) = self.parse_resource_data_entry(target)? else { break };
                resource.data = Some(data);
            }
            entries.push(resource);
            name_indexes.push(name_index);

            if level == 0 && name as u16 == RT_VERSION {
                let versions: Vec<_> = entries
                    .last()
                    .and_then(|entry| entry.directory.as_ref()?.entries.first()?.directory.as_ref())
                    .map(|directory| {
                        directory.entries.iter().filter_map(|entry| entry.data.clone()).collect()
                    })
                    .unwrap_or_default();
                for version in versions {
                    self.parse_version_information(version.OffsetToData.into(), version.Size)?;
                }
            }
            rva += 8;
        }

        let mut texts = Vec::with_capacity(names.len());
        for rva in names {
            texts.push(rva.map_or(Ok(String::new()), |rva| self.read_pascal_16(rva))?);
        }
        for (entry, index) in entries.iter_mut().zip(name_indexes) {
            entry.name = index.map(|index| texts[index].clone());
        }
        Ok(Some(ResourceDirData { entries }))
    }

    /// Read the string resources, because a read selects the section of the next lookup.
    fn read_resource_strings(&self, directory: &ResourceDirData) -> PeResult<()> {
        for resource in directory.entries.iter().filter(|resource| resource.id.is_some()) {
            for data in resource
                .directory
                .iter()
                .flat_map(|languages| &languages.entries)
                .filter_map(|e| e.data.as_ref())
            {
                catch_format(self.get_data_range(data.OffsetToData.into(), Some(data.Size.into())))?;
            }
        }
        Ok(())
    }

    fn get_pascal_16_length(&self, rva: u64) -> PeResult<u64> {
        let range = catch_format(self.get_data_range(rva, Some(2)))?.unwrap_or_default();
        Ok(self.data[range].first_chunk::<2>().map_or(0, |data| u16::from_le_bytes(*data).into()))
    }

    /// Read a UTF-16 string with its length before it. A surrogate becomes its escape sequence.
    fn read_pascal_16(&self, rva: u64) -> PeResult<String> {
        let length = self.get_pascal_16_length(rva)?;
        let units = catch_format(self.get_string_u_at_rva(rva + 2, length as i64))?.unwrap_or_default();
        Ok(escape_surrogates(&units))
    }

    fn parse_resource_data_entry(&mut self, rva: u64) -> PeResult<Option<ResourceDataEntryData>> {
        let Some(Some((data, _))) = catch_format(self.unpack_at_rva::<16>(rva))? else { return Ok(None) };
        Ok(Some(ResourceDataEntryData {
            OffsetToData: get_u32(&data, 0),
            Size: get_u32(&data, 4),
            file_offset: self.get_offset_from_rva(rva)?,
        }))
    }

    /// Parse a version resource. Only `write` uses its strings.
    fn parse_version_information(&mut self, rva: u64, size: u32) -> PeResult<()> {
        const HEADER_SIZE: u64 = 6;
        let align = |offset: u64| ((offset + rva + 3) & 0xFFFF_FFFC).wrapping_sub(rva & 0xFFFF_FFFC);
        // `pefile` counts the bytes of the encoded string, not its characters.
        let get_text_size = |units: &[u16]| 2 * (escape_surrogates(units).len() as u64 + 1);

        let Some(start) = catch_format(self.get_offset_from_rva(rva))? else { return Ok(()) };
        let end = start + u64::from(size);
        // Read a structure of `size` bytes at an offset in the resource.
        let read = |this: &mut Self, offset: u64, size: usize| -> Option<(u64, u16, u16)> {
            let position = start.checked_add(offset).filter(|position| *position <= end)?;
            let range = slice_range(position.into(), end.into(), this.data.len());
            let data = this.data[range].get(..size)?;
            let header = (u64::from(get_u16(data, 0)), get_u16(data, 2), get_u16(data, 4));
            this.records.add(position, size);
            Some(header)
        };

        let Some((info_length, ..)) = read(self, 0, 6) else { return Ok(()) };
        let name_rva = rva + HEADER_SIZE;
        let name = match self.get_section_by_rva(name_rva)? {
            Some(section) => {
                let size = section.SizeOfRawData.max(section.Misc_VirtualSize);
                let length = (i64::from(section.VirtualAddress) + i64::from(size) - name_rva as i64) >> 1;
                self.get_string_u_at_rva(name_rva, length)
            }
            None => self.get_string_u_at_rva(name_rva, 1 << 16),
        };
        let Some(name) = catch_format(name)? else { return Ok(()) };
        if !name.iter().copied().eq("VS_VERSION_INFO".encode_utf16()) {
            return Ok(());
        }
        let fixed_info = align(HEADER_SIZE + 2 * (name.len() as u64 + 1));
        if read(self, fixed_info, 52).is_none() {
            return Ok(());
        }

        let mut strings = Vec::new();
        let mut file_info = align(fixed_info + 52);
        loop {
            let Some((length, value_length, kind)) = read(self, file_info, 6) else { return Ok(()) };
            let key = self.get_string_u_at_rva(rva + file_info + HEADER_SIZE, 1 << 16);
            let Some(key) = catch_format(key)? else { break };
            let text = escape_surrogates(&key);
            let mut position = align(file_info + HEADER_SIZE + get_text_size(&key));
            if kind <= 1 && value_length == 0 {
                if text.starts_with("StringFileInfo") {
                    while let Some((table_length, ..)) = read(self, position, 6) {
                        let language = self.get_string_u_at_rva(rva + position + HEADER_SIZE, 1 << 16);
                        let Some(language) = catch_format(language)? else { break };
                        let first = align(position + HEADER_SIZE + get_text_size(&language));
                        strings.extend(self.parse_version_strings(
                            rva,
                            first,
                            position + table_length,
                            &read,
                        )?);
                        let next = align(table_length + position);
                        if next == position {
                            break;
                        }
                        position = next;
                        if position >= length {
                            break;
                        }
                    }
                } else if text.starts_with("VarFileInfo") {
                    // `pefile` reads only the first entry.
                    if read(self, position, 6).is_some() {
                        catch_format(self.get_string_u_at_rva(rva + position + HEADER_SIZE, 1 << 16))?;
                    }
                }
            }
            file_info = align(length + file_info);
            if length == 0 || file_info >= info_length {
                break;
            }
        }
        if self.records.enabled {
            self.records.strings.extend(strings);
        }
        Ok(())
    }

    /// Read the strings of a string table: the offset of each value in the file, and the value.
    fn parse_version_strings(
        &mut self,
        rva: u64,
        mut offset: u64,
        end: u64,
        read: &impl Fn(&mut Self, u64, usize) -> Option<(u64, u16, u16)>,
    ) -> PeResult<Vec<(u64, Vec<u8>)>> {
        let align = |offset: u64| ((offset + rva + 3) & 0xFFFF_FFFC).wrapping_sub(rva & 0xFFFF_FFFC);
        // A second string with the same key replaces the value of the first one.
        let mut strings: IndexMap<String, (u64, Vec<u8>)> = IndexMap::new();
        while offset < end {
            let Some((length, value_length, _)) = read(self, offset, 6) else { break };
            let key_rva = rva + offset + 6;
            let Some(key) = catch_format(self.get_string_u_at_rva(key_rva, 1 << 16))? else { break };
            if catch_format(self.get_offset_from_rva(key_rva))?.is_none() {
                break;
            }
            let key = escape_surrogates(&key);
            let value_rva = rva.wrapping_add(align(2 * (key.len() as u64 + 1) + offset + 6));
            let value = self.get_string_u_at_rva(value_rva, value_length.into());
            let Some(value) = catch_format(value)? else { break };
            let Some(value_offset) = catch_format(self.get_offset_from_rva(value_rva))? else { break };
            offset = if length == 0 { end } else { align(length + offset) };
            let bytes = escape_surrogates(&value).encode_utf16().flat_map(u16::to_le_bytes).collect();
            strings.insert(key, (value_offset, bytes));
        }
        Ok(strings.into_values().collect())
    }

    // Relocation.

    /// Apply the base relocations for a new image base to the bytes of the file.
    ///
    /// If the file has no relocation directory, the image base does not change.
    pub fn relocate_image(&mut self, new_image_base: u64) -> PeResult<()> {
        let difference = i128::from(new_image_base) - i128::from(self.OPTIONAL_HEADER.ImageBase);
        if self
            .OPTIONAL_HEADER
            .DATA_DIRECTORY
            .get(IMAGE_DIRECTORY_ENTRY_BASERELOC)
            .is_none_or(|entry| entry.Size == 0)
        {
            return Ok(());
        }
        if self.DIRECTORY_ENTRY_BASERELOC.is_none() {
            self.parse_data_directories(Some(&[IMAGE_DIRECTORY_ENTRY_BASERELOC]))?;
        }
        if self.original_data.is_none() {
            self.original_data = Some(self.data.clone());
        }
        let blocks = self.DIRECTORY_ENTRY_BASERELOC.take();
        let result =
            blocks.iter().flatten().try_for_each(|entries| self.apply_relocations(entries, difference));
        self.DIRECTORY_ENTRY_BASERELOC = blocks;
        result?;

        self.OPTIONAL_HEADER.ImageBase = new_image_base;
        let is_pe_plus = self.PE_TYPE == Some(OPTIONAL_HEADER_MAGIC_PE_PLUS);
        let (base_offset, width) = if is_pe_plus { (24, 8) } else { (28, 4) };
        // The optional header is the last header before the data directories.
        let header = 3 + usize::from(is_pe_plus);
        self.records.change(Some(header), base_offset, width, new_image_base.into());
        for import in
            self.DIRECTORY_ENTRY_IMPORT.iter_mut().flatten().flat_map(|descriptor| &mut descriptor.imports)
        {
            // `pefile` writes the address of the IAT slot also in the import lookup table.
            let address = i128::from(import.address) + difference;
            import.address = address as u64;
            self.records.change(import.record, 0, width, address);
        }
        if let Some(tls) = &mut self.DIRECTORY_ENTRY_TLS {
            for name in TLS_ADDRESSES {
                relocate_field(&mut self.records, tls, name, name, difference)?;
            }
        }
        if let Some(load_config) = &mut self.DIRECTORY_ENTRY_LOAD_CONFIG {
            for name in LOAD_CONFIG_ADDRESSES {
                if *name == "CHPEMetadataPointer" && !is_pe_plus {
                    continue;
                }
                if load_config.fields.get(name).is_none_or(|(_, value)| *value == 0) {
                    continue;
                }
                // `pefile` changes the wrong field for this pointer.
                let target = match *name {
                    "GuardRFFailureRoutineFunctionPointer" => "GuardRFVerifyStackPointerFunctionPointer",
                    name => name,
                };
                relocate_field(&mut self.records, load_config, name, target, difference)?;
            }
        }
        Ok(())
    }

    fn apply_relocations(&mut self, entries: &[RelocationData], difference: i128) -> PeResult<()> {
        const IMAGE_REL_BASED_HIGH: u8 = 1;
        const IMAGE_REL_BASED_LOW: u8 = 2;
        const IMAGE_REL_BASED_HIGHLOW: u8 = 3;
        const IMAGE_REL_BASED_HIGHADJ: u8 = 4;
        const IMAGE_REL_BASED_DIR64: u8 = 10;
        let mut entries = entries.iter();
        while let Some(entry) = entries.next() {
            let (width, value) = match entry.r#type {
                IMAGE_REL_BASED_HIGH => {
                    (2, ((self.read_relocated(entry.rva, 2, "+")? + difference) >> 16) & 0xFFFF)
                }
                IMAGE_REL_BASED_LOW => (2, (self.read_relocated(entry.rva, 2, "+")? + difference) & 0xFFFF),
                IMAGE_REL_BASED_HIGHLOW => {
                    (4, (self.read_relocated(entry.rva, 4, "+")? + difference) & 0xFFFF_FFFF)
                }
                IMAGE_REL_BASED_HIGHADJ => {
                    let Some(next) = entries.next() else { break };
                    let value = self.read_relocated(entry.rva, 2, "<<")? << 16;
                    (2, ((value + i128::from(next.rva) + difference) & 0xFFFF_0000) >> 16)
                }
                IMAGE_REL_BASED_DIR64 => {
                    let value = self.read_relocated(entry.rva, 8, "+")? + difference;
                    if u64::try_from(value).is_err() {
                        return other_error(get_range_error(8));
                    }
                    (8, value)
                }
                _ => continue,
            };
            let offset = catch_format(self.get_offset_from_rva(entry.rva))?.unwrap_or(0) as usize;
            if offset != 0 && offset < self.data.len() {
                write_bytes(&mut self.data, offset, &value.to_le_bytes()[..width]);
            }
        }
        Ok(())
    }

    /// Read the value of a relocation. The bytes of the headers are those before the relocation.
    fn read_relocated(&self, rva: u64, width: usize, operator: &str) -> PeResult<i128> {
        let is_header =
            self.get_section_by_rva(rva)?.is_none() && self.header_size.is_some_and(|size| rva < size as u64);
        let data = self.original_data.as_ref().filter(|_| is_header).unwrap_or(&self.data);
        // A word and a quadword can end at the end of the raw data only.
        let length = if width == 4 { Some(4) } else { None };
        let range = catch_format(self.get_data_range(rva, length))?.unwrap_or_default();
        match data[range].get(..width) {
            Some(value) => Ok(get_uint(value).into()),
            None => other_error(format!("unsupported operand type(s) for {operator}: 'NoneType' and 'int'")),
        }
    }

    /// Get the bytes of the file with the values of its structures. The structures that `relocate_image` did not
    /// change get the bytes that they had before.
    pub fn write(&self) -> PeResult<Vec<u8>> {
        let original = self.original_data.as_ref().unwrap_or(&self.data);
        let mut data = self.data.clone();
        for (index, record) in self.records.records.iter().enumerate() {
            if self.records.incomplete.contains(&index) {
                return other_error("'UnwindInfo' object has no attribute 'UnwindCodes'");
            }
            let offset = record.offset as usize;
            let mut bytes = match &record.bytes {
                Some(bytes) => bytes.to_vec(),
                None => original[offset..offset + record.size].to_vec(),
            };
            for (position, width, value) in self.records.changes.get(&index).into_iter().flatten() {
                if *value < 0 || *value >> (8 * width) != 0 {
                    return other_error(get_range_error(*width));
                }
                bytes[*position..position + width].copy_from_slice(&value.to_le_bytes()[..*width]);
            }
            write_bytes(&mut data, offset, &bytes);
        }
        for (offset, bytes) in &self.records.strings {
            write_bytes(&mut data, *offset as usize, bytes);
        }
        Ok(data)
    }

    // The type of the file.

    pub fn is_dll(&self) -> bool {
        self.FILE_HEADER.Characteristics & IMAGE_FILE_DLL != 0
    }

    pub(crate) fn has_executable_flag(&self) -> bool {
        self.FILE_HEADER.Characteristics & IMAGE_FILE_EXECUTABLE_IMAGE != 0
    }

    /// Test whether the file imports from a kernel module, or has a paged section and a kernel subsystem.
    pub fn is_driver(&mut self) -> PeResult<bool> {
        if self.DIRECTORY_ENTRY_IMPORT.is_none() {
            self.parse_data_directories(Some(&[IMAGE_DIRECTORY_ENTRY_IMPORT]))?;
        }
        if self.DIRECTORY_ENTRY_IMPORT.is_none() {
            return Ok(false);
        }
        let system_dlls: [&[u8]; 5] =
            [b"ntoskrnl.exe", b"hal.dll", b"ndis.sys", b"bootvid.dll", b"kdcom.dll"];
        if self.imports_from(&system_dlls) {
            return Ok(true);
        }
        let is_paged = |section: &Section| {
            let name = section.Name.to_ascii_lowercase();
            [b"page".as_slice(), b"paged"].contains(&trim_nulls(&name))
        };
        Ok(self.sections.iter().any(is_paged)
            && [IMAGE_SUBSYSTEM_NATIVE, IMAGE_SUBSYSTEM_NATIVE_WINDOWS]
                .contains(&self.OPTIONAL_HEADER.Subsystem))
    }

    /// Test whether the file imports from one of the kernel modules that Speakeasy knows.
    pub(crate) fn is_speakeasy_driver(&self) -> bool {
        self.imports_from(&[
            b"ntoskrnl.exe",
            b"hal.dll",
            b"ndis.sys",
            b"bootvid.dll",
            b"kdcom.dll",
            b"win32k.sys",
        ])
    }

    fn imports_from(&self, dlls: &[&[u8]]) -> bool {
        let mut descriptors = self.DIRECTORY_ENTRY_IMPORT.iter().flatten();
        descriptors.any(|descriptor| dlls.iter().any(|dll| descriptor.dll.eq_ignore_ascii_case(dll)))
    }
}

/// Overwrite the bytes at an offset. The data gets longer if the bytes go past its end.
fn write_bytes(data: &mut Vec<u8>, offset: usize, bytes: &[u8]) {
    let offset = offset.min(data.len());
    if data.len() < offset + bytes.len() {
        data.resize(offset + bytes.len(), 0);
    }
    data[offset..offset + bytes.len()].copy_from_slice(bytes);
}

fn get_range_error(width: usize) -> String {
    let (code, max) = if width == 8 { ('Q', u64::MAX) } else { ('I', u32::MAX.into()) };
    format!("'{code}' format requires 0 <= number <= {max}")
}

/// Add the difference to `target` if `name` is a field of the structure.
fn relocate_field(
    records: &mut Records,
    structure: &mut Structure,
    name: &str,
    target: &str,
    difference: i128,
) -> PeResult<()> {
    debug_assert!(structure.fields.contains_key(name));
    structure.get(target)?;
    let index = structure.fields.get_index_of(target).unwrap_or_default();
    let offset = structure.fields.values().take(index).map(|(size, _)| size).sum();
    let (size, value) = &mut structure.fields[index];
    *value += difference;
    records.change(structure.record, offset, *size, *value);
    Ok(())
}

/// Get the text of UTF-16 code units. Each surrogate becomes an escape sequence, also in a valid pair.
fn escape_surrogates(units: &[u16]) -> String {
    let mut text = String::with_capacity(units.len());
    for unit in units {
        match char::from_u32((*unit).into()) {
            Some(c) => text.push(c),
            None => text.push_str(&format!("\\u{unit:04x}")),
        }
    }
    text
}

struct Thunk {
    address_of_data: u64,
    file_offset: u64,
    record: Option<usize>,
}

#[derive(Default)]
struct AddressSet {
    values: HashSet<u64>,
    range: Option<(u64, u64)>,
}

impl AddressSet {
    /// Add a value. Return false if the set has it already.
    fn add(&mut self, value: u64) -> bool {
        let (min, max) = self.range.unwrap_or((value, value));
        self.range = Some((min.min(value), max.max(value)));
        self.values.insert(value)
    }

    fn diff(&self) -> u64 {
        self.range.map_or(0, |(min, max)| max - min)
    }
}

/// The unwind information of a function.
struct UnwindInfo {
    file_offset: u64,
    size: usize,
    /// The bytes that `write` puts in the file, after the parser read all of the structure.
    bytes: Option<Box<[u8]>>,
    epilog_size: Option<u8>,
}

impl UnwindInfo {
    const HEADER_SIZE: usize = 4;

    fn new(file_offset: u64) -> Self {
        Self { file_offset, size: Self::HEADER_SIZE, bytes: None, epilog_size: None }
    }

    /// Read the structure, or only its size if `data` is too short. Return false if it is not valid.
    fn unpack_in_stages(&mut self, data: &[u8]) -> PeResult<bool> {
        if self.bytes.is_some() {
            return Ok(true);
        }
        let short = || PeError::Format("Data length less than expected header length.".to_owned());
        let header = data.first_chunk::<{ Self::HEADER_SIZE }>().ok_or_else(short)?;
        let (version, flags) = (header[0] & 7, header[0] >> 3);
        let code_count = usize::from(header[2]);
        let handler_offset = Self::HEADER_SIZE + 2 * code_count.next_multiple_of(2);
        self.size = handler_offset + if flags == 0 { 0 } else { 4 };
        if data.len() < self.size {
            return Ok(true);
        }
        if version != 1 && version != 2 {
            return Ok(false);
        }

        let mut position = Self::HEADER_SIZE;
        let codes_end = position + 2 * code_count;
        while position < codes_end {
            let code = data.get(position..position + 2).ok_or_else(short)?;
            let (op, info) = (code[1] & 0xF, code[1] >> 4);
            let slots = match op {
                0 | 2 | 3 | 10 => 1,
                1 if info == 0 => 2,
                1 | 5 | 9 => 3,
                4 | 8 => 2,
                // The first epilog code has the size of the epilog.
                6 if self.epilog_size.is_none() && info & 1 == 0 => 2,
                6 => 1,
                _ => return Ok(false),
            };
            if data.len() < position + 2 * slots {
                return Err(short());
            }
            if op == 6 {
                self.epilog_size.get_or_insert(code[0]);
            }
            position += 2 * slots;
        }

        let position = position.min(self.size);
        let mut bytes = vec![0; self.size];
        bytes[..position].copy_from_slice(&data[..position]);
        // UNW_FLAG_EHANDLER, UNW_FLAG_UHANDLER and UNW_FLAG_CHAININFO: a handler or a chained function follows.
        if flags & 7 != 0 {
            bytes[self.size - 4..].copy_from_slice(&data[handler_offset..handler_offset + 4]);
        }
        self.bytes = Some(bytes.into());
        Ok(true)
    }
}

const TLS_ADDRESSES: [&str; 4] =
    ["StartAddressOfRawData", "EndAddressOfRawData", "AddressOfIndex", "AddressOfCallBacks"];

const LOAD_CONFIG_ADDRESSES: &[&str] = &[
    "LockPrefixTable",
    "EditList",
    "SecurityCookie",
    "SEHandlerTable",
    "GuardCFCheckFunctionPointer",
    "GuardCFDispatchFunctionPointer",
    "GuardCFFunctionTable",
    "GuardAddressTakenIatEntryTable",
    "GuardLongJumpTargetTable",
    "DynamicValueRelocTable",
    "CHPEMetadataPointer",
    "GuardRFFailureRoutine",
    "GuardRFFailureRoutineFunctionPointer",
    "GuardRFVerifyStackPointerFunctionPointer",
    "EnclaveConfigurationPointer",
    "VolatileMetadataPointer",
    "GuardEHContinuationTable",
    "GuardXFGCheckFunctionPointer",
    "GuardXFGDispatchFunctionPointer",
    "GuardXFGTableDispatchFunctionPointer",
    "CastGuardOsDeterminedFailureMode",
    "GuardMemcpyFunctionPointer",
];

const TLS_DIRECTORY: Format = &[
    (4, "StartAddressOfRawData"),
    (4, "EndAddressOfRawData"),
    (4, "AddressOfIndex"),
    (4, "AddressOfCallBacks"),
    (4, "SizeOfZeroFill"),
    (4, "Characteristics"),
];

const TLS_DIRECTORY64: Format = &[
    (8, "StartAddressOfRawData"),
    (8, "EndAddressOfRawData"),
    (8, "AddressOfIndex"),
    (8, "AddressOfCallBacks"),
    (4, "SizeOfZeroFill"),
    (4, "Characteristics"),
];

const LOAD_CONFIG_DIRECTORY: Format = &[
    (4, "Size"),
    (4, "TimeDateStamp"),
    (2, "MajorVersion"),
    (2, "MinorVersion"),
    (4, "GlobalFlagsClear"),
    (4, "GlobalFlagsSet"),
    (4, "CriticalSectionDefaultTimeout"),
    (4, "DeCommitFreeBlockThreshold"),
    (4, "DeCommitTotalFreeThreshold"),
    (4, "LockPrefixTable"),
    (4, "MaximumAllocationSize"),
    (4, "VirtualMemoryThreshold"),
    (4, "ProcessHeapFlags"),
    (4, "ProcessAffinityMask"),
    (2, "CSDVersion"),
    (2, "DependentLoadFlags"),
    (4, "EditList"),
    (4, "SecurityCookie"),
    (4, "SEHandlerTable"),
    (4, "SEHandlerCount"),
    (4, "GuardCFCheckFunctionPointer"),
    (4, "GuardCFDispatchFunctionPointer"),
    (4, "GuardCFFunctionTable"),
    (4, "GuardCFFunctionCount"),
    (4, "GuardFlags"),
    (2, "CodeIntegrityFlags"),
    (2, "CodeIntegrityCatalog"),
    (4, "CodeIntegrityCatalogOffset"),
    (4, "CodeIntegrityReserved"),
    (4, "GuardAddressTakenIatEntryTable"),
    (4, "GuardAddressTakenIatEntryCount"),
    (4, "GuardLongJumpTargetTable"),
    (4, "GuardLongJumpTargetCount"),
    (4, "DynamicValueRelocTable"),
    (4, "CHPEMetadataPointer"),
    (4, "GuardRFFailureRoutine"),
    (4, "GuardRFFailureRoutineFunctionPointer"),
    (4, "DynamicValueRelocTableOffset"),
    (2, "DynamicValueRelocTableSection"),
    (2, "Reserved2"),
    (4, "GuardRFVerifyStackPointerFunctionPointer"),
    (4, "HotPatchTableOffset"),
    (4, "Reserved3"),
    (4, "EnclaveConfigurationPointer"),
    (4, "VolatileMetadataPointer"),
    (4, "GuardEHContinuationTable"),
    (4, "GuardEHContinuationCount"),
    (4, "GuardXFGCheckFunctionPointer"),
    (4, "GuardXFGDispatchFunctionPointer"),
    (4, "GuardXFGTableDispatchFunctionPointer"),
    (4, "CastGuardOsDeterminedFailureMode"),
    (4, "GuardMemcpyFunctionPointer"),
];

const LOAD_CONFIG_DIRECTORY64: Format = &[
    (4, "Size"),
    (4, "TimeDateStamp"),
    (2, "MajorVersion"),
    (2, "MinorVersion"),
    (4, "GlobalFlagsClear"),
    (4, "GlobalFlagsSet"),
    (4, "CriticalSectionDefaultTimeout"),
    (8, "DeCommitFreeBlockThreshold"),
    (8, "DeCommitTotalFreeThreshold"),
    (8, "LockPrefixTable"),
    (8, "MaximumAllocationSize"),
    (8, "VirtualMemoryThreshold"),
    (8, "ProcessAffinityMask"),
    (4, "ProcessHeapFlags"),
    (2, "CSDVersion"),
    (2, "DependentLoadFlags"),
    (8, "EditList"),
    (8, "SecurityCookie"),
    (8, "SEHandlerTable"),
    (8, "SEHandlerCount"),
    (8, "GuardCFCheckFunctionPointer"),
    (8, "GuardCFDispatchFunctionPointer"),
    (8, "GuardCFFunctionTable"),
    (8, "GuardCFFunctionCount"),
    (4, "GuardFlags"),
    (2, "CodeIntegrityFlags"),
    (2, "CodeIntegrityCatalog"),
    (4, "CodeIntegrityCatalogOffset"),
    (4, "CodeIntegrityReserved"),
    (8, "GuardAddressTakenIatEntryTable"),
    (8, "GuardAddressTakenIatEntryCount"),
    (8, "GuardLongJumpTargetTable"),
    (8, "GuardLongJumpTargetCount"),
    (8, "DynamicValueRelocTable"),
    (8, "CHPEMetadataPointer"),
    (8, "GuardRFFailureRoutine"),
    (8, "GuardRFFailureRoutineFunctionPointer"),
    (4, "DynamicValueRelocTableOffset"),
    (2, "DynamicValueRelocTableSection"),
    (2, "Reserved2"),
    (8, "GuardRFVerifyStackPointerFunctionPointer"),
    (4, "HotPatchTableOffset"),
    (4, "Reserved3"),
    (8, "EnclaveConfigurationPointer"),
    (8, "VolatileMetadataPointer"),
    (8, "GuardEHContinuationTable"),
    (8, "GuardEHContinuationCount"),
    (8, "GuardXFGCheckFunctionPointer"),
    (8, "GuardXFGDispatchFunctionPointer"),
    (8, "GuardXFGTableDispatchFunctionPointer"),
    (8, "CastGuardOsDeterminedFailureMode"),
    (8, "GuardMemcpyFunctionPointer"),
];
