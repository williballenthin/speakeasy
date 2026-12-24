//! Constants and helpers of the Windows emulator, and the PE parser of the loaders.
use std::{
    fs,
    ops::{Deref, DerefMut},
    path::Path,
    sync::LazyLock,
};

use indexmap::IndexMap;
use regex::Regex;
use sha2::{Digest, Sha256};

use crate::{
    errors::Result,
    pe::{IMAGE_SUBSYSTEM_NATIVE, Pe, PeError, PeResult},
    pyutil::{datetime::DateTime, posixpath},
    winenv::{
        arch::{ARCH_AMD64, ARCH_X86},
        defs::nt::ddk,
    },
};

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

pub const DEFAULT_LOAD_ADDR: u64 = 0x40000;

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

#[allow(non_snake_case)]
pub mod ImageSectionCharacteristics {
    pub const IMAGE_SCN_TYPE_NO_PAD: u32 = 0x0000_0008;

    pub const IMAGE_SCN_CNT_CODE: u32 = 0x0000_0020;
    pub const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;
    pub const IMAGE_SCN_CNT_UNINITIALIZED_DATA: u32 = 0x0000_0080;

    pub const IMAGE_SCN_LNK_OTHER: u32 = 0x0000_0100;
    pub const IMAGE_SCN_LNK_INFO: u32 = 0x0000_0200;
    pub const IMAGE_SCN_LNK_REMOVE: u32 = 0x0000_0800;
    pub const IMAGE_SCN_LNK_COMDAT: u32 = 0x0000_1000;
    pub const IMAGE_SCN_LNK_NRELOC_OVFL: u32 = 0x0100_0000;

    pub const IMAGE_SCN_GPREL: u32 = 0x0000_8000;

    pub const IMAGE_SCN_MEM_PURGEABLE: u32 = 0x0002_0000;
    pub const IMAGE_SCN_MEM_16BIT: u32 = 0x0002_0000;
    pub const IMAGE_SCN_MEM_LOCKED: u32 = 0x0004_0000;
    pub const IMAGE_SCN_MEM_PRELOAD: u32 = 0x0008_0000;

    // Alignment (object files only)
    pub const IMAGE_SCN_ALIGN_1BYTES: u32 = 0x0010_0000;
    pub const IMAGE_SCN_ALIGN_2BYTES: u32 = 0x0020_0000;
    pub const IMAGE_SCN_ALIGN_4BYTES: u32 = 0x0030_0000;
    pub const IMAGE_SCN_ALIGN_8BYTES: u32 = 0x0040_0000;
    pub const IMAGE_SCN_ALIGN_16BYTES: u32 = 0x0050_0000;
    pub const IMAGE_SCN_ALIGN_32BYTES: u32 = 0x0060_0000;
    pub const IMAGE_SCN_ALIGN_64BYTES: u32 = 0x0070_0000;
    pub const IMAGE_SCN_ALIGN_128BYTES: u32 = 0x0080_0000;
    pub const IMAGE_SCN_ALIGN_256BYTES: u32 = 0x0090_0000;
    pub const IMAGE_SCN_ALIGN_512BYTES: u32 = 0x00A0_0000;
    pub const IMAGE_SCN_ALIGN_1024BYTES: u32 = 0x00B0_0000;
    pub const IMAGE_SCN_ALIGN_2048BYTES: u32 = 0x00C0_0000;
    pub const IMAGE_SCN_ALIGN_4096BYTES: u32 = 0x00D0_0000;
    pub const IMAGE_SCN_ALIGN_8192BYTES: u32 = 0x00E0_0000;

    // Memory flags
    pub const IMAGE_SCN_MEM_DISCARDABLE: u32 = 0x0200_0000;
    pub const IMAGE_SCN_MEM_NOT_CACHED: u32 = 0x0400_0000;
    pub const IMAGE_SCN_MEM_NOT_PAGED: u32 = 0x0800_0000;
    pub const IMAGE_SCN_MEM_SHARED: u32 = 0x1000_0000;
    pub const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
    pub const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
    pub const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
}

/// Return a time as a FILETIME value, in 100 ns units since 1601.
pub fn get_filetime(when: &DateTime) -> i64 {
    when.get_unix_micros() * 10 + FILETIME_UNIX_EPOCH
}

/// Return a FILETIME value as a time in UTC.
///
/// # Errors
/// `EmuError::Value` if the year is after 9999.
pub fn get_datetime_from_filetime(filetime: u64) -> Result<DateTime> {
    // A u64 divided by 10 fits into an i64.
    DateTime::from_unix_micros((filetime / 10) as i64 - FILETIME_UNIX_EPOCH / 10)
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

/// Decode UTF-8. The error has the text of a decode error.
pub(crate) fn decode_utf8(data: &[u8]) -> PeResult<&str> {
    std::str::from_utf8(data).map_err(|error| {
        let start = error.valid_up_to();
        let first = data[start];
        let (end, reason) = match error.error_len() {
            None => (data.len(), "unexpected end of data"),
            Some(length) if (0xC2..=0xF4).contains(&first) => (start + length, "invalid continuation byte"),
            Some(length) => (start + length, "invalid start byte"),
        };
        PeError::Value(if end - start == 1 {
            format!("'utf-8' codec can't decode byte 0x{first:02x} in position {start}: {reason}")
        } else {
            format!("'utf-8' codec can't decode bytes in position {start}-{}: {reason}", end - 1)
        })
    })
}

/// A PE file with the mapped image and the imports that the loaders read.
#[derive(Clone, Debug)]
pub struct PeParser {
    pe: Pe,
    pub file_size: usize,
    pub base: u64,
    /// The SHA-256 of the file.
    pub hash: String,
    /// The DLL and the function of each IAT slot, by virtual address.
    pub imports: IndexMap<u64, (String, String)>,
    pub image_size: u64,
    /// The image with each section at its virtual address.
    pub mapped_image: Vec<u8>,
    /// The parser relocated the image and wrote new file data.
    pub(crate) has_new_data: bool,
    pub ep: u32,
    pub stack_commit: u64,
    /// The absolute path of the file, or an empty string.
    pub path: String,
    pub name: String,
    pub emu_path: String,
    pub arch: u32,
    pub ptr_size: usize,
}

impl Deref for PeParser {
    type Target = Pe;

    fn deref(&self) -> &Pe {
        &self.pe
    }
}

impl DerefMut for PeParser {
    fn deref_mut(&mut self) -> &mut Pe {
        &mut self.pe
    }
}

impl PeParser {
    /// Parse the file at `path`, or `data` if there is no path.
    ///
    /// # Errors
    /// `PeError::Format` if the file is not a PE, `PeError::Value` if its architecture is not supported or an imported
    /// name is not UTF-8.
    pub fn new(path: Option<&str>, data: Option<Vec<u8>>, emu_path: &str) -> PeResult<Self> {
        Self::parse_file(path, data, emu_path, true)
    }

    /// Parse a file for a loader, which reads the imports itself. `imports` is empty.
    pub(crate) fn new_without_imports(path: Option<&str>, data: Option<Vec<u8>>) -> PeResult<Self> {
        Self::parse_file(path, data, "", false)
    }

    fn parse_file(
        path: Option<&str>,
        data: Option<Vec<u8>>,
        emu_path: &str,
        has_imports: bool,
    ) -> PeResult<Self> {
        let data = match (path, data) {
            (Some(path), _) => {
                let data = fs::read(path).map_err(|error| PeError::Other(format!("{error}: '{path}'")))?;
                if data.is_empty() {
                    return Err(PeError::Format("The file is empty".to_owned()));
                }
                data
            }
            (None, Some(data)) => data,
            (None, None) => return Err(PeError::Value("Must supply either name or data".to_owned())),
        };
        let file_size = data.len();
        let hash = Sha256::digest(&data).iter().map(|byte| format!("{byte:02x}")).collect();

        let mut pe = Pe::new_with_driver_rules(data)?;
        let has_new_data = pe.OPTIONAL_HEADER.ImageBase == 0;
        if has_new_data {
            pe.relocate_image(DEFAULT_LOAD_ADDR)?;
            let data = pe.write()?;
            pe.parse(data, false)?;
        }

        let imports = if has_imports { get_pe_imports(&pe)? } else { IndexMap::new() };
        // Windows rounds SizeOfImage up to SectionAlignment, and a section can end in the rounded part.
        let alignment = u64::from(pe.OPTIONAL_HEADER.SectionAlignment.max(1));
        let image_size = u64::from(pe.OPTIONAL_HEADER.SizeOfImage).next_multiple_of(alignment);
        let mapped_image = get_mapped_image(&pe, image_size);
        let magic = pe.OPTIONAL_HEADER.Magic;
        // 0x010b: PE32, 0x020b: PE32+ (64 bit)
        let arch = if magic & (ddk::PE32_BIT as u16) != 0 {
            ARCH_X86
        } else if magic & ddk::PE32_PLUS_BIT as u16 != 0 {
            ARCH_AMD64
        } else {
            return Err(PeError::Value(format!("Unsupported architecture: 0x{magic:x}")));
        };
        Ok(Self {
            file_size,
            base: pe.OPTIONAL_HEADER.ImageBase,
            hash,
            imports,
            image_size,
            mapped_image,
            has_new_data,
            ep: pe.OPTIONAL_HEADER.AddressOfEntryPoint,
            stack_commit: pe.OPTIONAL_HEADER.SizeOfStackCommit,
            path: path.map(get_absolute_path).unwrap_or_default(),
            name: String::new(),
            emu_path: emu_path.to_owned(),
            arch,
            ptr_size: if arch == ARCH_X86 { 4 } else { 8 },
            pe,
        })
    }

    pub fn get_base_name(&self) -> String {
        let file_name = self.path.rsplit('/').next().unwrap_or_default();
        posixpath::splitext(file_name).0.to_owned()
    }

    pub fn is_driver(&mut self) -> PeResult<bool> {
        Ok(self.pe.is_driver()?
            || self.pe.is_speakeasy_driver()
            || self.pe.OPTIONAL_HEADER.Subsystem == IMAGE_SUBSYSTEM_NATIVE && self.ep == 0)
    }

    /// Test whether the file is a program: it has the executable flag, and it is not a DLL or a driver.
    pub fn is_exe(&mut self) -> PeResult<bool> {
        Ok(!self.is_dll() && !self.is_driver()? && self.has_executable_flag())
    }

    /// Test whether the PE imports a .NET entry point or has a CLR header (data directory 14).
    pub fn is_dotnet(&self) -> bool {
        let is_entry_point = |(dll, func): &(String, String)| {
            dll == "mscoree" && ["_CorExeMain", "_CorDllMain"].contains(&func.as_str())
        };
        self.imports.values().any(is_entry_point)
            || self
                .OPTIONAL_HEADER
                .DATA_DIRECTORY
                .get(14)
                .is_some_and(|directory| directory.VirtualAddress != 0 && directory.Size != 0)
    }

    /// Relocate the image to a new base.
    pub fn rebase(&mut self, to: u64) -> PeResult<()> {
        self.pe.relocate_image(to)?;
        self.has_new_data = true;
        self.base = to;
        self.ep = self.OPTIONAL_HEADER.AddressOfEntryPoint;
        self.mapped_image = get_mapped_image(&self.pe, self.image_size);
        self.imports = get_pe_imports(&self.pe)?;
        Ok(())
    }
}

fn get_pe_imports(pe: &Pe) -> PeResult<IndexMap<u64, (String, String)>> {
    let mut imports = IndexMap::new();
    for entry in pe.DIRECTORY_ENTRY_IMPORT.iter().flatten() {
        let dll = posixpath::splitext(decode_utf8(&entry.dll)?).0;
        for import in &entry.imports {
            let func_name = match &import.name {
                _ if import.import_by_ordinal => format!("ordinal_{}", import.ordinal.unwrap_or_default()),
                Some(name) => decode_utf8(name)?.to_owned(),
                None => return Err(PeError::Other("'NoneType' object has no attribute 'decode'".to_owned())),
            };
            imports.insert(import.address, (dll.to_owned(), func_name));
        }
    }
    Ok(imports)
}

/// Return the image with each section at its virtual address.
///
/// Windows maps the first SizeOfHeaders bytes of the file, also when the raw data of a section starts in them.
/// When the raw data of a section goes past the end of the file, Windows maps the bytes that the file has.
fn get_mapped_image(pe: &Pe, image_size: u64) -> Vec<u8> {
    let data = &pe.data;
    let image_size = image_size as usize;
    let mut mapped = data[..(pe.OPTIONAL_HEADER.SizeOfHeaders as usize).min(data.len())].to_vec();
    mapped.truncate(image_size);
    for section in &pe.sections {
        if section.Misc_VirtualSize == 0 && section.SizeOfRawData == 0 {
            continue;
        }
        let offset = pe.adjust_PointerToRawData(section.PointerToRawData) as usize;
        let address = pe.adjust_SectionAlignment(section.VirtualAddress);
        if offset > data.len() || address >= 0xF000_0000 {
            continue;
        }
        // The image ends at its size, so the bytes after it are not necessary.
        mapped.resize((address as usize).min(image_size), 0);
        let contents = pe.get_section_data(section);
        mapped.extend_from_slice(&contents[..contents.len().min(image_size - mapped.len())]);
    }
    mapped
}

/// Get the absolute path of a host file, without `.` and `..` parts.
fn get_absolute_path(path: &str) -> String {
    let absolute = std::path::absolute(Path::new(path)).unwrap_or_else(|_| path.into());
    let absolute = absolute.to_string_lossy();
    let mut parts: Vec<&str> = Vec::new();
    for part in absolute.split('/') {
        match part {
            "" | "." => {}
            ".." => drop(parts.pop()),
            part => parts.push(part),
        }
    }
    format!("/{}", parts.join("/"))
}
