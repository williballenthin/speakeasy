//! Read PE files in the way of the Windows loader.
//!
//! The headers come from the file. The sections are copied to their addresses, and the data directories are then read
//! from the mapped image, where an RVA is an index. The bytes after the last raw data of the image are zeros.
//!
//! Only headers that make a load impossible are an error. A table can have invalid entries, or point outside the
//! image. The readers of the tables log a warning for such an entry and continue with the next one.
use std::{cell::Cell, rc::Rc};

use object::{
    LittleEndian as LE, U16, U32,
    pe::{
        self, IMAGE_DIRECTORY_ENTRY_BASERELOC, IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR,
        IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT, IMAGE_DIRECTORY_ENTRY_EXPORT, IMAGE_DIRECTORY_ENTRY_IMPORT,
        IMAGE_DIRECTORY_ENTRY_RESOURCE, IMAGE_DIRECTORY_ENTRY_TLS, IMAGE_FILE_DLL, IMAGE_FILE_MACHINE_AMD64,
        IMAGE_FILE_MACHINE_I386, IMAGE_NT_OPTIONAL_HDR32_MAGIC, IMAGE_NT_OPTIONAL_HDR64_MAGIC,
        IMAGE_SCN_MEM_EXECUTE, IMAGE_SUBSYSTEM_NATIVE, ImageBaseRelocation, ImageDataDirectory,
        ImageDelayloadDescriptor, ImageDosHeader, ImageExportDirectory, ImageImportDescriptor,
        ImageNtHeaders32, ImageNtHeaders64, ImageResourceDirectoryEntry, ImageSectionHeader,
    },
    pod::Pod,
    read::{
        ReadRef,
        pe::{ImageNtHeaders, ImageOptionalHeader, ResourceDirectory, ResourceNameOrId},
    },
};

use crate::{
    bail,
    errors::{EmuError, Result},
    util::winpath,
    windows::{
        export_format::validate_forwarder,
        loaders::{
            BaseRelocation, ExportEntry, ExportKind, IMAGE_REL_BASED_ABSOLUTE, ImportEntry, ImportSource,
            ModuleType, ResourceEntry, ResourceId,
        },
    },
    winenv::arch::{ARCH_AMD64, ARCH_X86},
};

const PAGE_SIZE: u32 = 0x1000;
/// Windows does not load an image of this size or more (`MM_SIZE_OF_LARGEST_IMAGE`).
const MAX_IMAGE_SIZE: u64 = 0x7700_0000;
const MAX_SECTIONS: usize = 0x800;
const MAX_NAME_LENGTH: usize = 0x1000;
const MAX_TLS_CALLBACKS: u64 = 100;
/// Tables that contain themselves have no end. These limits are more than a valid file needs.
const MAX_IMPORTS: usize = 0x10000;
const MAX_RESOURCES: usize = 0x10000;
/// An ordinal has 16 bits.
const MAX_EXPORTS: u32 = 0x10000;

/// Test whether each character of a DLL name is valid in a file name or a path.
///
/// The name can have non-ASCII characters in the code page of the system.
fn is_valid_dll_name(name: &[u8]) -> bool {
    let is_valid =
        |c: &u8| c.is_ascii_alphanumeric() || !c.is_ascii() || b"!#$%&'()-@^_`{}~+,.;=[]:\\/".contains(c);
    !name.is_empty() && name.iter().all(is_valid)
}

/// Decode the name of an imported DLL as Latin-1, which keeps all bytes. Return `None` for an invalid name.
pub fn decode_dll_name(name: &[u8]) -> Option<String> {
    is_valid_dll_name(name).then(|| name.iter().map(|byte| char::from(*byte)).collect())
}

/// Decode the name of an imported function. Return `None` for a name that no compiler makes.
pub fn decode_function_name(name: &[u8]) -> Option<String> {
    let is_valid = |c: &u8| c.is_ascii_alphanumeric() || b"._?@$()<>".contains(c);
    (!name.is_empty() && name.iter().all(is_valid)).then(|| String::from_utf8_lossy(name).into_owned())
}

/// Read a structure. The bytes after the end of the data are zeros.
fn read<T: Pod>(data: &[u8], offset: u64) -> T {
    if let Ok(value) = data.read_at::<T>(offset) {
        return *value;
    }
    let mut bytes = vec![0; size_of::<T>()];
    if let Some(rest) = usize::try_from(offset).ok().and_then(|offset| data.get(offset..)) {
        bytes[..rest.len()].copy_from_slice(rest);
    }
    *bytes.as_slice().read_at(0).expect("the buffer has the size of the structure")
}

/// Read up to `count` items of a table. The table ends at the end of the data.
fn read_table<T: Pod>(data: &[u8], offset: u32, count: u32) -> &[T] {
    let available = data.len().saturating_sub(offset as usize) / size_of::<T>();
    data.read_slice_at(offset.into(), available.min(count as usize)).unwrap_or_default()
}

/// Read the bytes before the next NUL byte. Return `None` if the string is too long.
fn read_string(data: &[u8], offset: u64) -> Option<&[u8]> {
    let rest = usize::try_from(offset).ok().and_then(|offset| data.get(offset..)).unwrap_or_default();
    match rest.iter().take(MAX_NAME_LENGTH).position(|byte| *byte == 0) {
        Some(length) => Some(&rest[..length]),
        None => (rest.len() < MAX_NAME_LENGTH).then_some(rest),
    }
}

fn log_malformed(context: &str, problem: &str) {
    log::warn!("Skipping malformed PE {context}: {problem}");
}

/// The fields of the headers that the emulator uses, for both header sizes.
#[derive(Clone, Debug)]
pub struct Headers {
    pub machine: pe::Machine,
    pub is_dll: bool,
    pub timestamp: u32,
    pub magic: u16,
    pub entry_point: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    /// SizeOfImage rounded up to SectionAlignment, because a section can end in the rounded part.
    pub image_size: u64,
    pub headers_size: u32,
    pub subsystem: u16,
    pub dll_characteristics: u16,
    pub stack_reserve: u64,
    directories: Vec<ImageDataDirectory>,
    /// The sections, sorted by their address.
    pub sections: Vec<ImageSectionHeader>,
}

impl Headers {
    /// Parse the headers at the start of a file or of a mapped image.
    ///
    /// # Errors
    /// `EmuError::Value` if the data does not start with the headers of a PE32 or PE32+ file.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let dos: ImageDosHeader = read(data, 0);
        if dos.e_magic.get(LE) != pe::IMAGE_DOS_SIGNATURE {
            bail!(Value, "DOS header magic not found");
        }
        let offset = u64::from(dos.nt_headers_offset());
        let nt: ImageNtHeaders32 = read(data, offset);
        if nt.signature() != pe::IMAGE_NT_SIGNATURE {
            bail!(Value, "PE signature not found");
        }
        match nt.optional_header().magic() {
            IMAGE_NT_OPTIONAL_HDR32_MAGIC => Ok(Self::from_nt_headers(data, offset, &nt)),
            IMAGE_NT_OPTIONAL_HDR64_MAGIC => {
                Ok(Self::from_nt_headers::<ImageNtHeaders64>(data, offset, &read(data, offset)))
            }
            magic => bail!(Value, "Unknown optional header magic 0x{magic:x}"),
        }
    }

    fn from_nt_headers<H: ImageNtHeaders>(data: &[u8], offset: u64, nt: &H) -> Self {
        let (file, optional) = (nt.file_header(), nt.optional_header());
        // The data directories are at a fixed place, but SizeOfOptionalHeader gives the place of the section table.
        let directories = offset as u32 + size_of::<H>() as u32;
        let sections = offset as u32 + size_of::<H>() as u32 - size_of::<H::ImageOptionalHeader>() as u32
            + u32::from(file.size_of_optional_header.get(LE));
        let mut sections: Vec<ImageSectionHeader> =
            read_table(data, sections, file.number_of_sections.get(LE).into()).to_vec();
        sections.truncate(MAX_SECTIONS);
        sections.sort_by_key(|section| section.virtual_address.get(LE));
        let section_alignment = optional.section_alignment();
        Self {
            machine: file.machine.get(LE),
            is_dll: file.characteristics.get(LE).contains(IMAGE_FILE_DLL),
            timestamp: file.time_date_stamp.get(LE),
            magic: optional.magic(),
            entry_point: optional.address_of_entry_point(),
            image_base: optional.image_base(),
            section_alignment,
            file_alignment: optional.file_alignment(),
            image_size: u64::from(optional.size_of_image())
                .next_multiple_of(u64::from(section_alignment.max(1))),
            headers_size: optional.size_of_headers(),
            subsystem: optional.subsystem().0,
            dll_characteristics: optional.dll_characteristics().0,
            stack_reserve: optional.size_of_stack_reserve(),
            directories: read_table(
                data,
                directories,
                optional.number_of_rva_and_sizes().min(pe::IMAGE_NUMBEROF_DIRECTORY_ENTRIES as u32),
            )
            .to_vec(),
            sections,
        }
    }

    pub fn get_arch(&self) -> u32 {
        if self.magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC { ARCH_AMD64 } else { ARCH_X86 }
    }

    fn get_ptr_size(&self) -> u64 {
        u64::from(self.get_arch() / 8)
    }

    /// Get the RVA and the size of a data directory, or `None` if the RVA is 0.
    pub fn get_directory(&self, index: usize) -> Option<(u32, u32)> {
        let directory = self.directories.get(index)?;
        Some((directory.virtual_address.get(LE), directory.size.get(LE))).filter(|(rva, _)| *rva != 0)
    }

    fn get_section(&self, rva: u32) -> Option<&ImageSectionHeader> {
        self.sections.iter().find(|section| {
            let size = section.virtual_size.get(LE).max(section.size_of_raw_data.get(LE));
            rva.checked_sub(section.virtual_address.get(LE)).is_some_and(|offset| offset < size)
        })
    }

    /// Get the offset in the file of an RVA in a section.
    pub fn get_file_offset(&self, rva: u32) -> Option<u32> {
        let section = self.get_section(rva)?;
        (rva - section.virtual_address.get(LE)).checked_add(section.pointer_to_raw_data.get(LE))
    }

    fn is_in_image(&self, rva: u64, size: u64) -> bool {
        self.image_size.checked_sub(size).is_some_and(|last| rva <= last)
    }

    /// Copy the headers and the sections to their addresses. The result ends after the last raw data.
    fn map_image(&self, data: &[u8]) -> Vec<u8> {
        let mut parts = vec![(0, 0, self.headers_size)];
        if self.section_alignment < PAGE_SIZE {
            // Windows maps the whole file as one part.
            parts = vec![(0, 0, u32::MAX)];
        } else {
            parts.extend(self.sections.iter().filter_map(|section| {
                let (pointer, raw_size) =
                    (section.pointer_to_raw_data.get(LE), section.size_of_raw_data.get(LE));
                let size = match section.virtual_size.get(LE) {
                    0 => raw_size,
                    size => raw_size.min(size.checked_next_multiple_of(PAGE_SIZE).unwrap_or(u32::MAX)),
                };
                // Windows reads the raw data in sectors, and ignores the low bits of its offset.
                (pointer != 0).then_some((pointer as usize & !0x1FF, section.virtual_address.get(LE), size))
            }));
        }
        let contents: Vec<(usize, &[u8])> = parts
            .into_iter()
            .filter_map(|(offset, rva, size)| {
                let available = self.image_size.checked_sub(rva.into())? as usize;
                let contents = data.get(offset..)?;
                Some((rva as usize, &contents[..contents.len().min(size as usize).min(available)]))
            })
            .filter(|(_, contents)| !contents.is_empty())
            .collect();
        let size = contents.iter().map(|(rva, contents)| rva + contents.len()).max().unwrap_or(0);
        let mut mapped = vec![0; size];
        for (rva, contents) in contents {
            mapped[rva..rva + contents.len()].copy_from_slice(contents);
        }
        mapped
    }
}

/// A PE file as the Windows loader sees it.
#[derive(Clone, Debug)]
pub struct Pe {
    pub headers: Headers,
    /// The image with each section at its RVA, up to the last raw data. The rest of the image is zeros.
    pub mapped: Vec<u8>,
    pub imports: Vec<ImportEntry>,
    file_size: usize,
}

impl Pe {
    /// Map a file and read its imports.
    ///
    /// # Errors
    /// `EmuError::Value` if the file is not a PE, or its headers and sections do not fit the image.
    /// `EmuError::Input` if the file is not for x86 or x64.
    pub fn parse(data: &[u8]) -> Result<Self> {
        let headers = Headers::parse(data)?;
        let arch = headers.get_arch();
        match (headers.machine, arch) {
            (IMAGE_FILE_MACHINE_I386, ARCH_X86) | (IMAGE_FILE_MACHINE_AMD64, ARCH_AMD64) => {}
            (IMAGE_FILE_MACHINE_I386 | IMAGE_FILE_MACHINE_AMD64, _) => {
                bail!(Value, "The machine type and the optional header magic do not match");
            }
            (machine, _) => {
                let name = machine.name().and_then(|name| name.rsplit('_').next());
                let name = name.map_or_else(|| format!("0x{:x}", machine.0), str::to_lowercase);
                bail!(Input, "Unsupported architecture: {name}");
            }
        }
        let image_size = headers.image_size;
        if image_size >= MAX_IMAGE_SIZE || u128::from(headers.image_base) + u128::from(image_size) > 1 << arch
        {
            bail!(Value, "PE exceeds architecture address space");
        }
        if u64::from(headers.headers_size) > image_size {
            bail!(Value, "PE headers extend beyond the image");
        }
        // Check only the virtual size. In malware, the FileAlignment padding of the raw data can go past SizeOfImage.
        let is_outside = |section: &ImageSectionHeader| {
            let (rva, size) = (section.virtual_address.get(LE), section.virtual_size.get(LE));
            size != 0 && u64::from(rva) + u64::from(size) > image_size
        };
        if headers.sections.iter().any(is_outside) {
            bail!(Value, "PE section extends beyond the image");
        }
        let mapped = headers.map_image(data);
        let mut pe = Self { headers, mapped, imports: Vec::new(), file_size: data.len() };
        pe.imports = pe.read_imports();
        Ok(pe)
    }

    /// Get the type of the module. A driver imports a kernel module, or has the native subsystem and a paged section or
    /// no entry point.
    pub fn get_type(&self) -> ModuleType {
        const KERNEL_MODULES: [&str; 6] = ["ntoskrnl", "hal", "ndis", "bootvid", "kdcom", "win32k"];
        let is_paged = |section: &ImageSectionHeader| {
            ["page", "paged"].contains(&get_section_name(section).to_lowercase().as_str())
        };
        let headers = &self.headers;
        let is_native = headers.subsystem == IMAGE_SUBSYSTEM_NATIVE.0;
        if is_native && (headers.entry_point == 0 || headers.sections.iter().any(is_paged))
            || self.imports.iter().any(|import| {
                KERNEL_MODULES.iter().any(|module| import.dll_name.eq_ignore_ascii_case(module))
            })
        {
            ModuleType::Driver
        } else if headers.is_dll {
            ModuleType::Dll
        } else {
            ModuleType::Exe
        }
    }

    /// Test whether the file imports a .NET entry point or has a CLR header.
    pub fn is_dotnet(&self) -> bool {
        let is_entry_point = |import: &ImportEntry| {
            import.dll_name.eq_ignore_ascii_case("mscoree")
                && ["_CorExeMain", "_CorDllMain"].contains(&import.func_name.as_str())
        };
        self.imports.iter().any(is_entry_point)
            || self
                .headers
                .get_directory(IMAGE_DIRECTORY_ENTRY_COM_DESCRIPTOR)
                .is_some_and(|(_, size)| size != 0)
    }

    fn read_pointer(&self, rva: u64) -> u64 {
        if self.headers.get_arch() == ARCH_X86 {
            read::<U32<LE>>(&self.mapped, rva).get(LE).into()
        } else {
            read::<object::U64<LE>>(&self.mapped, rva).get(LE)
        }
    }

    /// Get the import descriptors. The table ends at the first one without a Name or a FirstThunk.
    fn get_import_descriptors(&self) -> impl Iterator<Item = ImageImportDescriptor> {
        let directory = self.headers.get_directory(IMAGE_DIRECTORY_ENTRY_IMPORT);
        let count = if directory.is_some() { MAX_IMPORTS } else { 0 };
        let start = directory.map_or(0, |(rva, _)| u64::from(rva));
        (0..count)
            .map(move |index| {
                let offset = index * size_of::<ImageImportDescriptor>();
                read::<ImageImportDescriptor>(&self.mapped, start + offset as u64)
            })
            .take_while(|entry| entry.name.get(LE) != 0 && entry.first_thunk.get(LE) != 0)
    }

    /// Read the static imports and the delay imports. A descriptor that points outside the image ends its table, because
    /// the rest of the table is probably not valid either.
    fn read_imports(&self) -> Vec<ImportEntry> {
        let mut imports = Vec::new();
        let mut budget = MAX_IMPORTS;
        let headers = &self.headers;
        for descriptor in self.get_import_descriptors() {
            let (name, iat) = (descriptor.name.get(LE), descriptor.first_thunk.get(LE));
            if !headers.is_in_image(name.into(), 1) || !headers.is_in_image(iat.into(), 1) {
                log_malformed("import table", "A descriptor points outside the image");
                break;
            }
            // Windows reads the names from the IAT if OriginalFirstThunk is not the RVA of a table.
            let names = Some(descriptor.original_first_thunk.get(LE))
                .filter(|rva| *rva >= headers.headers_size && headers.is_in_image((*rva).into(), 1))
                .unwrap_or(iat);
            self.read_thunks(
                ImportSource::Static,
                name.into(),
                names.into(),
                iat.into(),
                &mut budget,
                &mut imports,
            );
        }
        let Some((rva, _)) = headers.get_directory(IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT) else {
            return imports;
        };
        for index in 0..MAX_IMPORTS {
            let offset = index * size_of::<ImageDelayloadDescriptor>();
            let descriptor: ImageDelayloadDescriptor = read(&self.mapped, u64::from(rva) + offset as u64);
            if descriptor.dll_name_rva.get(LE) == 0 {
                break;
            }
            // Old x86 descriptors have virtual addresses.
            let base = if descriptor.attributes.get(LE) & 1 == 0 { headers.image_base } else { 0 };
            let [name, names, iat] = [
                descriptor.dll_name_rva,
                descriptor.import_name_table_rva,
                descriptor.import_address_table_rva,
            ]
            .map(|field| u64::from(field.get(LE)).wrapping_sub(base));
            if ![name, names, iat].iter().all(|rva| headers.is_in_image(*rva, 1)) {
                log_malformed("delay import table", "A descriptor points outside the image");
                break;
            }
            self.read_thunks(ImportSource::Delay, name, names, iat, &mut budget, &mut imports);
        }
        imports
    }

    /// Read the imports of one DLL. `name`, `names` and `iat` are the RVAs of the DLL name and of the two thunk tables.
    fn read_thunks(
        &self,
        source: ImportSource,
        name: u64,
        names: u64,
        iat: u64,
        budget: &mut usize,
        imports: &mut Vec<ImportEntry>,
    ) {
        let ptr_size = self.headers.get_ptr_size();
        let dll = read_string(&self.mapped, name).and_then(decode_dll_name);
        let dll = dll.as_deref().map(|dll| winpath::split_extension(dll).0).filter(|dll| !dll.is_empty());
        let Some(dll) = dll else {
            return log_malformed(&format!("{source} import descriptor"), "Invalid imported DLL name");
        };
        for offset in (0..).step_by(ptr_size as usize) {
            let slot = iat + offset;
            let thunk = self.read_pointer(names + offset);
            if thunk == 0 {
                return;
            }
            if *budget == 0 || !self.headers.is_in_image(slot, ptr_size) {
                return log_malformed(&format!("{source} import table"), "The table has no end in the image");
            }
            *budget -= 1;
            let func_name = if thunk >> (self.headers.get_arch() - 1) != 0 {
                Some(format!("ordinal_{}", thunk as u16))
            } else {
                // The name follows a 16-bit hint.
                read_string(&self.mapped, thunk + 2).and_then(decode_function_name)
            };
            match func_name {
                Some(func_name) => {
                    imports.push(ImportEntry {
                        iat_address: slot,
                        dll_name: dll.to_owned(),
                        func_name,
                        source,
                    });
                }
                None => {
                    log_malformed(&format!("{source} import entry"), "Invalid imported function name");
                }
            }
        }
    }

    /// Read the exports: first the named ones in the order of their names, then the others in the order of their ordinals.
    pub fn read_exports(&self) -> Vec<ExportEntry> {
        let mut exports = Vec::new();
        let Some((rva, size)) = self.headers.get_directory(IMAGE_DIRECTORY_ENTRY_EXPORT) else {
            return exports;
        };
        let table: ImageExportDirectory = read(&self.mapped, rva.into());
        let functions: &[U32<LE>] = read_table(
            &self.mapped,
            table.address_of_functions.get(LE),
            table.number_of_functions.get(LE).min(MAX_EXPORTS),
        );
        let name_count = table.number_of_names.get(LE).min(MAX_EXPORTS);
        let names: &[U32<LE>] = read_table(&self.mapped, table.address_of_names.get(LE), name_count);
        let indexes: &[U16<LE>] =
            read_table(&self.mapped, table.address_of_name_ordinals.get(LE), name_count);

        let mut add_export = |name: Option<Rc<str>>, index: usize| {
            let address = functions[index].get(LE);
            if address == 0 {
                return;
            }
            match self.get_export_target(address, rva, size) {
                Ok((kind, forwarder)) => exports.push(ExportEntry {
                    name,
                    address: address.into(),
                    ordinal: table.base.get(LE).wrapping_add(index as u32),
                    kind,
                    forwarder,
                }),
                Err(error) => log_malformed("export entry", &error.to_string()),
            }
        };
        let mut is_named = vec![false; functions.len()];
        for (name, index) in names.iter().zip(indexes) {
            let index = usize::from(index.get(LE));
            let Some(name) = read_string(&self.mapped, name.get(LE).into()).filter(|name| !name.is_empty())
            else {
                continue;
            };
            if let Some(is_named) = is_named.get_mut(index) {
                *is_named = true;
                add_export(Some(String::from_utf8_lossy(name).into()), index);
            }
        }
        for index in (0..functions.len()).filter(|index| !is_named[*index]) {
            add_export(None, index);
        }
        exports
    }

    /// Get the kind of an export and its forwarder string. The address of a forwarder is in the export directory.
    fn get_export_target(
        &self,
        address: u32,
        directory: u32,
        size: u32,
    ) -> Result<(ExportKind, Option<Rc<str>>)> {
        if !self.headers.is_in_image(address.into(), 1) {
            bail!(Value, "Export target lies outside the image");
        }
        if address.checked_sub(directory).is_some_and(|offset| offset < size) {
            let Some(forwarder) = read_string(&self.mapped, address.into()) else {
                bail!(Value, "Unterminated forwarder within export directory");
            };
            let forwarder = String::from_utf8_lossy(forwarder);
            // The image can write the forwarder string at run time, so an empty string is valid.
            if !forwarder.is_empty() {
                validate_forwarder(&forwarder).map_err(EmuError::Value)?;
            }
            return Ok((ExportKind::Function, Some(forwarder.into())));
        }
        let is_data = self
            .headers
            .get_section(address)
            .is_some_and(|section| !section.characteristics.get(LE).contains(IMAGE_SCN_MEM_EXECUTE));
        Ok((if is_data { ExportKind::Data } else { ExportKind::Function }, None))
    }

    /// Read the base relocations, or return `None` if the file has no valid relocation table.
    ///
    /// The result is empty for a table that has only padding entries. The image can then load at each base.
    pub fn read_relocations(&self) -> Option<Vec<BaseRelocation>> {
        const HEADER_SIZE: u32 = size_of::<ImageBaseRelocation>() as u32;
        let (mut rva, mut left) = self.headers.get_directory(IMAGE_DIRECTORY_ENTRY_BASERELOC)?;
        let mut relocations = None;
        while left >= HEADER_SIZE {
            let block: ImageBaseRelocation = read(&self.mapped, rva.into());
            let (page, size) = (block.virtual_address.get(LE), block.size_of_block.get(LE));
            if size < HEADER_SIZE || size > left || !self.headers.is_in_image(page.into(), 1) {
                break;
            }
            let entries: &[U16<LE>] =
                read_table(&self.mapped, rva.saturating_add(HEADER_SIZE), (size - HEADER_SIZE) / 2);
            relocations.get_or_insert_with(Vec::new).extend(
                entries
                    .iter()
                    .map(|entry| entry.get(LE))
                    .map(|entry| BaseRelocation {
                        rva: page + u32::from(entry & 0xFFF),
                        r#type: (entry >> 12) as u8,
                    })
                    .filter(|entry| entry.r#type != IMAGE_REL_BASED_ABSOLUTE),
            );
            left -= size;
            rva = rva.saturating_add(size);
        }
        relocations
    }

    /// Get the RVA of the TLS directory and the RVAs of the TLS callbacks.
    pub fn read_tls(&self) -> (Option<u64>, Vec<u64>) {
        let (headers, ptr_size) = (&self.headers, self.headers.get_ptr_size());
        let directory = headers
            .get_directory(IMAGE_DIRECTORY_ENTRY_TLS)
            .map(|(rva, _)| u64::from(rva))
            .filter(|rva| headers.is_in_image(*rva, 4 * ptr_size + 8));
        let mut callbacks = Vec::new();
        // AddressOfCallBacks is the fourth pointer. It and the callbacks are VAs at the preferred base.
        let array = directory.map_or(0, |rva| self.read_pointer(rva + 3 * ptr_size));
        if array == 0 {
            return (directory, callbacks);
        }
        for index in 0..MAX_TLS_CALLBACKS {
            let slot = array.wrapping_sub(headers.image_base).wrapping_add(index * ptr_size);
            if !headers.is_in_image(slot, ptr_size) {
                log_malformed("TLS callbacks", "TLS callback array lies outside the image");
                break;
            }
            match self.read_pointer(slot) {
                0 => break,
                callback => callbacks.push(callback.wrapping_sub(headers.image_base)),
            }
        }
        (directory, callbacks)
    }

    /// Read the resources in the three levels of directories: type, name and language.
    pub fn read_resources(&self) -> Vec<ResourceEntry> {
        let mut resources = Vec::new();
        let Some((rva, _)) = self.headers.get_directory(IMAGE_DIRECTORY_ENTRY_RESOURCE) else {
            return resources;
        };
        let directory = ResourceDirectory::new(self.mapped.get(rva as usize..).unwrap_or_default());
        // Directories can contain themselves or each other, so limit the entries and the length of their names.
        let budget = Cell::new(MAX_RESOURCES);
        let spend = |cost: usize| {
            budget.set(budget.get().saturating_sub(cost));
            budget.get() != 0
        };
        let get_id = |entry: &ImageResourceDirectoryEntry| match entry.name_or_id() {
            ResourceNameOrId::Id(id) => ResourceId::Id(id.into()),
            ResourceNameOrId::Name(name) => {
                let units = name.data(directory).unwrap_or_default();
                spend(units.len() / 64);
                let units: Vec<u16> = units.iter().map(|unit| unit.get(LE)).collect();
                ResourceId::Name(String::from_utf16_lossy(&units))
            }
        };
        let get_entries = |entry: &ImageResourceDirectoryEntry| {
            let table = entry.data(directory).ok().and_then(|data| data.table());
            table.map(|table| table.entries).unwrap_or_default()
        };
        let types = directory.root().map(|table| table.entries).unwrap_or_default();
        for type_entry in types.iter().take_while(|_| spend(1)) {
            let type_id = get_id(type_entry);
            for name_entry in get_entries(type_entry).iter().take_while(|_| spend(1)) {
                let id = get_id(name_entry);
                for language in get_entries(name_entry).iter().take_while(|_| spend(1)) {
                    let Some(data) = language.data(directory).ok().and_then(|data| data.data()) else {
                        continue;
                    };
                    resources.push(ResourceEntry {
                        id: id.clone(),
                        data_rva: data.offset_to_data.get(LE),
                        size: data.size.get(LE),
                        type_id: type_id.clone(),
                        entry_rva: u64::from(rva) + u64::from(language.data_offset()),
                        lang_id: language.name_or_id().id().unwrap_or_default().into(),
                    });
                }
            }
        }
        resources
    }

    /// Get the reasons why Windows does not load the file, although the emulator can.
    pub fn get_problems(&self) -> Vec<String> {
        let headers = &self.headers;
        let image_size = headers.image_size;
        let mut problems = Vec::new();
        if u64::from(headers.entry_point) >= image_size {
            problems.push(format!(
                "entry point RVA 0x{:x} is outside the image (size 0x{image_size:x})",
                headers.entry_point
            ));
        }
        // The loader maps raw data only up to VirtualSize, and files often end inside the FileAlignment padding of the
        // last section.
        let file_end = (self.file_size as u64).next_multiple_of(headers.file_alignment.max(1).into());
        let is_truncated = |section: &&ImageSectionHeader| {
            let size = match (section.virtual_size.get(LE), section.size_of_raw_data.get(LE)) {
                (0, raw_size) => raw_size,
                (virtual_size, raw_size) => raw_size.min(virtual_size),
            };
            size != 0 && u64::from(section.pointer_to_raw_data.get(LE)) + u64::from(size) > file_end
        };
        let truncated: Vec<String> =
            headers.sections.iter().filter(is_truncated).map(get_section_name).collect();
        if !truncated.is_empty() {
            problems.push(format!(
                "section raw data is past the end of the file (size 0x{:x}): {}",
                self.file_size,
                truncated.join(", ")
            ));
        }
        match headers.get_directory(IMAGE_DIRECTORY_ENTRY_IMPORT) {
            Some((rva, _)) if u64::from(rva) >= image_size => problems
                .push(format!("import directory RVA 0x{rva:x} is outside the image (size 0x{image_size:x})")),
            _ => problems.extend(self.get_import_descriptor_problem()),
        }
        for problem in &problems {
            log::warn!("Invalid PE image: {problem}");
        }
        problems
    }

    /// Get the first field of the import descriptors that points outside the image.
    fn get_import_descriptor_problem(&self) -> Option<String> {
        let image_size = self.headers.image_size;
        self.get_import_descriptors().enumerate().find_map(|(index, descriptor)| {
            let fields = [
                ("DLL name", descriptor.name),
                ("import name table", descriptor.original_first_thunk),
                ("IAT", descriptor.first_thunk),
            ];
            let (name, rva) = fields
                .map(|(name, rva)| (name, rva.get(LE)))
                .into_iter()
                .find(|(_, rva)| u64::from(*rva) >= image_size)?;
            Some(format!(
                "{name} RVA 0x{rva:x} of import descriptor {index} is outside the image (size 0x{image_size:x})"
            ))
        })
    }
}

pub fn get_section_name(section: &ImageSectionHeader) -> String {
    String::from_utf8_lossy(section.raw_name()).into_owned()
}
