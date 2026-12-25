//! The Windows structures of the machine, the images in memory and the exports.
use std::{
    collections::{BTreeMap, HashSet},
    ops::Range,
};

use indexmap::IndexMap;

use crate::{
    artifacts::get_sha256,
    bail,
    binemu::{decode_unicode_string, find_ansi_strings, find_unicode_strings},
    common::{PERM_MEM_READ, PERM_MEM_RWX, PERM_MEM_WRITE},
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::{ALLOCATION_GRANULARITY, MapOptions, PAGE_SIZE, RegionProtection, get_protection_regions},
    pe::Pe,
    profiler::{InputMetadata, Run},
    report::{Arch, ErrorInfo, ErrorType, FileType},
    shared::Shared,
    util::winpath,
    windows::{
        api_image::ApiModuleLoader,
        api_registry::{ApiEntry, SymbolRef, module_name},
        common::{
            EMU_RESERVED, EMU_RESERVED_END, GDT_ACCESS_BITS, GDT_FLAGS, START_TICK_COUNT, TEB_ADDRESS_AMD64,
            TEB_ADDRESS_X86, get_dll_hosts, normalize_dll_name,
        },
        export_manifest::get_ordinal_name,
        fileman::FileManager,
        loaders::{
            ExportEntry, ExportKind, ImageSource, LoadedImage, ModuleType, RuntimeModule, is_dep_enabled,
            make_pe_image, relocate_image,
        },
        mapped_imports::get_import_slots,
        objman::{Process, Thread},
        win32::read_host_file,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{api::setup_callback, sigdb, winapi},
        arch::{self, ARCH_AMD64, ARCH_X86},
        codepage::decode_ansi,
        defs::windows::windows as windefs,
    },
};

/// The most exported functions of a DLL that the emulator runs.
const MAX_EXPORTS_TO_EMULATE: usize = 32;

/// The most bytes of static TLS data of a module.
const TLS_TEMPLATE_MAX: u64 = 0x100_0000;

/// The base of the synthetic modules that have no base in the config.
const DEFAULT_MODULE_BASE: u64 = 0x6F00_0000;

/// Get the exported functions to run, as lists of the exports at one address.
///
/// The result has at most `MAX_EXPORTS_TO_EMULATE` lists, in the order of their first export. DllMain runs as the DLL
/// entry, and data exports and forwarders are not code of the module, so they do not count toward the limit. The exports at
/// one address run the same code, so the caller runs only one export of each list.
pub fn get_export_aliases(exports: &[ExportEntry]) -> Vec<Vec<ExportEntry>> {
    let mut aliases: IndexMap<u64, Vec<ExportEntry>> = IndexMap::new();
    for export in exports {
        if export.name.as_deref() != Some("DllMain")
            && export.kind != ExportKind::Data
            && export.forwarder.is_none()
        {
            aliases.entry(export.address).or_default().push(export.clone());
        }
    }
    if aliases.len() > MAX_EXPORTS_TO_EMULATE {
        log::info!("running the first {MAX_EXPORTS_TO_EMULATE} of {} exported functions", aliases.len());
    }
    aliases.into_values().take(MAX_EXPORTS_TO_EMULATE).collect()
}

/// Get the type of a module from the extension of its path.
fn get_module_type(path: &str) -> ModuleType {
    match winpath::split_extension(path).1.to_lowercase().as_str() {
        ".exe" => ModuleType::Exe,
        ".sys" => ModuleType::Driver,
        _ => ModuleType::Dll,
    }
}

/// Merge the permissions of single pages, by offset, into ranges of adjacent pages with equal permissions.
fn get_page_protection_runs(page_perms: &BTreeMap<u64, u32>) -> Vec<RegionProtection> {
    let mut runs: Vec<RegionProtection> = Vec::new();
    for (&offset, &perms) in page_perms {
        match runs.last_mut() {
            Some(last) if last.perms == perms && last.offset + last.size == offset => last.size += PAGE_SIZE,
            _ => runs.push(RegionProtection { offset, size: PAGE_SIZE, perms }),
        }
    }
    runs
}

/// Get the protections of the parts of an image map. The headers are read-only.
///
/// The headers and the first section can share a page. A later part overrides an earlier part on that page.
fn get_section_protections(image: &LoadedImage) -> Vec<RegionProtection> {
    let first_rva = image.sections.iter().map(|section| section.virtual_address).min();
    let Some(first_rva) = first_rva.filter(|_| image.module_type != ModuleType::Shellcode) else {
        return Vec::new();
    };
    let mut protections = Vec::new();
    if first_rva != 0 {
        let size = first_rva.next_multiple_of(PAGE_SIZE);
        protections.push(RegionProtection { offset: 0, size, perms: PERM_MEM_READ });
    }
    // Sections can be smaller than a page, and two sections can share a page. Merge the permissions of each page, so that a
    // small read-only section does not remove the write or execute permission of an earlier section on the same page.
    let mut page_perms = BTreeMap::new();
    for section in &image.sections {
        let start = section.virtual_address & !(PAGE_SIZE - 1);
        let end = (section.virtual_address + section.virtual_size).next_multiple_of(PAGE_SIZE);
        for page in (start..end).step_by(PAGE_SIZE as usize) {
            *page_perms.entry(page).or_insert(0) |= section.perms;
        }
    }
    protections.extend(get_page_protection_runs(&page_perms));
    protections
}

impl WindowsEmulator {
    /// Get a free range for an allocation outside the reserved range.
    ///
    /// The emulator keeps the reserved range unmapped, so that a return to the return hook faults.
    pub fn get_valid_ranges(
        &self,
        size: u64,
        address: Option<u64>,
        alignment: Option<u64>,
    ) -> Result<(u64, u64)> {
        let (base, total) = self.find_valid_range(size, address, alignment)?;
        if base < EMU_RESERVED_END && base.saturating_add(total) > EMU_RESERVED {
            return self.find_valid_range(size, Some(EMU_RESERVED_END), alignment);
        }
        Ok((base, total))
    }

    // KUSER_SHARED_DATA

    /// Map KUSER_SHARED_DATA at its user mode address and its kernel mode address, and write its data.
    pub(crate) fn setup_user_shared_data(&mut self) -> Result<()> {
        const TAG: &str = "emu.struct.KUSER_SHARED_DATA";
        // The user mode address is the same on x86 and x64. On x64, the last address is the kernel address without its
        // upper 12 bits.
        let bases: &[u64] = if self.is_x64() {
            &[0x7FFE_0000, 0xFFFF_F780_0000_0000, 0x000F_F780_0000_0000]
        } else {
            &[0x7FFE_0000, 0xFFDF_0000]
        };
        let data = self.build_user_shared_data();
        self.user_shared_data_bases.clear();
        for &base in bases {
            match self.get_address_map(base) {
                // Another mapping uses this address. A second map fails and stops the kernel mode load, and a write changes
                // the data of the other mapping.
                Some(map) if !map.borrow().get_tag().starts_with(TAG) => continue,
                Some(_) => {}
                None => {
                    self.mem_map(
                        PAGE_SIZE,
                        MapOptions { base: Some(base), tag: Some(TAG), ..Default::default() },
                    )?;
                }
            }
            self.mem_write(base, &data)?;
            self.user_shared_data_bases.push(base);
        }
        Ok(())
    }

    /// Write the time fields for the tick count `tick_ms` to each mapped copy of KUSER_SHARED_DATA.
    pub fn update_user_shared_time(&mut self, tick_ms: u64) -> Result<()> {
        let mut data = vec![0; 0x400];
        self.pack_user_shared_time(&mut data, tick_ms);
        for base in self.user_shared_data_bases.clone() {
            self.mem_write(base + 0x008, &data[0x008..0x020])?;
            self.mem_write(base + 0x320, &data[0x320..0x32C])?;
        }
        Ok(())
    }

    fn pack_user_shared_time(&self, data: &mut [u8], tick_ms: u64) {
        // KSYSTEM_TIME {LowPart, High1Time, High2Time}
        let mut pack = |offset: usize, value: i64| {
            let low = (value as u32).to_le_bytes();
            let high = ((value >> 32) as u32).to_le_bytes();
            data[offset..offset + 12].copy_from_slice(&[low, high, high].concat());
        };
        let interrupt_time = tick_ms as i64 * 10000;
        let system_time = self.start_time + (tick_ms as i64 - START_TICK_COUNT as i64) * 10000;
        pack(0x008, interrupt_time);
        pack(0x014, system_time);
        pack(0x320, tick_ms as i64);
    }

    /// Get the IMAGE_FILE_MACHINE value of the emulated host, which matches the guest architecture.
    pub fn get_native_machine(&self) -> u16 {
        let machine =
            if self.is_x64() { windefs::IMAGE_FILE_MACHINE_AMD64 } else { windefs::IMAGE_FILE_MACHINE_I386 };
        machine as u16
    }

    fn build_user_shared_data(&self) -> Vec<u8> {
        let mut data = vec![0; 0x400];
        // TickCountMultiplier is 1.0 in 8.24 fixed point, so TickCount counts milliseconds.
        self.pack_user_shared_time(&mut data, START_TICK_COUNT);
        let mut put = |offset: usize, bytes: &[u8]| data[offset..offset + bytes.len()].copy_from_slice(bytes);
        put(0x004, &(1u32 << 24).to_le_bytes());
        // ImageNumberLow, ImageNumberHigh
        let machine = self.get_native_machine().to_le_bytes();
        put(0x02C, &machine);
        put(0x02E, &machine);
        // NtSystemRoot: WCHAR[260] that ends with a NUL, without a trailing backslash, as in C:\Windows
        let root: String = self.get_system_root().trim_end_matches('\\').chars().take(259).collect();
        put(0x030, &crate::winenv::codepage::encode_utf16(&root));
        let version = &self.config.system.os_ver;
        // NtBuildNumber, a reserved field before Windows 10
        put(0x260, &(version.build.unwrap_or(0) as u32).to_le_bytes());
        // NtProductType: NtProductWinNt, and ProductTypeIsValid: TRUE
        put(0x264, &1u32.to_le_bytes());
        put(0x268, &[1]);
        // NtMajorVersion, NtMinorVersion
        put(0x26C, &(version.major.unwrap_or(0) as u32).to_le_bytes());
        put(0x270, &(version.minor.unwrap_or(0) as u32).to_le_bytes());
        // QpcFrequency
        put(0x3B8, &10_000_000u64.to_le_bytes());
        data
    }

    // Segments

    /// Map the GDT and the TEB segment, and load the segment registers.
    ///
    /// The guest reads the TEB through FS on x86 and through GS on x64.
    pub(crate) fn setup_gdt(&mut self) -> Result<()> {
        const GDT_SIZE: u64 = 0x1000;
        const SEGMENT_SIZE: u64 = 0x1000;
        const ENTRY_SIZE: u64 = 8;
        const NUM_GDT_ENTRIES: u64 = 31;
        const LIMIT: u64 = 0xFFFF_F000;
        const DATA: u64 = GDT_ACCESS_BITS::Data | GDT_ACCESS_BITS::DataWritable;

        // The format of a descriptor: https://wiki.osdev.org/Global_Descriptor_Table
        let make_entry = |base: u64, access: u64, limit: u64| {
            let access = access | GDT_ACCESS_BITS::PresentBit | GDT_ACCESS_BITS::DirectionConformingBit;
            let entry = (limit & 0xFFFF)
                | (base & 0xFF_FFFF) << 16
                | (access & 0xFF) << 40
                | (limit >> 16 & 0xFF) << 48
                | (GDT_ACCESS_BITS::ProtMode32 & 0xFF) << 52
                | (base >> 24 & 0xFF) << 56;
            entry.to_le_bytes()
        };
        let create_selector = |index: u64, flags: u64| flags | index << 3;

        // x86 user mode uses the selectors of native 32-bit Windows: CS 0x1B, DS, ES and SS 0x23, FS 0x3B.
        let is_native_x86 = self.arch == ARCH_X86 && !self.is_kernel_mode;
        let (data_index, code_index, fs_index) = if is_native_x86 { (4, 3, 7) } else { (16, 17, 19) };

        let map_segment = |emu: &mut Self, size: u64, address: Option<u64>, tag: &str| {
            let (base, size) = emu.get_valid_ranges(size, address, None)?;
            emu.mem_map(size, MapOptions { base: Some(base), tag: Some(tag), ..Default::default() })?;
            Ok::<_, EmuError>((base, size))
        };
        let (gdt, _) = map_segment(self, GDT_SIZE, None, "emu.gdt")?;
        map_segment(self, SEGMENT_SIZE, None, "emu.segment.gdt")?;
        let teb_size = crate::winenv::defs::nt::ntoskrnl::TEB::new(self.ptr_size).sizeof() as u64;

        self.mem_write(gdt + data_index * ENTRY_SIZE, &make_entry(0, DATA | GDT_ACCESS_BITS::Ring3, LIMIT))?;
        let code = GDT_ACCESS_BITS::Code | GDT_ACCESS_BITS::CodeReadable | GDT_ACCESS_BITS::Ring3;
        self.mem_write(gdt + code_index * ENTRY_SIZE, &make_entry(0, code, LIMIT))?;

        self.emu_eng.set_gdtr(gdt, (NUM_GDT_ENTRIES * ENTRY_SIZE - 1) as u32);
        let selector = create_selector(data_index, GDT_FLAGS::Ring3);
        self.reg_write(arch::X86_REG_DS, selector);
        if is_native_x86 {
            self.reg_write(arch::X86_REG_ES, selector);
        }
        self.reg_write(arch::X86_REG_CS, create_selector(code_index, GDT_FLAGS::Ring3));
        self.reg_write(arch::X86_REG_SS, selector);

        let is_user_mode = !self.is_kernel_mode;
        self.emu_eng.set_user_mode(is_user_mode && self.config.exceptions.dispatch);
        if self.arch == ARCH_X86 {
            // The guest reads the TEB through FS, for example the PEB pointer at fs:[0x30]
            let address = is_user_mode.then_some(TEB_ADDRESS_X86);
            let (base, _) = map_segment(self, teb_size, address, "emu.segment.fs")?;
            let entry = make_entry(base, DATA | GDT_ACCESS_BITS::Ring3, LIMIT);
            self.mem_write(gdt + fs_index * ENTRY_SIZE, &entry)?;
            self.reg_write(arch::X86_REG_FS, create_selector(fs_index, GDT_FLAGS::Ring3));
            (self.fs_addr, self.gs_addr) = (base, 0);
        } else {
            // The guest reads the TEB through GS, for example the PEB pointer at gs:[0x60]
            let address = is_user_mode.then_some(TEB_ADDRESS_AMD64);
            let (base, size) = map_segment(self, teb_size, address, "emu.segment.gs")?;
            let entry = make_entry(base, DATA | GDT_ACCESS_BITS::Ring3, size);
            self.mem_write(gdt + 15 * ENTRY_SIZE, &entry)?;
            self.reg_write(arch::X86_REG_GS, create_selector(15, GDT_FLAGS::Ring3));
            (self.fs_addr, self.gs_addr) = (0, base);
        }
        Ok(())
    }

    // The PEB, the TEB and TLS

    /// Initialize the PEB of `process`. For the current process, write the PEB pointer.
    pub(crate) fn init_peb(
        &mut self,
        modules: &[Shared<RuntimeModule>],
        process: &Shared<Process>,
    ) -> Result<()> {
        process.borrow_mut().init_peb(self, modules)?;
        if self.get_current_process().as_ref() == Some(process) {
            let peb = process.borrow().peb.address;
            self.write_ptr(self.peb_addr, peb)?;
        }
        Ok(())
    }

    /// Initialize the TEB of `thread` at the base of the FS or GS segment, with the PEB at `peb`.
    ///
    /// All threads use the same TEB memory. Before the emulator writes the TEB of `thread`, it reads the memory back into the
    /// TEB of the thread that used it before. Thus each thread keeps the values that the guest wrote, such as the last error.
    pub(crate) fn init_teb(&mut self, thread: &Shared<Thread>, peb: u64) -> Result<()> {
        if let Some(previous) = self.teb_thread.clone() {
            previous.borrow_mut().get_teb(self)?;
        }
        let address = if self.is_x64() { self.gs_addr } else { self.fs_addr };
        thread.borrow_mut().init_teb(self, address, peb)?;
        self.teb_thread = Some(thread.clone());
        Ok(())
    }

    /// Copy the static TLS data of the module of the current run to `thread`. Call this after `init_teb`.
    pub(crate) fn init_tls(&mut self, thread: &Shared<Thread>) -> Result<()> {
        let start = self.curr_run.as_ref().and_then(|run| run.borrow().start_addr);
        let Some(module) = start.and_then(|start| self.get_mod_from_addr(start)) else { return Ok(()) };
        let (directory, name) = {
            let module = module.borrow();
            let name = winpath::file_stem(&module.emu_path).to_owned();
            (module.image.tls_directory, name)
        };
        if let Some(directory) = directory.filter(|directory| *directory != 0) {
            let data = self.read_tls_template(directory);
            thread.borrow_mut().init_tls(self, &data, &name)?;
        }
        Ok(())
    }

    /// Get the static TLS data of a module from its IMAGE_TLS_DIRECTORY at `directory`.
    ///
    /// Set the TLS index of the module to 0. A directory with an invalid or too large range gives empty data.
    pub(crate) fn read_tls_template(&mut self, directory: u64) -> Vec<u8> {
        let ptr_size = self.ptr_size;
        let Ok(fields) = self.mem_read(directory, 4 * ptr_size + 4) else { return Vec::new() };
        let get = |index: usize| {
            let end = (index * ptr_size + ptr_size).min(fields.len());
            fields[index * ptr_size..end].iter().rev().fold(0u64, |value, byte| value << 8 | *byte as u64)
        };
        let (start, end, index_address, mut zero_fill) = (get(0), get(1), get(2), get(4));
        let mut size = end.saturating_sub(start);
        if size.saturating_add(zero_fill) > TLS_TEMPLATE_MAX {
            (size, zero_fill) = (0, 0);
        }
        let mut data =
            if size > 0 { self.mem_read(start, size as usize).unwrap_or_default() } else { Vec::new() };
        if index_address != 0 && self.mem_write(index_address, &[0; 4]).is_err() {
            log::debug!("the TLS index at 0x{index_address:x} is not writable");
        }
        data.resize(data.len() + zero_fill as usize, 0);
        data
    }

    // Images

    /// Bind the imports of a PE that the guest mapped itself, for example by process hollowing.
    ///
    /// Bind each valid IAT slot, and skip the invalid slots. If OriginalFirstThunk is zero, the IAT can have addresses that
    /// this method bound in an earlier call. The emulator records its bindings, so that it skips these slots and does not
    /// read their addresses as RVAs.
    pub fn ensure_pe_import_hooks(&mut self, base: u64) {
        if let Err(error) = self.bind_mapped_imports(base) {
            log::warn!("invalid injected PE import table at 0x{base:x}: {error}");
        }
    }

    fn bind_mapped_imports(&mut self, base: u64) -> Result<()> {
        let ptr_size = self.ptr_size;
        let mut pending = Vec::new();
        let slots = get_import_slots(&mut |address, size| self.mem_read(address, size), base, ptr_size)?;
        let Some(mut slots) = slots else { return Ok(()) };
        while let Some(slot) = slots.next(&mut |address, size| self.mem_read(address, size)) {
            match self.module_loader.import_bindings.get(&slot.iat) {
                Some(bound) if *bound == slot.current => continue,
                // The guest changed an entry that the emulator bound. Keep the value of the guest, unless the guest wrote
                // back the original value from the ILT.
                Some(_) if !slot.has_ilt || slot.current != slot.thunk => continue,
                _ => {}
            }
            if slot.is_bound_externally() {
                continue;
            }
            let address =
                slot.get_reference(&mut |address, size| self.mem_read(address, size)).and_then(|reference| {
                    self.get_import_address(&slot.dll, &SymbolRef::from(reference.as_str()))
                });
            match address {
                Ok(address) => pending.push((slot.iat, address)),
                Err(error) => log::warn!("skipping injected PE import slot at 0x{:x}: {error}", slot.iat),
            }
        }
        for (iat, address) in &pending {
            self.write_ptr(*iat, *address)?;
        }
        self.module_loader.import_bindings.extend(pending);
        Ok(())
    }

    fn get_import_address(&mut self, dll: &str, reference: &SymbolRef) -> Result<u64> {
        let address = self.get_proc(dll, reference)?;
        if address == 0 {
            bail!(Windows, "unresolved import {dll}!{reference}");
        }
        if self.ptr_size == 4 && address >> 32 != 0 {
            bail!(Value, "import address does not fit pointer size");
        }
        Ok(address)
    }

    /// Record the metadata of the input file in the report.
    pub(crate) fn set_input_metadata(&mut self, pe: &Pe, path: Option<&str>, data: &[u8]) {
        let get_absolute_path =
            |path: &str| std::path::absolute(path).map_or(path.into(), |path| path.to_string_lossy().into());
        let metadata = InputMetadata {
            path: path.map(get_absolute_path),
            sha256: Some(get_sha256(data)),
            size: Some(data.len() as u64),
            arch: get_report_arch(pe.headers.get_arch()),
            file_type: Some(match pe.get_type() {
                ModuleType::Driver => FileType::Driver,
                ModuleType::Dll => FileType::Dll,
                _ => FileType::Exe,
            }),
            emu_version: self.get_emu_version().to_owned(),
            os_run: self.get_osver_string(),
            ..Default::default()
        };
        self.add_input_metadata(metadata);
    }

    pub(crate) fn add_input_metadata(&mut self, metadata: InputMetadata) {
        self.input = Shared::new(metadata);
        self.profiler.add_input_metadata(self.input.clone());
    }

    /// Get ANSI and Unicode strings from emulated memory, with their offsets.
    ///
    /// In the image of a guest module, get only the strings that contain a byte that changed after the load.
    pub fn get_mem_strings(&mut self) -> Result<(Vec<(usize, String)>, Vec<(usize, String)>)> {
        let (mut ansi_strings, mut unicode_strings) = self.get_mem_strings_of_maps()?;
        for module in self.modules.clone() {
            let module = module.borrow();
            let Some(loaded) = &module.loaded_data else { continue };
            // The guest can unmap its image and allocate new memory at the same base. That memory is not the image.
            let is_image = self.get_address_map(module.base).is_some_and(|map| {
                let map = map.borrow();
                map.base == module.base && map.get_tag().starts_with("emu.module.")
            });
            if !is_image {
                continue;
            }
            let data = self.mem_read(module.base, loaded.len())?;
            if data == *loaded {
                continue;
            }
            let is_changed = |range: &Range<usize>| data[range.clone()] != loaded[range.clone()];
            let ansi = find_ansi_strings(&data).filter(is_changed);
            ansi_strings.extend(ansi.map(|range| (range.start, decode_ansi(&data[range]))));
            let unicode = find_unicode_strings(&data).filter(is_changed);
            unicode_strings.extend(unicode.map(|range| (range.start, decode_unicode_string(&data[range]))));
        }
        let remove_duplicates = |strings: Vec<(usize, String)>| {
            let unique: indexmap::IndexSet<_> = strings.into_iter().collect();
            unique.into_iter().collect()
        };
        Ok((remove_duplicates(ansi_strings), remove_duplicates(unicode_strings)))
    }

    /// Get whether the processor of the emulated process can run the code of an image.
    pub(crate) fn supports_image(&self, image: &LoadedImage) -> bool {
        ![ARCH_X86, ARCH_AMD64].contains(&image.arch) || self.arch == image.arch
    }

    /// Tell if a child process can load its image at the preferred base, after the map at `replaced` is gone.
    pub(crate) fn is_base_free(&self, image: &LoadedImage, replaced: Option<u64>) -> bool {
        let base = image.image_base;
        let Some(end) = base.checked_add(image.image_size) else { return false };
        // The child allocates its command line before its image. If the memory below the base is full, the command line
        // takes the base.
        if !self.get_valid_ranges(ALLOCATION_GRANULARITY, None, None).is_ok_and(|(free, _)| free < base) {
            return false;
        }
        let is_reserved = base < ALLOCATION_GRANULARITY || (base < EMU_RESERVED_END && end > EMU_RESERVED);
        let mut others = self.get_mem_maps().get_in_range(base, end).chain(&self.memory.mem_reserves);
        !is_reserved
            && !others.any(|map| {
                let map = map.borrow();
                Some(map.base) != replaced && map.base < end && base < map.base + map.size
            })
    }

    /// Map an image at `base`, or at its preferred base, or at the next free range after it.
    ///
    /// An image with preferred base 0 loads at any free address. Set `is_input` for the input image. The input image is the
    /// first module in `modules`, and the emulator allocates the stack only for the input image.
    ///
    /// # Errors
    /// `Value`: if the image cannot move to the free base, for example because it has no relocation data.
    /// `Windows`: if the image does not match the machine.
    pub(crate) fn map_image(
        &mut self,
        mut image: LoadedImage,
        base: Option<u64>,
        is_input: bool,
    ) -> Result<Shared<RuntimeModule>> {
        if !self.supports_image(&image) {
            bail!(Windows, "module architecture does not match the emulated process");
        }
        let is_synthetic = image.source == ImageSource::Synthetic;
        if is_synthetic && image.image_base == 0 {
            bail!(Windows, "synthetic image addresses must be finalized before mapping");
        }
        if image.regions.iter().any(|region| {
            region.base.checked_add(region.data.len() as u64).is_none_or(|end| end > image.image_size)
        }) {
            bail!(Windows, "module region is outside its image span");
        }

        let requested_base = base.filter(|base| *base != 0).unwrap_or(image.image_base);
        // The address of an image is a multiple of the allocation granularity, so such a base gives the null page.
        let requested_base = if requested_base < ALLOCATION_GRANULARITY { 0 } else { requested_base };
        let mut base = None;
        if requested_base != 0 {
            let (free_base, _) = self.get_valid_ranges(image.image_size, Some(requested_base), None)?;
            if free_base != requested_base {
                log::debug!(
                    "module {}: base 0x{requested_base:x} is in use, loading at 0x{free_base:x}",
                    image.name
                );
            }
            image = relocate_image(&image, free_base)?;
            base = Some(free_base);
        }
        // The emulator maps an image before its process exists, so the input EXE decides the DEP state for all processes. Set
        // it before the map of the input image.
        let is_guest_pe = image.source == ImageSource::GuestPe;
        if is_input && is_guest_pe && image.module_type == ModuleType::Exe && !self.is_kernel_mode {
            self.memory.dep_enabled = is_dep_enabled(&image);
        }
        // A synthetic module keeps the protection of its sections, so that a jump into its data faults.
        let dep = !is_synthetic;
        // The parts are writable until the loader has written the sections, the stubs and the import addresses.
        let protections = get_section_protections(&image);
        let writable: Vec<_> = protections
            .iter()
            .map(|part| RegionProtection { perms: part.perms | PERM_MEM_WRITE, ..*part })
            .collect();
        let tag = format!("emu.module.{}", image.name);
        let options = MapOptions {
            base,
            tag: Some(&tag),
            process: if self.is_kernel_mode { self.get_current_process() } else { None },
            dep,
            protections: &writable,
            ..Default::default()
        };
        let base = self.mem_map(image.image_size, options)?;
        if requested_base == 0 {
            image = relocate_image(&image, base)?;
        }
        for region in &image.regions {
            self.mem_write(region.base, &region.data)?;
        }

        let module = Shared::new(RuntimeModule::new(image.clone()));
        if is_input {
            self.modules.insert(0, module.clone());
            for problem in &image.problems {
                self.profiler.record_error_event(ErrorInfo {
                    context_summary: Some(problem.clone()),
                    ..ErrorInfo::new(ErrorType::InvalidImage)
                });
            }
        } else {
            self.modules.push(module.clone());
        }
        self.register_api_module(&module)?;
        if is_input && is_guest_pe && self.stack_base == 0 && image.stack_size != 0 {
            let size = self.config.runs.stack_size;
            (self.stack_base, _) = self.alloc_stack(if size != 0 { size } else { image.stack_size })?;
        }

        self.bind_imports(&image, &module)?;

        let map_size = image.image_size.next_multiple_of(PAGE_SIZE);
        for region in get_protection_regions(map_size, PERM_MEM_RWX, &protections)? {
            if region.perms & PERM_MEM_WRITE == 0 {
                self.mem_protect_with(base + region.offset, region.size, region.perms, dep)?;
            }
        }
        for entry in self.api_registry.data_entries.clone() {
            self.initialize_api_data(&entry)?;
        }

        if !is_synthetic && self.config.memory.strings {
            let (base, size) = (module.borrow().base, module.borrow().image_size);
            module.borrow_mut().loaded_data = Some(self.mem_read(base, size as usize)?);
            if let Some(region) = image.regions.first() {
                self.win32.static_strings_image = Some(region.data.clone());
            }
        }
        let is_before_peb = self.get_current_process().is_none_or(|process| !process.borrow().is_peb_active);
        if !self.is_kernel_mode && is_before_peb && module.borrow().visible_in_peb && module.borrow().is_dll()
        {
            let base = module.borrow().base;
            self.module_loader.shared_peb_modules.insert(base);
        }
        self.add_module_to_current_peb(&module)?;
        Ok(module)
    }

    fn bind_imports(&mut self, image: &LoadedImage, module: &Shared<RuntimeModule>) -> Result<()> {
        let (base, image_size) = (module.borrow().base, module.borrow().image_size);
        for import in &image.imports {
            let is_inside = import.iat_address.checked_sub(base).is_some_and(|offset| {
                offset.checked_add(self.ptr_size as u64).is_some_and(|end| end <= image_size)
            });
            let address = if is_inside {
                self.get_import_address(&import.dll_name, &SymbolRef::from(&*import.func_name))
            } else {
                Err(EmuError::Windows("import IAT slot outside image".to_owned()))
            };
            match address {
                Ok(address) => {
                    self.write_ptr(import.iat_address, address)?;
                    self.module_loader.import_bindings.insert(import.iat_address, address);
                }
                Err(error @ (EmuError::Value(_) | EmuError::Engine(_) | EmuError::Memory { .. })) => {
                    log::warn!(
                        "skipping import {}!{} in {}: {error}",
                        import.dll_name,
                        import.func_name,
                        image.name
                    );
                }
                Err(error) if error.is_windows_error() => {
                    log::warn!(
                        "skipping import {}!{} in {}: {error}",
                        import.dll_name,
                        import.func_name,
                        image.name
                    );
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    fn add_module_to_current_peb(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        if self.is_kernel_mode || !module.borrow().visible_in_peb || module.borrow().is_driver() {
            return Ok(());
        }
        let Some(process) = self.get_current_process() else { return Ok(()) };
        // The creation of the PEB of this process loads modules.
        let Some(mut state) = process.try_borrow_mut() else { return Ok(()) };
        if state.initializing_peb || self.get_address_map(state.peb_ldr_data.address).is_none() {
            return Ok(());
        }
        let is_other_exe = {
            let is_main = state.pe.as_ref() == Some(module);
            let module = module.borrow();
            module.is_exe() && !is_main && module.base != state.base
        };
        if is_other_exe {
            return Ok(());
        }
        state.add_module_to_peb(self, module)
    }

    // Loads by name

    /// Get the path of a DLL with this name in the configured module directory.
    pub fn get_native_module_path(&self, name: &str) -> Option<std::path::PathBuf> {
        let modules = &self.config.modules;
        let directory = if self.is_x64() { &modules.directory_x64 } else { &modules.directory_x86 };
        let directory = directory.as_deref().filter(|directory| !directory.is_empty())?;
        let name = name.to_lowercase();
        let mut entries: Vec<_> =
            std::fs::read_dir(directory).ok()?.filter_map(|entry| Some(entry.ok()?.path())).collect();
        entries.sort();
        entries
            .into_iter()
            .find(|path| path.file_stem().is_some_and(|stem| stem.to_string_lossy().to_lowercase() == name))
    }

    /// Load a module for LoadLibrary or LdrLoadDll, and return its base, or 0 if the load fails.
    ///
    /// The load fails for a name with a character that Windows does not allow in a file name, also with `modules.stubs` on.
    /// For example, the C runtime of the WinRAR SFX modules calls LoadLibraryExW for `<pi-ms-win-core-synch-l1-2-0`, and
    /// gets the functions from kernel32 when this load fails.
    pub fn load_library(&mut self, mod_name: &str) -> Result<u64> {
        if winpath::basename(mod_name).chars().any(|char| "<>:\"|?*".contains(char) || (char as u32) < 0x20) {
            return Ok(0);
        }
        let original_modules = self.modules.clone();
        let original_peb_modules = self.snapshot_peb_modules();
        let requested = module_name(mod_name);
        let name = normalize_dll_name(&requested).to_owned();
        let existing = self.get_mod_by_name(&name);
        let data = if existing.is_none() { self.get_module_data_from_emu_file(mod_name)? } else { None };
        let data = data.filter(|data| data.starts_with(b"MZ"));
        let has_image = data.is_some();
        let result = if let Some(module) = existing {
            Ok(module)
        } else if let Some(data) = data {
            let path = self.fileman.get_full_path(mod_name);
            self.load_module_by_name(&name, Some(&path), None, None, Some(data))
        } else {
            let is_known = self.get_native_module_path(&name).is_some()
                || get_dll_hosts(&name).iter().any(|host| winapi::get_api_module(host).is_some())
                || !sigdb::get_default_database().get_functions(&name, self.get_signature_arch()).is_empty();
            if !is_known && !self.config.modules.stubs {
                return Ok(0);
            }
            self.load_module_by_name(&name, None, None, None, None)
        };
        let module = match result {
            Ok(module) => module,
            Err(error) if error.is_windows_error() || has_image && matches!(error, EmuError::Value(_)) => {
                log::warn!("failed to load {mod_name}: {error}");
                return Ok(0);
            }
            Err(error) => return Err(error),
        };
        self.add_module_to_current_peb(&module)?;
        let is_new = |module: &&Shared<RuntimeModule>| !original_modules.contains(module);
        let new_modules: Vec<_> = self.modules.iter().filter(is_new).cloned().collect();
        // Each module that the load maps gets a module_load event, its dependencies included.
        for module in &new_modules {
            let module = module.borrow();
            let base_name = module.get_base_name();
            let name = if base_name.is_empty() { module.name.as_str() } else { base_name };
            self.record_event(|profiler, run, pos| {
                profiler.record_module_load_event(
                    run,
                    pos,
                    name,
                    &module.emu_path,
                    module.base,
                    module.image_size,
                );
            });
        }
        if let Some(frame) = self.active_api_frame.clone().filter(|_| !self.is_kernel_mode) {
            {
                // Keep the earliest snapshot for each process across reentrant loads.
                let mut frame = frame.borrow_mut();
                let tracked: HashSet<u32> =
                    frame.peb_module_snapshot.iter().map(|(process, _)| process.borrow().id).collect();
                let new = original_peb_modules
                    .into_iter()
                    .filter(|(process, _)| !tracked.contains(&process.borrow().id));
                frame.peb_module_snapshot.extend(new);
                frame.created_modules.extend(new_modules);
            }
            for routine in self.collect_initializers() {
                setup_callback(self, routine.address, &routine.args())?;
                frame.borrow_mut().initializers.insert(routine.address, routine);
            }
        }
        let base = module.borrow().base;
        Ok(base)
    }

    /// Load the module `name`, or get it if it is loaded.
    ///
    /// Load the module from `data`, else from the module directory, else as a synthetic API module.
    pub fn load_module_by_name(
        &mut self,
        name: &str,
        emu_path: Option<&str>,
        base: Option<u64>,
        native_path: Option<std::path::PathBuf>,
        data: Option<Vec<u8>>,
    ) -> Result<Shared<RuntimeModule>> {
        let name = module_name(name);
        if let Some(existing) = self.get_mod_by_name(&name) {
            self.add_module_to_current_peb(&existing)?;
            return Ok(existing);
        }
        let emu_path = emu_path.filter(|path| !path.is_empty()).map_or_else(
            || {
                let directory = &self.config.process.current_dir;
                let directory = if directory.is_empty() { "C:\\Windows\\system32" } else { directory };
                format!("{directory}\\{name}.dll")
            },
            str::to_owned,
        );
        let native_path = native_path.or_else(|| self.get_native_module_path(&name));
        let mut base = base;
        if base.is_none() && native_path.is_none() && data.is_none() {
            base = Some(DEFAULT_MODULE_BASE);
        }
        winapi::init_api_module(self, &name)?;

        let mut image = if let Some(data) = data {
            make_pe_image(Pe::parse(&data)?)
        } else if let Some(path) = native_path {
            make_pe_image(Pe::parse(&read_host_file(&path.to_string_lossy())?)?)
        } else {
            let handler = winapi::get_api_module(&name).map(|module| module.names());
            let nt_handler =
                if name == "ntdll" && handler.is_some() { winapi::get_api_module("ntoskrnl") } else { None };
            ApiModuleLoader {
                name: &name,
                arch: self.arch,
                base: base.unwrap_or(0),
                emu_path: &emu_path,
                signature_db: sigdb::get_default_database(),
                handler,
                nt_handler: nt_handler.map(|module| module.names()),
            }
            .make_image()?
        };
        image.name = name;
        image.emu_path = emu_path.clone();
        image.module_type = get_module_type(&emu_path);
        let is_guest_pe = image.source == ImageSource::GuestPe;
        let module = self.load_image(image, base, false)?;
        if is_guest_pe && module.borrow().is_dll() && !self.is_kernel_mode {
            self.module_loader.guest_dependencies.push(module.clone());
        }
        Ok(module)
    }

    /// Get the contents of the file at `path` in the emulated file system, or `None` if there is no file.
    ///
    /// # Errors
    /// `FileSystem`: if the configuration names a host file that does not exist.
    pub fn get_module_data_from_emu_file(&mut self, path: &str) -> Result<Option<Vec<u8>>> {
        let Some(file) = FileManager::get_file_by_path(self, path)? else { return Ok(None) };
        FileManager::read_contents(self, &file).map(Some)
    }

    /// Load the modules of a config section.
    pub(crate) fn init_module_group(
        &mut self,
        modules: &[(String, u64, String)],
        default_base: Option<u64>,
    ) -> Result<Vec<Shared<RuntimeModule>>> {
        let load = |(name, base, path): &(String, u64, String)| {
            let name = if name.is_empty() { "unknown" } else { name };
            let base = Some(*base).filter(|base| *base != 0).or(default_base);
            let path = if path.is_empty() { format!("{name}.dll") } else { path.clone() };
            self.load_module_by_name(name, Some(&path), base, None, None)
        };
        modules.iter().map(load).collect()
    }

    // Exports

    /// Write the initial value of an exported variable to its storage.
    pub(crate) fn initialize_api_data(&mut self, entry: &Shared<ApiEntry>) -> Result<()> {
        let (dll, name, address) = {
            let entry = entry.borrow();
            let is_synthetic = entry.module.borrow().image.source == ImageSource::Synthetic;
            if !self.is_machine_ready || entry.initialized || !is_synthetic {
                return Ok(());
            }
            (entry.dll(), entry.name(), entry.address)
        };
        if &*dll == "ntoskrnl" && !self.is_kernel_mode {
            return Ok(());
        }
        if let Some(handler) = winapi::get_data_export_handler(&dll, &name) {
            let result = (handler.function)(self, address)?;
            if result != 0 && result != address {
                bail!(
                    Windows,
                    "data initializer for {} ignored its provided storage",
                    entry.borrow().symbol()
                );
            }
            if result == 0 {
                return Ok(());
            }
        }
        entry.borrow_mut().initialized = true;
        Ok(())
    }

    /// Get the address of an export of `module`, or 0. Follow the forwarders.
    ///
    /// With `allow_dynamic`, a synthetic module gives an entry also for a name that it does not export.
    pub fn resolve_export(
        &mut self,
        module: &Shared<RuntimeModule>,
        reference: &SymbolRef,
        allow_dynamic: bool,
    ) -> Result<u64> {
        self.follow_export(module, reference, allow_dynamic, false, &mut Vec::new())
    }

    fn follow_export(
        &mut self,
        module: &Shared<RuntimeModule>,
        reference: &SymbolRef,
        allow_dynamic: bool,
        is_strict: bool,
        seen: &mut Vec<(Shared<RuntimeModule>, SymbolRef)>,
    ) -> Result<u64> {
        const MAX_NAME_SIZE: usize = 4096;
        const MAX_FORWARDERS: usize = 32;
        let is_valid = match reference {
            SymbolRef::Ordinal(ordinal) => (1..=0xFFFF).contains(ordinal),
            SymbolRef::Name(name) => {
                !name.is_empty() && !name.contains('\0') && name.chars().count() <= MAX_NAME_SIZE
            }
        };
        if !is_valid {
            return Ok(0);
        }
        let is_synthetic = Self::is_synthetic(module);
        let entry = match self.api_registry.lookup(module, reference) {
            Some(entry) => entry,
            None if is_strict || !is_synthetic => return Ok(0),
            None => {
                let name = module.borrow().name.clone();
                // A function in the signature database resolves even if the module does not export it, because other
                // Windows builds export it. A synthetic module without exports gives a dynamic entry for each name.
                let is_eligible = allow_dynamic
                    || self.config.apis.stubs
                    || !self.get_api_hooks(&name, &reference.to_string()).is_empty()
                    || matches!(reference, SymbolRef::Name(function) if self.has_api_signature(&name, function))
                    || module.borrow().get_exports().is_empty();
                if !is_eligible || self.win32.container_image.as_ref() == Some(module) {
                    return Ok(0);
                }
                match self.get_dynamic_api_entry(module, reference) {
                    Err(error) if error.is_windows_error() => {
                        log::debug!("cannot allocate API entry for {name}!{reference}: {error}");
                        return Ok(0);
                    }
                    entry => entry?,
                }
            }
        };
        let (mut forwarder, kind, address) = {
            let entry = entry.borrow();
            (entry.export.forwarder.clone(), entry.export.kind, entry.address)
        };
        if !is_synthetic && let Some((rva, size)) = self.get_export_directory(module) {
            // Windows decides a forwarder by the export directory range in the mapped header.
            let offset = address.wrapping_sub(module.borrow().base);
            let is_forwarder = offset >= rva && offset - rva < size;
            forwarder = is_forwarder.then(|| forwarder.unwrap_or_default());
        }
        let Some(mut target) = forwarder else {
            if kind == ExportKind::Data {
                self.initialize_api_data(&entry)?;
            }
            return Ok(address);
        };
        let key = (module.clone(), reference.clone());
        if seen.contains(&key) || seen.len() >= MAX_FORWARDERS {
            return Ok(0);
        }
        seen.push(key);
        if !is_synthetic {
            // Windows reads the forwarder from the mapped image when it resolves it.
            match self.read_mem_string(address, 1, MAX_NAME_SIZE) {
                Ok(text) => target = text.into(),
                Err(_) => return Ok(0),
            }
        }
        let Some((dll, name)) = target.rsplit_once('.') else { return Ok(0) };
        let requested = module_name(dll);
        let target_name = normalize_dll_name(&requested);
        let target_module = match self.get_mod_by_name(target_name) {
            Some(module) => module,
            None => self.load_module_by_name(target_name, None, None, None, None)?,
        };
        let ordinal = name.strip_prefix('#').and_then(|digits| digits.parse::<u32>().ok());
        let reference = ordinal.map_or_else(|| SymbolRef::from(name), SymbolRef::Ordinal);
        self.follow_export(&target_module, &reference, false, true, seen)
    }

    /// Read the RVA and the size of the export directory from the mapped header.
    fn get_export_directory(&mut self, module: &Shared<RuntimeModule>) -> Option<(u64, u64)> {
        let base = module.borrow().base;
        let mut read_u32 = |address: u64| Some(u32::from_le_bytes(self.mem_read_array(address).ok()?) as u64);
        let nt = base + read_u32(base + 0x3C)?;
        let magic = read_u32(nt + 0x18)? & 0xFFFF;
        let directories = nt + 0x18 + if magic == 0x20B { 112 } else { 96 };
        if read_u32(directories - 4)? == 0 {
            return Some((0, 0));
        }
        Some((read_u32(directories)?, read_u32(directories + 4)?))
    }

    /// Get the module that handles an import of `dll!name`.
    ///
    /// When the functions of an API set are in more than one module, use the first module that has a handler for the name.
    fn get_import_host(&self, dll: &str, reference: &SymbolRef) -> String {
        let requested = module_name(dll);
        let hosts = get_dll_hosts(&requested);
        if hosts.len() > 1
            && let SymbolRef::Name(name) = reference
            && let Some(host) = hosts.iter().find(|host| {
                self.get_api_handler(host, name).is_some()
                    || winapi::get_data_export_handler(host, name).is_some()
            })
        {
            return (*host).to_owned();
        }
        hosts.first().map_or_else(|| requested.clone(), |host| (*host).to_owned())
    }

    /// Get the address of a function in the module that implements `mod_name`. Load the module if it is not loaded.
    ///
    /// When `DLL_HOSTS` maps `mod_name` to a different module, the two DLLs can have different ordinals. So for an ordinal, get
    /// the name from the export manifest or the ordinal names of `mod_name`. If they do not name the ordinal, use the name
    /// `<mod_name>.ordinal_N`, which no export has.
    pub fn get_proc(&mut self, mod_name: &str, reference: &SymbolRef) -> Result<u64> {
        let dll = module_name(mod_name);
        let mut reference = reference.clone();
        if let SymbolRef::Ordinal(ordinal) = reference
            && normalize_dll_name(&dll) != dll
        {
            reference =
                SymbolRef::Name(match get_ordinal_name(&dll, self.get_signature_arch(), ordinal.into()) {
                    Some(name) => name.into(),
                    None => format!("{dll}.ordinal_{ordinal}").into(),
                });
        }
        let host = self.get_import_host(mod_name, &reference);
        let module = match self.get_mod_by_name(&host) {
            Some(module) => module,
            None => self.load_module_by_name(&host, None, None, None, None)?,
        };
        self.resolve_export(&module, &reference, true)
    }

    /// Get a run that starts at `address` for the thread `thread` of the current process.
    pub(crate) fn new_run(kind: crate::report::RunType, address: u64, args: Vec<u64>) -> Run {
        Run { r#type: Some(kind), start_addr: Some(address), args, ..Run::new() }
    }
}

pub(crate) fn get_report_arch(arch: u32) -> Option<Arch> {
    match arch {
        ARCH_X86 => Some(Arch::X86),
        ARCH_AMD64 => Some(Arch::X64),
        _ => None,
    }
}
