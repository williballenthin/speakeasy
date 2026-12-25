//! The memory regions, symbols, access counts and errors of the report.
use indexmap::IndexMap;

use crate::{
    common::PERM_MEM_READ,
    errors::EmuError,
    memmgr::MemMap,
    profiler::{AccessKind, RegionCache, Run},
    report::{AccessType, ErrorInfo, ErrorType, RegionInfo},
    shared::Shared,
    windows::{
        common::{EMU_RESERVED, EMU_RESERVED_END},
        loaders::{RuntimeModule, get_prot_string},
        winemu::WindowsEmulator,
    },
    winenv::arch::DISASM_SIZE,
};

/// One memory region of the report: a memory map, or the headers or one section of a module image in it.
#[derive(Clone, Debug)]
pub struct RegionPart {
    pub map: Shared<MemMap>,
    pub base: u64,
    pub size: u64,
    pub perms: Option<u32>,
    pub tag: Option<String>,
    /// The file name of the module for a part of an image.
    pub module: Option<String>,
    /// `headers` or the section name, or `None` for the full image.
    pub section: Option<String>,
}

impl RegionPart {
    pub fn to_region_info(&self) -> RegionInfo {
        RegionInfo {
            base: self.base,
            size: self.size,
            permissions: get_prot_string(self.perms.unwrap_or(0)),
            tag: self.tag.clone(),
            module: self.module.clone(),
            section: self.section.clone(),
        }
    }

    pub fn contains(&self, address: u64) -> bool {
        address >= self.base && address - self.base < self.size
    }
}

/// Get a short name of a region for a summary, such as `sample.exe .text` or `api.VirtualAlloc`.
fn describe_region(region: &RegionInfo) -> String {
    match (&region.module, &region.section) {
        (Some(module), Some(section)) => format!("{module} {section}"),
        (Some(module), None) => module.clone(),
        _ => region.tag.clone().unwrap_or_else(|| "untagged".to_owned()),
    }
}

/// The text of an error for its one-line summary.
struct ErrorSummary<'a> {
    label: &'a str,
    pc: u64,
    address: u64,
    access_type: Option<&'a str>,
    pc_module: Option<String>,
    address_region: Option<&'a RegionInfo>,
    nearby_regions: Option<&'a [RegionInfo]>,
}

impl ErrorSummary<'_> {
    /// Build a one-line summary of an error for the report.
    ///
    /// ```text
    /// read of unmapped 0x12345678; from sample.exe+0x8d14; nearest: heap [0x12340000-0x12340fff]
    /// fetch at 0xdeadbeef; from pc=0xdeadbeef
    /// ```
    fn render(&self) -> String {
        let access = self.access_type.unwrap_or(self.label);
        let range = |region: &RegionInfo| {
            let last = region.base.wrapping_add(region.size).wrapping_sub(1);
            format!("{} [0x{:x}-0x{last:x}]", describe_region(region), region.base)
        };
        let mut parts = Vec::new();
        if self.address != self.pc {
            let unmapped = if self.address_region.is_none() { "unmapped " } else { "" };
            parts.push(format!("{access} of {unmapped}0x{:x}", self.address));
        } else {
            parts.push(format!("{access} at 0x{:x}", self.address));
        }
        parts.push(match &self.pc_module {
            Some(module) => format!("from {module}"),
            None => format!("from pc=0x{:x}", self.pc),
        });
        if let Some(region) = self.address_region {
            parts.push(format!("in {}", range(region)));
        } else if let Some(nearest) = self.nearby_regions.and_then(<[_]>::first) {
            parts.push(format!("nearest: {}", range(nearest)));
        }
        parts.join("; ")
    }
}

/// Get the name of a module for the report.
fn get_module_label(module: &RuntimeModule) -> String {
    let base_name = module.get_base_name();
    if base_name.is_empty() { module.name.clone() } else { base_name.to_owned() }
}

impl WindowsEmulator {
    /// Get the file name of the loaded module that contains `address` and the offset of `address` in it.
    pub(crate) fn resolve_module_offset(&self, address: u64) -> Option<(String, u64)> {
        let module = self.get_module_from_addr(address)?;
        let module = module.borrow();
        let mut name = get_module_label(&module);
        if name.is_empty() {
            name.push_str("unknown");
        }
        Some((name, address - module.base))
    }

    /// Get `module+0xoffset` for an address inside a loaded module, or the address in hex.
    pub(crate) fn format_module_offset(&self, address: u64) -> String {
        match self.resolve_module_offset(address) {
            Some((name, offset)) => format!("{name}+0x{offset:x}"),
            None => format!("0x{address:x}"),
        }
    }

    /// Get the module whose image is the memory map `map`.
    pub(crate) fn get_image_module(&self, map: &MemMap) -> Option<Shared<RuntimeModule>> {
        if !map.get_tag().starts_with("emu.module.") {
            return None;
        }
        let is_image = |module: &&Shared<RuntimeModule>| {
            let module = module.borrow();
            module.base == map.base && module.image_size > 0
        };
        self.modules.iter().find(is_image).cloned()
    }

    /// Get the region of the full memory map: the full image for a module image.
    fn get_full_region_part(&self, map: &Shared<MemMap>) -> RegionPart {
        let mm = map.borrow();
        let module = self.get_image_module(&mm);
        RegionPart {
            map: map.clone(),
            base: mm.base,
            size: mm.size,
            perms: mm.prot,
            tag: if module.is_some() { Some("emu.module".to_owned()) } else { mm.get_tag_without_address() },
            module: module.map(|module| get_module_label(&module.borrow())),
            section: None,
        }
    }

    /// Get the regions of the report in the memory map `map`.
    ///
    /// A module image with sections gives one region for the headers and one region for each section. Another memory map
    /// gives one region.
    pub fn get_region_parts(&self, map: &Shared<MemMap>) -> Vec<RegionPart> {
        let Some(module) = self.get_image_module(&map.borrow()) else {
            return vec![self.get_full_region_part(map)];
        };
        let module = module.borrow();
        let Some(headers_size) = module.sections.iter().map(|section| section.virtual_address).min() else {
            return vec![self.get_full_region_part(map)];
        };
        let base = map.borrow().base;
        let name = get_module_label(&module);
        let get_part = |offset: u64, size: u64, perms: u32, section: &str| RegionPart {
            map: map.clone(),
            base: base + offset,
            size,
            perms: Some(perms),
            tag: Some("emu.module".to_owned()),
            module: Some(name.clone()),
            section: Some(section.to_owned()),
        };
        let headers = (headers_size > 0).then(|| get_part(0, headers_size, PERM_MEM_READ, "headers"));
        let sections = module.sections.iter().map(|section| {
            get_part(section.virtual_address, section.virtual_size, section.perms, &section.name)
        });
        headers.into_iter().chain(sections).collect()
    }

    /// Get the region of the report that contains `address`, and whether `address` is in its range.
    ///
    /// For an address in a module image outside the headers and the sections, get the full image and `false`.
    fn find_region_part(&self, address: u64) -> Option<(RegionPart, bool)> {
        let map = self.get_address_map(address)?;
        let part = self.get_region_parts(&map).into_iter().find(|part| part.contains(address));
        Some(part.map_or_else(|| (self.get_full_region_part(&map), false), |part| (part, true)))
    }

    /// Get the region of the report that contains `address`.
    ///
    /// For an address in a module image outside the headers and the sections, get the full image.
    pub fn get_region_part(&self, address: u64) -> Option<RegionPart> {
        self.find_region_part(address).map(|(part, _)| part)
    }

    /// Get the base of the region of the report that contains `address`.
    pub fn get_region_base(&self, address: u64) -> Option<u64> {
        self.get_region_part(address).map(|part| part.base)
    }

    /// Get up to 2 memory regions nearest to an unmapped address.
    fn find_nearby_regions(&self, address: u64) -> Vec<RegionInfo> {
        let mut distances = Vec::new();
        for part in self.get_mem_maps().iter().flat_map(|map| self.get_region_parts(map)) {
            let end = part.base.wrapping_add(part.size).wrapping_sub(1);
            if address < part.base {
                distances.push((part.base - address, part));
            } else if address > end {
                distances.push((address - end, part));
            }
        }
        distances.sort_by_key(|(distance, _)| *distance);
        distances.iter().take(2).map(|(_, part)| part.to_region_info()).collect()
    }

    // Errors

    /// Get the pc of an error at the current position.
    ///
    /// While the code of an API call runs, the pc is the address of the call, the same as in its API event.
    fn get_error_pc(&self) -> u64 {
        let frame = self.active_api_frame.as_ref();
        frame.and_then(|frame| frame.borrow().call_pc).unwrap_or_else(|| self.get_pc())
    }

    /// Get the error of a limit that stopped the run of the current thread.
    pub(crate) fn get_limit_error_info(&self, kind: ErrorType) -> ErrorInfo {
        ErrorInfo {
            pc: Some(self.get_error_pc()),
            tid: self.curr_thread.as_ref().map(|thread| thread.borrow().tid),
            pid: self.curr_process.as_ref().map(|process| process.borrow().id),
            ..ErrorInfo::new(kind)
        }
    }

    /// Get the state of the emulator for an error.
    ///
    /// For an `internal_error`, give the text of the error as `message`. Give `pc` when the error is at an instruction
    /// other than the current pc. While the code of an API call runs, the current pc is the address of the call.
    pub fn get_error_info(
        &mut self,
        kind: ErrorType,
        address: u64,
        access_type: Option<&str>,
        message: Option<&str>,
        pc: Option<u64>,
    ) -> ErrorInfo {
        self.get_state_of_error(kind, address, access_type, message, pc, None)
    }

    /// Get the state of the emulator for an error at the call of the API `api_name`, which returns to `return_address`.
    pub fn get_api_error_info(&mut self, kind: ErrorType, return_address: u64, api_name: &str) -> ErrorInfo {
        self.get_state_of_error(kind, return_address, None, None, None, Some(api_name))
    }

    fn get_state_of_error(
        &mut self,
        kind: ErrorType,
        address: u64,
        access_type: Option<&str>,
        message: Option<&str>,
        pc: Option<u64>,
        api_name: Option<&str>,
    ) -> ErrorInfo {
        let pc = pc.unwrap_or_else(|| self.get_error_pc());
        let instruction = self.get_disasm(pc, DISASM_SIZE).ok().map(|(_, _, text)| text);
        let registers = self.get_register_state();
        let stack = self.get_stack_trace(16);
        let (pc_module, pc_offset) = self.resolve_module_offset(pc).unzip();
        let address_region = self.get_region_part(address).map(|part| part.to_region_info());
        let nearby_regions = address_region.is_none().then(|| self.find_nearby_regions(address));

        let label = match message.filter(|message| !message.is_empty()) {
            Some(message) => format!("{}: {message}", kind.as_str()),
            None => kind.as_str().to_owned(),
        };
        let summary = match api_name {
            Some(name) => format!("{label} {name} called from {}", self.format_module_offset(address)),
            None => ErrorSummary {
                label: &label,
                pc,
                address,
                access_type,
                pc_module: pc_module.is_some().then(|| self.format_module_offset(pc)),
                address_region: address_region.as_ref(),
                nearby_regions: nearby_regions.as_deref(),
            }
            .render(),
        };
        let run = self.curr_run.as_ref().map(|run| run.borrow().get_label()).unwrap_or_default();
        let text: Vec<String> = registers.iter().map(|(name, value)| format!("{name}=0x{value:x}")).collect();
        log::error!(
            "0x{pc:x}: {run}: Caught error: {label}\n  summary: {summary}\n  instr: {}\n  regs: {}",
            instruction.as_deref().unwrap_or("None"),
            text.join("  "),
        );

        ErrorInfo {
            address: Some(address),
            access_type: access_type.map(|access| match access {
                "read" => AccessType::Read,
                "write" => AccessType::Write,
                _ => AccessType::Fetch,
            }),
            instruction,
            registers: Some(registers),
            stack: Some(stack),
            pc_module,
            pc_offset,
            address_region,
            nearby_regions,
            context_summary: Some(summary),
            message: message.map(str::to_owned),
            api_name: api_name.map(str::to_owned),
            pc: Some(pc),
            ..self.get_limit_error_info(kind)
        }
    }

    /// Save the error of a hook as the error of the run, and end the emulation.
    pub(super) fn end_run_on_hook_error(&mut self, error: &EmuError) {
        log::error!("Exception in a hook: {error:?}");
        let pc = self.get_pc();
        let mut info =
            self.get_error_info(ErrorType::InternalError, pc, None, Some(&error.to_string()), None);
        info.traceback = Some(format!("{error:?}"));
        self.set_run_error(info);
        self.stop();
    }

    // Symbols

    /// Whether an address is an API entry, a trap or a return address, and not code of the guest.
    pub fn is_emulator_code(&self, address: u64) -> bool {
        self.get_mod_from_addr(address).is_some_and(|module| Self::is_synthetic(&module))
            || self.api_registry.overlaps_traps(address, 1)
            || (EMU_RESERVED..EMU_RESERVED_END).contains(&address)
    }

    fn get_auxiliary_symbol(&self, address: u64) -> Option<String> {
        if self.api_registry.overlaps_traps(address, 1) {
            return None;
        }
        self.symbols.get(&address).map(|(module, name)| format!("{module}.{name}"))
    }

    /// Get the symbol at `address` as `dll.name`.
    pub fn get_symbol_from_address(&mut self, address: u64) -> Option<String> {
        self.api_registry.symbol(address).or_else(|| self.get_auxiliary_symbol(address))
    }

    /// Get the symbol whose address is `address` as `dll.name`. An address inside an API is no symbol.
    fn get_exact_symbol(&mut self, address: u64) -> Option<String> {
        match self.api_registry.get_entry(address) {
            Some(entry) => Some(entry.borrow().symbol()),
            None => self.get_auxiliary_symbol(address),
        }
    }

    /// Get the module and the name of each symbol, by address.
    ///
    /// If two symbols have the same address, the API registry entry wins. The result does not include forwarder strings or
    /// API traps.
    pub fn get_symbols(&mut self) -> IndexMap<u64, (String, String)> {
        let entries = self.api_registry.get_entries();
        let forwarders: std::collections::HashSet<u64> = entries
            .iter()
            .filter(|entry| entry.borrow().export.forwarder.is_some())
            .map(|entry| entry.borrow().address)
            .collect();
        let mut symbols: IndexMap<u64, (String, String)> = self
            .symbols
            .iter()
            .filter(|(address, _)| {
                !self.api_registry.overlaps_traps(**address, 1) && !forwarders.contains(*address)
            })
            .map(|(address, symbol)| (*address, symbol.clone()))
            .collect();
        for entry in &entries {
            let entry = entry.borrow();
            if entry.export.forwarder.is_none() {
                symbols.insert(entry.address, (entry.dll().to_string(), entry.name().to_string()));
            }
        }
        symbols
    }

    /// Get each symbol of `get_symbols` as `dll.name`, by address.
    pub fn get_api_symbols(&mut self) -> IndexMap<u64, String> {
        let symbols = self.get_symbols();
        symbols.into_iter().map(|(address, (module, name))| (address, format!("{module}.{name}"))).collect()
    }

    // Access counts

    /// Get the base and the size of the region of the report that contains `address`, and whether `address` is in its
    /// range. See `find_region_part`.
    fn find_region_range(&self, address: u64) -> Option<(u64, u64, bool)> {
        let map = self.get_address_map(address)?;
        let map = map.borrow();
        let Some(module) = self.get_image_module(&map) else {
            return Some((map.base, map.size, true));
        };
        let module = module.borrow();
        let Some(headers_size) = module.sections.iter().map(|section| section.virtual_address).min() else {
            return Some((map.base, map.size, true));
        };
        let offset = address - map.base;
        if offset < headers_size {
            return Some((map.base, headers_size, true));
        }
        let section = module.sections.iter().find(|section| {
            offset >= section.virtual_address && offset - section.virtual_address < section.virtual_size
        });
        Some(section.map_or((map.base, map.size, false), |section| {
            (map.base + section.virtual_address, section.virtual_size, true)
        }))
    }

    /// Count `count` accesses at each of `addresses` for its symbol, and for its section or memory map.
    ///
    /// An access in a module image outside the headers and the sections counts for the region at the image base, which is
    /// the headers.
    fn count_accesses(&mut self, run: &mut Run, kind: AccessKind, addresses: &[u64], count: u64) {
        for address in addresses {
            run.count_symbol_access(kind, *address, count, || self.get_exact_symbol(*address));
        }
        let mut rest = addresses;
        while let Some(address) = rest.first() {
            let mut counted = run.count_cached_region_accesses(kind, rest, count);
            if counted == 0 {
                if let Some((base, size, in_range)) = self.find_region_range(*address) {
                    run.count_region_access(kind, base, size, in_range, count);
                }
                counted = 1;
            }
            rest = &rest[counted..];
        }
    }

    /// Add the instructions and the memory accesses that the engine counted to the counts of the current run.
    ///
    /// The counts of an address go to the region and the symbol that it has now. So call this at the end of a run and
    /// before each change of the memory maps, the modules and the symbols.
    pub(crate) fn record_traces(&mut self) {
        if !std::mem::take(&mut self.has_new_traces) {
            return;
        }
        let Some(run) = self.curr_run.clone() else { return };
        let has_accesses = self.config.memory.accesses;
        // The addresses of all executions, and the end in `addresses` and the count of each one.
        let mut addresses: Vec<u64> = Vec::new();
        let mut executions: Vec<(usize, u64)> = Vec::new();
        self.emu_eng.drain_executions(|executed, count| {
            addresses.extend_from_slice(executed);
            executions.push((addresses.len(), count));
        });
        let mut accesses = Vec::new();
        self.emu_eng.drain_accesses(|address, reads, writes| accesses.push((address, reads, writes)));
        let mut run = run.borrow_mut();
        if self.config.code.coverage {
            run.coverage.extend(addresses.iter().copied());
        }
        if has_accesses {
            let mut start = 0;
            for (end, count) in executions {
                self.count_accesses(&mut run, AccessKind::Exec, &addresses[start..end], count);
                start = end;
            }
            for (address, reads, writes) in accesses {
                for (kind, count) in [(AccessKind::Read, reads), (AccessKind::Write, writes)] {
                    if count > 0 {
                        self.count_accesses(&mut run, kind, &[address], count);
                    }
                }
            }
            run.region_cache = RegionCache::default();
        }
    }
}
