//! The API registry: the export entries of the loaded modules, and the traps of the synthetic exports.
//!
//! A trap is a unique address in a reserved range that the emulator never maps. The stub of a synthetic export jumps to
//! its trap, and the fetch fault at the trap tells the emulator which API the guest called.
use std::{collections::BTreeMap, fmt, rc::Rc};

use rustc_hash::FxHashMap;

use crate::{
    bail,
    common::{HookId, PERM_MEM_EXEC},
    errors::Result,
    memmgr::PAGE_SIZE,
    shared::Shared,
    util::winpath,
    windows::{
        api_image::{API_ENTRY_OFFSET, API_SLOT_SIZE, encode_api_stub, encode_jump},
        loaders::{ExportEntry, ExportKind, ExportMap, ImageSource, RuntimeModule},
        winemu::WindowsEmulator,
    },
};

const MODULE_EXTENSIONS: [&str; 6] = [".dll", ".exe", ".sys", ".drv", ".ocx", ".cpl"];

const TRAP_SIZE: u64 = 0x100000;
const TRAP_STRIDE: u64 = 16;

/// Get the name of a module in lowercase, without its directory and its image extension.
pub fn module_name(value: &str) -> String {
    // Strip only image extensions, so that a second call keeps a dotted name such as windows.storage.
    let name = winpath::basename(value).to_lowercase();
    let (root, extension) = winpath::split_extension(&name);
    if MODULE_EXTENSIONS.contains(&extension) { root.to_owned() } else { name }
}

/// The name or the ordinal of an export.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum SymbolRef {
    Name(Rc<str>),
    Ordinal(u32),
}

impl From<&str> for SymbolRef {
    /// `ordinal_<number>` is an ordinal.
    fn from(value: &str) -> Self {
        let ordinal =
            value.strip_prefix("ordinal_").filter(|digits| digits.bytes().all(|byte| byte.is_ascii_digit()));
        match ordinal.and_then(|digits| digits.parse().ok()) {
            Some(ordinal) => Self::Ordinal(ordinal),
            None => Self::Name(value.into()),
        }
    }
}

impl fmt::Display for SymbolRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => f.write_str(name),
            Self::Ordinal(ordinal) => write!(f, "ordinal_{ordinal}"),
        }
    }
}

impl From<u32> for SymbolRef {
    fn from(ordinal: u32) -> Self {
        Self::Ordinal(ordinal)
    }
}

/// An export of a loaded module, or an entry that the emulator added to a synthetic module.
#[derive(Debug)]
pub struct ApiEntry {
    pub module: Shared<RuntimeModule>,
    pub export: ExportEntry,
    pub address: u64,
    pub first_name: Option<Rc<str>>,
    pub trap: Option<u64>,
    pub initialized: bool,
    pub binding_module: Option<Rc<str>>,
    pub binding_name: Option<Rc<str>>,
}

impl ApiEntry {
    fn new(
        module: Shared<RuntimeModule>,
        export: ExportEntry,
        address: u64,
        first_name: Option<Rc<str>>,
        trap: Option<u64>,
    ) -> Shared<Self> {
        Shared::new(Self {
            module,
            export,
            address,
            first_name,
            trap,
            initialized: false,
            binding_module: None,
            binding_name: None,
        })
    }

    pub fn name(&self) -> Rc<str> {
        match self.binding_name.as_ref().or(self.first_name.as_ref()) {
            Some(name) => name.clone(),
            None => format!("ordinal_{}", self.export.ordinal).into(),
        }
    }

    pub fn dll(&self) -> Rc<str> {
        match &self.binding_module {
            Some(name) => name.clone(),
            None => self.module.borrow().name.as_str().into(),
        }
    }

    pub fn symbol(&self) -> String {
        format!("{}.{}", self.dll(), self.name())
    }
}

/// The registry state of one module.
struct Record {
    module: Shared<RuntimeModule>,
    base: u64,
    end: u64,
    exports: Rc<ExportMap>,
    first_trap: Option<u64>,
    /// The block hook that records the call site of a synthetic module.
    entry_hook: Option<HookId>,
    /// The dynamic entries by name or ordinal, in the order of their addresses.
    dynamic: indexmap::IndexMap<SymbolRef, Shared<ApiEntry>>,
    dynamic_addresses: Vec<u64>,
    /// The offset of the next free slot of the `.dyn` section.
    dynamic_offset: u64,
}

/// The export entries of the loaded modules, and the traps of the synthetic exports.
///
/// `register_module` keeps a record of each module. For a synthetic module, it allocates one trap for each stub of the
/// export map, and writes all stubs with one write. The registry makes the `ApiEntry` of an export when a caller first
/// asks for it by address, trap, name or ordinal, because a run uses few of the thousands of exports of the synthetic
/// modules. `dynamic` adds an entry for a name that a synthetic module does not export. The entry is in a slot of the
/// `.dyn` section of the module, and it has its own trap.
#[derive(Default)]
pub struct ApiRegistry {
    pub data_entries: Vec<Shared<ApiEntry>>,
    pub trap_base: Option<u64>,
    trap_count: u64,
    /// The records by the base of the module.
    records: BTreeMap<u64, Record>,
    /// The base of the module of each first trap.
    first_traps: BTreeMap<u64, u64>,
    entries: FxHashMap<u64, Shared<ApiEntry>>,
    dynamic_traps: FxHashMap<u64, Shared<ApiEntry>>,
}

impl ApiRegistry {
    pub fn overlaps_traps(&self, address: u64, size: u64) -> bool {
        self.trap_base
            .is_some_and(|base| address < base + TRAP_SIZE && address.saturating_add(size.max(1)) > base)
    }

    fn get_record(&self, module: &Shared<RuntimeModule>) -> Option<&Record> {
        self.records.get(&module.borrow().base).filter(|record| record.module == *module)
    }

    fn get_record_at(&self, address: u64) -> Option<&Record> {
        self.records
            .range(..=address)
            .next_back()
            .map(|(_, record)| record)
            .filter(|record| address < record.end)
    }

    /// Get the entry of the export at an RVA of a module. The RVA must be in the export map of the module.
    fn make_entry(&mut self, base: u64, rva: u64) -> Shared<ApiEntry> {
        let address = base + rva;
        if let Some(entry) = self.entries.get(&address) {
            return entry.clone();
        }
        let record = &self.records[&base];
        let exports = &record.exports;
        let number = exports.stub_numbers.get(&rva);
        let trap = record.first_trap.zip(number).map(|(first, number)| first + *number as u64 * TRAP_STRIDE);
        let export = exports.entries[exports.first[&rva]].clone();
        let entry = ApiEntry::new(
            record.module.clone(),
            export,
            address,
            exports.first_names.get(&rva).cloned(),
            trap,
        );
        self.entries.insert(address, entry.clone());
        entry
    }

    /// Get the entry of the export or the dynamic entry at an address.
    pub fn get_entry(&mut self, address: u64) -> Option<Shared<ApiEntry>> {
        if let Some(entry) = self.entries.get(&address) {
            return Some(entry.clone());
        }
        let record = self.get_record_at(address)?;
        let base = record.base;
        record.exports.first.contains_key(&(address - base)).then(|| self.make_entry(base, address - base))
    }

    /// Get the entry whose trap is `trap`.
    pub fn get_trap_entry(&mut self, trap: u64) -> Option<Shared<ApiEntry>> {
        if let Some(entry) = self.dynamic_traps.get(&trap) {
            return Some(entry.clone());
        }
        let (first_trap, base) = self.first_traps.range(..=trap).next_back()?;
        let (offset, base) = (trap - first_trap, *base);
        if !offset.is_multiple_of(TRAP_STRIDE) {
            return None;
        }
        let rva = *self.records[&base].exports.stubs.get((offset / TRAP_STRIDE) as usize)?;
        Some(self.make_entry(base, rva))
    }

    /// Get the entries of all exports and the dynamic entries.
    pub fn get_entries(&mut self) -> Vec<Shared<ApiEntry>> {
        let mut entries = Vec::new();
        for base in self.records.keys().copied().collect::<Vec<_>>() {
            let exports = self.records[&base].exports.clone();
            entries.extend(exports.rvas.iter().map(|rva| self.make_entry(base, *rva)));
            entries.extend(self.records[&base].dynamic.values().cloned());
        }
        entries
    }

    pub fn lookup(
        &mut self,
        module: &Shared<RuntimeModule>,
        reference: &SymbolRef,
    ) -> Option<Shared<ApiEntry>> {
        let record = self.get_record(module)?;
        let rva = match reference {
            SymbolRef::Name(name) => record.exports.names.get(name),
            SymbolRef::Ordinal(ordinal) => record.exports.ordinals.get(ordinal),
        };
        match rva.copied() {
            Some(rva) => {
                let base = record.base;
                Some(self.make_entry(base, rva))
            }
            None => record.dynamic.get(reference).cloned(),
        }
    }

    pub fn symbol(&mut self, address: u64) -> Option<String> {
        if let Some(entry) = self.get_entry(address) {
            return Some(entry.borrow().symbol());
        }
        let record = self.get_record_at(address)?;
        // A name for an address inside a slot is only for display. Dispatch uses only the trap.
        let get_last = |addresses: &[u64], address: u64| {
            addresses
                .partition_point(|start| *start <= address)
                .checked_sub(1)
                .map(|position| addresses[position])
        };
        let export = get_last(&record.exports.rvas, address - record.base).map(|rva| record.base + rva);
        let start = export.max(get_last(&record.dynamic_addresses, address))?;
        let nearest = self.get_entry(start).expect("the address has an entry");
        let nearest = nearest.borrow();
        let extent = if nearest.export.kind == ExportKind::Function && nearest.trap.is_some() {
            API_SLOT_SIZE - API_ENTRY_OFFSET
        } else {
            1
        };
        (start < address && address < start + extent)
            .then(|| format!("{}+0x{:x}", nearest.symbol(), address - start))
    }
}

impl WindowsEmulator {
    /// Allocate `count` consecutive traps. Return the first trap.
    ///
    /// # Errors
    /// `Windows`: if the trap range has no address space or no free traps.
    fn allocate_api_traps(&mut self, count: u64) -> Result<u64> {
        let trap_base = match self.api_registry.trap_base {
            Some(base) => base,
            None => {
                let (base, size) = self.get_valid_ranges(TRAP_SIZE, Some(0xF000_0000), None)?;
                if base + size > 0x1_0000_0000 {
                    bail!(Windows, "no address space available for API trap reservation");
                }
                self.mem_reserve(size, Some(base), None, Some("emu.api_traps"), 0, false)?;
                self.api_registry.trap_base = Some(base);
                base
            }
        };
        let offset = self.api_registry.trap_count * TRAP_STRIDE;
        if offset + count * TRAP_STRIDE > TRAP_SIZE {
            bail!(Windows, "API trap reservation exhausted");
        }
        self.api_registry.trap_count += count;
        Ok(trap_base + offset)
    }

    pub fn register_api_module(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        if self.api_registry.get_record(module).is_some() {
            return Ok(());
        }
        let (exports, is_synthetic, base, size) = {
            let module = module.borrow();
            // The report has the counts of each symbol and of each section.
            let sections = module.sections.iter().map(|section| section.virtual_address);
            let shared_pages = sections.filter(|rva| !rva.is_multiple_of(PAGE_SIZE));
            for rva in module.image.exports.rvas.iter().copied().chain(shared_pages) {
                self.emu_eng.count_addresses(module.base + rva, 1);
            }
            let image = &module.image;
            (image.exports.clone(), image.source == ImageSource::Synthetic, module.base, module.image_size)
        };
        let mut first_trap = None;
        if is_synthetic && !exports.stubs.is_empty() {
            let first = self.allocate_api_traps(exports.stubs.len() as u64)?;
            self.write_api_stubs(module, &exports, first)?;
            first_trap = Some(first);
        }
        let entry_hook = if is_synthetic && self.config.memory.accesses {
            Some(self.add_api_entry_hook(base, base + size - 1))
        } else {
            None
        };
        let registry = &mut self.api_registry;
        registry.records.insert(
            base,
            Record {
                module: module.clone(),
                base,
                end: base + size,
                exports: exports.clone(),
                first_trap,
                entry_hook,
                dynamic: Default::default(),
                dynamic_addresses: Vec::new(),
                dynamic_offset: 0,
            },
        );
        if let Some(first_trap) = first_trap {
            registry.first_traps.insert(first_trap, base);
        }
        for rva in &exports.data {
            let entry = registry.make_entry(base, *rva);
            registry.data_entries.push(entry);
        }
        Ok(())
    }

    /// Remove the entries of a module that failed to load. The emulator never uses their traps again.
    pub fn unregister_api_module(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        let registry = &mut self.api_registry;
        if registry.get_record(module).is_none() {
            return Ok(());
        }
        let record = registry.records.remove(&module.borrow().base).expect("the module has a record");
        if let Some(first_trap) = record.first_trap {
            registry.first_traps.remove(&first_trap);
        }
        registry.entries.retain(|_, entry| entry.borrow().module != *module);
        registry.dynamic_traps.retain(|_, entry| entry.borrow().module != *module);
        registry.data_entries.retain(|entry| entry.borrow().module != *module);
        match record.entry_hook {
            Some(hook) => self.remove_hook(hook),
            None => Ok(()),
        }
    }

    /// Write the stubs that jump to the traps of a module, with one write.
    fn write_api_stubs(
        &mut self,
        module: &Shared<RuntimeModule>,
        exports: &ExportMap,
        first_trap: u64,
    ) -> Result<()> {
        let (arch, base) = {
            let module = module.borrow();
            (module.arch, module.base)
        };
        let start = *exports.stubs.iter().min().expect("the module has stubs");
        let end =
            exports.stubs.iter().max().expect("the module has stubs") + (API_SLOT_SIZE - API_ENTRY_OFFSET);
        // Each write of the engine drops the translated code of its range.
        let mut data = self.mem_read(base + start, (end - start) as usize)?;
        for (number, rva) in exports.stubs.iter().enumerate() {
            let stub = encode_api_stub(arch, base + rva, first_trap + number as u64 * TRAP_STRIDE);
            let offset = (rva - start) as usize;
            data[offset..offset + stub.len()].copy_from_slice(&stub);
        }
        self.mem_write(base + start, &data)
    }

    /// Get the entry of a name or an ordinal of a module, and add a dynamic entry if the module does not export it.
    ///
    /// # Errors
    /// `Windows`: if the module is a guest PE or is not registered, the `.dyn` section is full, the guest changed the
    /// section, or no trap is free.
    pub fn get_dynamic_api_entry(
        &mut self,
        module: &Shared<RuntimeModule>,
        reference: &SymbolRef,
    ) -> Result<Shared<ApiEntry>> {
        if let Some(entry) = self.api_registry.lookup(module, reference) {
            return Ok(entry);
        }
        let (arch, base) = {
            let module = module.borrow();
            if module.image.source != ImageSource::Synthetic {
                bail!(Windows, "cannot synthesize an export in a guest PE");
            }
            (module.arch, module.base)
        };
        self.record_traces();
        let slot = self.get_free_api_slot(module)?;
        let address = slot + API_ENTRY_OFFSET;
        let (name, ordinal) = match reference {
            SymbolRef::Name(name) => (Some(name.clone()), 0),
            SymbolRef::Ordinal(ordinal) => (None, *ordinal),
        };
        let export = ExportEntry {
            name: name.clone(),
            address: address - base,
            ordinal,
            kind: ExportKind::Function,
            forwarder: None,
        };
        let trap = self.allocate_api_traps(1)?;
        let entry = ApiEntry::new(module.clone(), export, address, name, Some(trap));
        let mut data = vec![0x90; API_ENTRY_OFFSET as usize];
        data.extend(encode_api_stub(arch, address, trap));
        data.resize(API_SLOT_SIZE as usize, 0xCC);
        self.mem_write(slot, &data)?;
        self.emu_eng.count_addresses(address, 1);
        let registry = &mut self.api_registry;
        registry.entries.insert(address, entry.clone());
        registry.dynamic_traps.insert(trap, entry.clone());
        let record = registry.records.get_mut(&base).expect("the module has a record");
        record.dynamic.insert(reference.clone(), entry.clone());
        record.dynamic_addresses.push(address);
        record.dynamic_offset += API_SLOT_SIZE;
        Ok(entry)
    }

    /// Write a jump to `target` in the next free slot of the `.dyn` section of a synthetic module.
    ///
    /// The jump has no export entry. Return the address of the jump.
    ///
    /// # Errors
    /// `Windows`: if the module is a guest PE or is not registered, the section is full, or the guest changed the
    /// section.
    pub fn add_api_jump(&mut self, module: &Shared<RuntimeModule>, target: u64) -> Result<u64> {
        let (arch, base) = {
            let module = module.borrow();
            if module.image.source != ImageSource::Synthetic {
                bail!(Windows, "cannot add code to a guest PE");
            }
            (module.arch, module.base)
        };
        let slot = self.get_free_api_slot(module)?;
        let mut data = encode_jump(arch, slot, target);
        data.resize(API_SLOT_SIZE as usize, 0xCC);
        self.mem_write(slot, &data)?;
        self.api_registry.records.get_mut(&base).expect("the module has a record").dynamic_offset +=
            API_SLOT_SIZE;
        Ok(slot)
    }

    /// Get the address of the next free slot of the `.dyn` section of a module.
    ///
    /// # Errors
    /// `Windows`: if the module is not registered, the section is full, or the guest changed the slot or its protection.
    fn get_free_api_slot(&mut self, module: &Shared<RuntimeModule>) -> Result<u64> {
        let (name, slot) = {
            let record = self.api_registry.get_record(module);
            let module = module.borrow();
            let name = module.name.clone();
            let Some(record) = record else { bail!(Windows, "module {name} is not registered") };
            let offset = record.dynamic_offset;
            let arena = module.sections.iter().find(|section| section.name == ".dyn");
            let Some(arena) = arena.filter(|arena| offset + API_SLOT_SIZE <= arena.virtual_size) else {
                bail!(Windows, "dynamic API arena exhausted for {name}");
            };
            (name, module.base + arena.virtual_address + offset)
        };
        // Do not write over a guest patch, and do not restore a protection that the guest changed.
        let is_executable = self.get_mem_region(slot).is_some_and(|region| {
            slot + API_SLOT_SIZE <= region.end + 1 && region.perms & PERM_MEM_EXEC != 0
        });
        if !is_executable || self.mem_read(slot, API_SLOT_SIZE as usize)?.iter().any(|byte| *byte != 0xCC) {
            bail!(Windows, "dynamic API arena modified by guest for {name}");
        }
        Ok(slot)
    }
}
