//! The events and the counts that the emulator collects, and the report that they make.
use std::{
    cmp::Reverse,
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    ops::Range,
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use indexmap::IndexMap;
use rustc_hash::{FxHashMap, FxHashSet};

use crate::{
    artifacts::{ArtifactStore, MAX_EMBEDDED_FILE_SIZE, get_sha256},
    bail,
    config::{CodeConfig, MemoryConfig},
    errors::{EmuError, Result},
    profiler_events::{
        AnyEvent, ApiArg, ApiEvent, DirectoryCreateEvent, DirectoryDeleteEvent, EventType, ExceptionEvent,
        FileCreateEvent, FileDeleteEvent, FileOpenEvent, FileReadEvent, FileWriteEvent, Literal,
        MemAllocEvent, MemFreeEvent, MemProtectEvent, MemReadEvent, MemWriteEvent, ModuleLoadEvent,
        NetDnsEvent, NetHttpEvent, NetHttpProtocol, NetTrafficEvent, NetTrafficProtocol, NetTrafficType,
        ProcessCreateEvent, RegCreateKeyEvent, RegDeleteKeyEvent, RegDeleteValueEvent, RegListSubkeysEvent,
        RegOpenKeyEvent, RegReadValueEvent, RegWriteValueEvent, StackEntry, ThreadCreateEvent,
        ThreadInjectEvent, TracePosition,
    },
    report::{
        ApiLoop, ApiLoopSite, Arch, DroppedFile, DynamicCodeContents, DynamicCodeRegion, ErrorInfo, FileType,
        LoadedModule, MemoryAccesses, MemoryLayout, MemoryRegion, ProcessInfo, REPORT_VERSION,
        RegionAccesses, Report, RunReport, RunType, StringCollection, StringsReport, SymbolAccesses,
    },
    shared::Shared,
    windows::{
        guest_callbacks::HandlerState,
        loaders::{InitRoutine, RuntimeModule},
        objman::{Process, Thread},
    },
    winenv::arch::Register,
};

/// Kind of access that the profiler counts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessKind {
    Read,
    Write,
    Exec,
}

/// Read, write and execute counts of one memory range or symbol.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct MemAccess {
    pub base: Option<u64>,
    pub size: u64,
    pub sym: Option<String>,
    pub reads: u64,
    pub writes: u64,
    pub execs: u64,
}

impl MemAccess {
    pub fn count(&mut self, kind: AccessKind, count: u64) {
        match kind {
            AccessKind::Read => self.reads += count,
            AccessKind::Write => self.writes += count,
            AccessKind::Exec => self.execs += count,
        }
    }
}

const REGION_CACHE_SIZE: usize = 4;

/// The regions of the last accesses, the newest first.
#[derive(Clone, Debug, Default)]
pub struct RegionCache {
    /// The address range [start, end) of a region, and its index in `Run::region_access`.
    entries: [(u64, u64, usize); REGION_CACHE_SIZE],
}

impl RegionCache {
    #[inline]
    fn get(&self, address: u64) -> Option<(Range<u64>, usize)> {
        let entry = self.entries.iter().find(|(start, end, _)| (*start..*end).contains(&address));
        entry.map(|&(start, end, index)| (start..end, index))
    }

    fn push_front(&mut self, start: u64, end: u64, index: usize) {
        self.entries.rotate_right(1);
        self.entries[0] = (start, end, index);
    }
}

/// The modules in the PEB of each process, by base address.
pub type PebModuleSnapshot = Vec<(Shared<Process>, IndexMap<u64, Shared<RuntimeModule>>)>;

/// The state of a guest callback sequence, and of the API call that started it, if any.
#[derive(Default)]
pub struct GuestCallbackFrame {
    pub stack_pointer: u64,
    pub return_address: u64,
    /// The address of the API call, or `None` if the frame has no API call or the emulator does not know it.
    pub call_pc: Option<u64>,
    pub argc: usize,
    pub convention: Option<u32>,
    pub function: u64,
    /// The next guest calls: a function and its arguments.
    pub pending: VecDeque<(u64, Vec<u64>)>,
    pub result: Option<u64>,
    /// The initializers of the modules that the API call loads, by address.
    pub initializers: IndexMap<u64, InitRoutine>,
    pub failure_result: u64,
    /// The data to write to guest memory when an initializer fails, with its address.
    pub failure_writes: Vec<(u64, Vec<u8>)>,
    /// The index of the event of the API call in the events of the run that has the frame.
    pub event: Option<usize>,
    pub created_modules: Vec<Shared<RuntimeModule>>,
    pub peb_module_snapshot: PebModuleSnapshot,
    /// The generator handler that runs on this frame, if any.
    pub handler: Option<HandlerState>,
    /// The nonvolatile registers before the first guest call.
    pub saved_registers: Option<Vec<(Register, u64)>>,
}

impl GuestCallbackFrame {
    pub fn new(stack_pointer: u64, return_address: u64, call_pc: Option<u64>) -> Self {
        Self { stack_pointer, return_address, call_pc, ..Self::default() }
    }
}

/// An API name and the return address of a call.
pub type ApiCallSite = (String, Option<u64>);

pub const MAX_API_LOOP_SITES: usize = 16;

/// Count the API calls of a run since its last call from a new call site.
///
/// A call site is an API and a return address. A call from a site that the run did not call before is progress, and it
/// sets the count to 0.
#[derive(Clone, Debug, Default)]
pub struct ApiLoopTracker {
    pub sites: HashSet<ApiCallSite>,
    pub calls: u64,
    pub start: Option<TracePosition>,
    pub site_calls: IndexMap<ApiCallSite, u64>,
}

impl ApiLoopTracker {
    /// Count one API call from `site` at `pos`.
    pub fn record(&mut self, site: ApiCallSite, pos: &TracePosition) {
        if !self.sites.contains(&site) {
            self.sites.insert(site);
            self.calls = 0;
            self.start = None;
            self.site_calls.clear();
            return;
        }
        if self.start.is_none() {
            self.start = Some(pos.clone());
        }
        self.calls += 1;
        *self.site_calls.entry(site).or_insert(0) += 1;
    }

    /// Get the calls since the last new call site, with the sites that have the most calls first.
    pub fn get_loop(&self) -> Option<ApiLoop> {
        let start = self.start.clone()?;
        let mut ranked: Vec<_> = self.site_calls.iter().collect();
        ranked.sort_by_key(|(_, calls)| Reverse(**calls));
        let sites = ranked
            .into_iter()
            .take(MAX_API_LOOP_SITES)
            .map(|((name, return_address), &calls)| ApiLoopSite {
                api_name: name.clone(),
                return_address: *return_address,
                calls,
            })
            .collect();
        Some(ApiLoop { start, calls: self.calls, sites })
    }
}

/// A dynamic code region where code ran in a run, and its snapshots.
#[derive(Clone, Debug)]
pub struct DynamicCode {
    pub base: u64,
    pub size: u64,
    pub tag: Option<String>,
    pub contents: Vec<DynamicCodeContents>,
    pub limit_reached: bool,
}

/// One unit of execution in the run queue, and the report data that the run collects.
///
/// A run starts at one address: an entry point, an export, a TLS callback, a thread or a child process.
#[derive(Default)]
pub struct Run {
    pub instr_cnt: u64,
    /// The execution time in seconds.
    pub execution_elapsed: f64,
    pub budget_instructions: u64,
    pub guest_initialization: Option<InitRoutine>,
    pub return_value: Option<u64>,
    /// The events. A report shares them until the next change.
    pub events: Arc<Vec<AnyEvent>>,
    /// The number that the next event or dynamic code contents record gets as `pos.seq`.
    pub next_seq: u64,
    /// The index in `events` of the first event after the last dynamic code contents record. A repeat API call does
    /// not merge into an event before it.
    pub api_merge_start: usize,
    /// The access counts of each symbol, by address.
    pub sym_access: FxHashMap<u64, MemAccess>,
    /// The files that the guest dropped, up to the end of the run. `None` in kernel mode.
    pub dropped_files: Option<Vec<DroppedFile>>,
    /// The access counts of each region, by the base of the region in the report. The cache holds indexes of this
    /// map, so do not remove entries.
    pub region_access: IndexMap<u64, MemAccess>,
    /// The dynamic code regions where code ran, by base, in the order of the first time.
    pub dynamic_code: IndexMap<u64, DynamicCode>,
    pub process_context: Option<Shared<Process>>,
    pub thread: Option<Shared<Thread>>,
    pub stack: Option<MemAccess>,
    pub guest_callbacks: Vec<Shared<GuestCallbackFrame>>,
    pub region_cache: RegionCache,

    pub args: Vec<u64>,
    /// The registers to set at the start of the run.
    pub registers: IndexMap<Register, u64>,
    pub start_addr: Option<u64>,
    pub r#type: Option<RunType>,
    pub name: Option<String>,
    pub error: Option<ErrorInfo>,
    pub num_apis: u64,
    pub api_loop: ApiLoopTracker,
    pub coverage: FxHashSet<u64>,
    pub memory_regions: Vec<Arc<MemoryRegion>>,
    pub loaded_modules: Vec<LoadedModule>,
}

impl Run {
    pub fn new() -> Self {
        Self::default()
    }

    /// Get the number of APIs that the run called.
    pub fn get_api_count(&self) -> u64 {
        self.num_apis
    }

    /// Change the return value of the API event at `index`.
    pub fn set_api_return_value(&mut self, index: usize, value: Option<u64>) {
        if let Some(AnyEvent::Api(event)) = Arc::make_mut(&mut self.events).get_mut(index) {
            event.return_value = value;
        }
    }

    /// Get a copy of `pos` with the next record number of the run as `seq`.
    pub fn assign_seq(&mut self, pos: &TracePosition) -> TracePosition {
        let assigned = TracePosition { seq: Some(self.next_seq), ..pos.clone() };
        self.next_seq += 1;
        assigned
    }

    /// Give `event` the next record number of the run and add it to the events.
    pub fn add_event(&mut self, event: impl Into<AnyEvent>) {
        let mut event = event.into();
        *event.pos_mut() = self.assign_seq(event.pos());
        Arc::make_mut(&mut self.events).push(event);
    }

    /// Add a contents record with the next record number of the run to the dynamic code region at `base`.
    ///
    /// # Errors
    /// `Value`: if the run has no dynamic code region at `base`.
    pub fn add_dynamic_code_contents(
        &mut self,
        base: u64,
        pos: &TracePosition,
        data_ref: Option<String>,
    ) -> Result<()> {
        let pos = self.assign_seq(pos);
        self.get_dynamic_code(base)?.contents.push(DynamicCodeContents { pos, data_ref });
        self.api_merge_start = self.events.len();
        Ok(())
    }

    fn get_dynamic_code(&mut self, base: u64) -> Result<&mut DynamicCode> {
        let region = self.dynamic_code.get_mut(&base);
        region.ok_or_else(|| EmuError::Value(format!("no dynamic code region at 0x{base:x}")))
    }

    /// Get the type and the name of the run for log messages, for example `export DllRegisterServer`.
    pub fn get_label(&self) -> String {
        let kind = self.r#type.map_or("unknown", RunType::as_str);
        match self.name.as_deref() {
            None | Some("") => kind.to_string(),
            Some(name) => format!("{kind} {name}"),
        }
    }

    /// Count accesses at `address` for its symbol. `find_symbol` gives the symbol at an address without counts.
    #[inline]
    pub fn count_symbol_access(
        &mut self,
        kind: AccessKind,
        address: u64,
        count: u64,
        find_symbol: impl FnOnce() -> Option<String>,
    ) {
        if let Some(access) = self.sym_access.get_mut(&address) {
            access.count(kind, count);
        } else if let Some(symbol) = find_symbol() {
            let mut access = MemAccess { sym: Some(symbol), ..MemAccess::default() };
            access.count(kind, count);
            self.sym_access.insert(address, access);
        }
    }

    /// Count `count` accesses at each of the first addresses that are in the same region, if one of the last regions
    /// contains them. Return the number of these addresses.
    #[inline]
    pub fn count_cached_region_accesses(&mut self, kind: AccessKind, addresses: &[u64], count: u64) -> usize {
        let Some((range, index)) = addresses.first().and_then(|address| self.region_cache.get(*address))
        else {
            return 0;
        };
        let number = addresses.iter().take_while(|address| range.contains(address)).count();
        self.region_access[index].count(kind, number as u64 * count);
        number
    }

    /// Count accesses in the region of the report at `base`. `in_range` tells if the region contains the address of
    /// the access. An access in a module image outside the headers and the sections counts for the headers.
    pub fn count_region_access(
        &mut self,
        kind: AccessKind,
        base: u64,
        size: u64,
        in_range: bool,
        count: u64,
    ) {
        let entry = self.region_access.entry(base);
        let index = entry.index();
        entry
            .or_insert_with(|| MemAccess { base: Some(base), size, ..MemAccess::default() })
            .count(kind, count);
        if in_range {
            self.region_cache.push_front(base, base.saturating_add(size), index);
        }
    }
}

/// Get the process of a run.
fn get_run_process(run: &Run) -> Option<Shared<Process>> {
    run.process_context.clone().or_else(|| run.thread.as_ref()?.borrow().process.clone())
}

/// Get the payload keys that the runs refer to.
pub fn get_data_refs(runs: &[RunReport]) -> HashSet<&str> {
    let mut refs = HashSet::new();
    for run in runs {
        refs.extend(run.events.iter().filter_map(AnyEvent::data_ref));
        refs.extend(run.dropped_files.iter().flatten().filter_map(|file| file.data_ref.as_deref()));
        let contents = run.dynamic_code.iter().flat_map(|region| &region.contents);
        refs.extend(contents.filter_map(|contents| contents.data_ref.as_deref()));
        let layout = run.memory.iter().flat_map(|memory| &memory.layout);
        refs.extend(layout.filter_map(|region| region.data_ref.as_deref()));
    }
    refs
}

/// The input of the emulation, and the errors that do not belong to one run.
#[derive(Clone, Debug, Default)]
pub struct InputMetadata {
    pub path: Option<String>,
    pub sha256: Option<String>,
    pub size: Option<u64>,
    pub arch: Option<Arch>,
    pub file_type: Option<FileType>,
    pub image_base: Option<u64>,
    pub pid: Option<u32>,
    pub emu_version: String,
    /// The emulated OS version, for example `windows.10_0`.
    pub os_run: Option<String>,
    pub errors: Vec<ErrorInfo>,
}

/// The optional values of a file or registry event. A handle or a buffer of 0 and an empty list are no value.
#[derive(Clone, Debug, Default)]
pub struct AccessDetails<'a> {
    /// The name of a registry value.
    pub value_name: Option<String>,
    pub data: &'a [u8],
    pub handle: u64,
    /// Names of the disposition flags.
    pub disposition: Vec<String>,
    /// Names of the access rights.
    pub access: Vec<String>,
    pub buffer: u64,
    pub size: Option<u64>,
}

/// The values of a process, memory or thread event. The event type sets which values it needs.
#[derive(Clone, Debug, Default)]
pub struct ProcessEventDetails<'a> {
    pub base: Option<u64>,
    pub size: Option<u64>,
    pub permissions: Option<String>,
    pub data: Option<&'a [u8]>,
    pub start_address: Option<u64>,
    pub param: Option<u64>,
    pub tid: Option<u32>,
}

/// The values of an exception event.
#[derive(Clone, Debug, Default)]
pub struct ExceptionDetails {
    pub instruction: Option<String>,
    pub exception_code: u64,
    pub handler_address: u64,
    pub registers: IndexMap<String, u64>,
    pub address: Option<u64>,
    pub pc_module: Option<String>,
    pub pc_offset: Option<u64>,
    pub stack: Option<Vec<StackEntry>>,
}

/// Collect the events of all runs and build the report.
pub struct Profiler {
    pub memory_config: MemoryConfig,
    pub code_config: CodeConfig,
    /// The start of the report clock, as Unix time in seconds.
    pub start_time: f64,
    /// The strings of the input file.
    pub strings: StringCollection,
    /// The strings that the guest made in memory.
    pub decoded_strings: StringCollection,
    pub clock_started: bool,
    pub runtime: f64,
    /// The emulator shares the metadata, and adds the values that it knows only after the load.
    pub meta: Shared<InputMetadata>,
    pub runs: Vec<Shared<Run>>,
    pub artifact_store: ArtifactStore,
    /// The processes that are targets of process, memory and thread events, by process ID.
    pub target_processes: BTreeMap<u32, Shared<Process>>,
    /// The ID of the creator of each process that the guest created, by process ID.
    pub parent_pids: HashMap<u32, u32>,
}

impl Default for Profiler {
    fn default() -> Self {
        Self::new(MemoryConfig::default(), CodeConfig::default())
    }
}

impl Profiler {
    pub fn new(memory: MemoryConfig, code: CodeConfig) -> Self {
        Self {
            memory_config: memory,
            code_config: code,
            start_time: get_unix_time(),
            strings: StringCollection::default(),
            decoded_strings: StringCollection::default(),
            clock_started: false,
            runtime: 0.0,
            meta: Shared::new(InputMetadata::default()),
            runs: Vec::new(),
            artifact_store: ArtifactStore::new(),
            target_processes: BTreeMap::new(),
            parent_pids: HashMap::new(),
        }
    }

    /// Set the metadata of the input, such as the path and the SHA-256, for the report.
    pub fn add_input_metadata(&mut self, meta: Shared<InputMetadata>) {
        self.meta = meta;
    }

    /// Start the report clock, if it is not started.
    ///
    /// The emulator calls this on each start of the run queue, so the clock starts at the first start.
    pub fn start_clock(&mut self) {
        if !self.clock_started {
            self.start_time = get_unix_time();
            self.clock_started = true;
        }
    }

    /// Get the number of seconds since the start of the report clock.
    pub fn get_run_time(&self) -> f64 {
        get_unix_time() - self.start_time
    }

    /// Save the time since the start of the report clock as the runtime of the report.
    pub fn stop_run_clock(&mut self) {
        self.runtime = self.get_run_time();
    }

    /// Add a run to the report.
    pub fn add_run(&mut self, run: Shared<Run>) {
        self.runs.push(run);
    }

    /// Store the data, cut to `limit` bytes, and return its artifact reference.
    pub fn put_binary_data(&mut self, data: &[u8], limit: Option<usize>) -> Option<String> {
        if data.is_empty() {
            return None;
        }
        let length = limit.map_or(data.len(), |limit| limit.min(data.len()));
        Some(self.artifact_store.put_bytes(&data[..length]))
    }

    /// Append the data to an artifact, cut the result to `limit` bytes, and return the new reference.
    pub fn merge_binary_data(
        &mut self,
        artifact_ref: Option<&str>,
        data: &[u8],
        limit: Option<usize>,
    ) -> Result<Option<String>> {
        let Some(artifact_ref) = artifact_ref else {
            return Ok(self.put_binary_data(data, limit));
        };
        let size = self.artifact_store.get_size(artifact_ref);
        let is_full = limit.is_some_and(|limit| size == Some(limit as u64));
        if data.is_empty() || is_full {
            return Ok(Some(artifact_ref.to_string()));
        }
        let mut merged = self.artifact_store.get_bytes(artifact_ref)?;
        merged.extend_from_slice(data);
        if let Some(limit) = limit {
            merged.truncate(limit);
        }
        Ok(Some(self.artifact_store.put_bytes(&merged)))
    }

    /// Add an error to the top-level `errors` list of the report.
    pub fn record_error_event(&mut self, error: ErrorInfo) {
        self.meta.borrow_mut().errors.push(error);
    }

    /// Record the files that the guest dropped, up to the end of the run: the path and the data of each file.
    pub fn record_dropped_files_event<D: AsRef<[u8]>>(
        &mut self,
        run: &mut Run,
        files: impl IntoIterator<Item = (String, D)>,
    ) {
        let mut dropped_files = Vec::new();
        for (path, data) in files {
            let data = data.as_ref();
            let data_ref =
                if data.len() <= MAX_EMBEDDED_FILE_SIZE { self.put_binary_data(data, None) } else { None };
            let sha256 = data_ref.clone().unwrap_or_else(|| get_sha256(data));
            dropped_files.push(DroppedFile { path, size: data.len() as u64, sha256, data_ref });
        }
        run.dropped_files = Some(dropped_files);
    }

    /// Record a call to an API, with the arguments and the return value. Return the index of its event in the run.
    ///
    /// If `deduplicate` is true, the profiler does not add a call that has the same API, pc, return address, shown
    /// arguments and return value as one of the last 3 events of the run. It adds 1 to `calls` of that event and
    /// returns its index. Calls through one thunk have the same pc, and the return address keeps the calls of different
    /// callers apart. The shown argument values are compared, not the raw values, so a loop that passes the same string
    /// from a different buffer gives one event.
    ///
    /// Each call takes a record number, also a call that the profiler does not add. The profiler compares only the
    /// events after the last dynamic code contents record of the run, so all calls of one event are on the same side of
    /// each contents record.
    #[allow(clippy::too_many_arguments)]
    pub fn record_api_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        name: &str,
        ret: Option<u64>,
        args: Vec<ApiArg>,
        deduplicate: bool,
        return_address: Option<u64>,
    ) -> usize {
        let pos = run.assign_seq(pos);
        run.num_apis += 1;
        run.api_loop.record((name.to_string(), return_address), &pos);

        if deduplicate {
            let first = run.events.len().saturating_sub(3).max(run.api_merge_start);
            for index in (first..run.events.len()).rev() {
                if let AnyEvent::Api(event) = &mut Arc::make_mut(&mut run.events)[index]
                    && event.pos.pc == pos.pc
                    && event.return_address == return_address
                    && event.api_name == name
                    && has_same_shown_args(&event.args, &args)
                    && event.return_value == ret
                {
                    event.calls += 1;
                    return index;
                }
            }
        }
        let event = ApiEvent {
            pos,
            event: Literal,
            api_name: name.to_string(),
            args,
            return_value: ret,
            return_address,
            calls: 1,
        };
        Arc::make_mut(&mut run.events).push(event.into());
        run.events.len() - 1
    }

    /// Record a file event: create, open, read, write or delete of a file, or create or delete of a directory.
    ///
    /// A read or a write merges with the last event of the same type and path in the run. The data preview keeps the
    /// first 1024 bytes.
    ///
    /// # Errors
    /// `Value`: if `event_type` is not a file event type.
    pub fn record_file_access_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        path: &str,
        event_type: EventType,
        details: AccessDetails,
    ) -> Result<()> {
        for event in Arc::make_mut(&mut run.events).iter_mut().rev() {
            let (event_path, event_size, event_data_ref) = match event {
                AnyEvent::FileRead(e) if event_type == EventType::FileRead => {
                    (&e.path, &mut e.size, &mut e.data_ref)
                }
                AnyEvent::FileWrite(e) if event_type == EventType::FileWrite => {
                    (&e.path, &mut e.size, &mut e.data_ref)
                }
                _ => continue,
            };
            if event_path != path {
                continue;
            }
            if let Some(size) = details.size.filter(|&size| size != 0) {
                *event_size = Some(event_size.unwrap_or(0).saturating_add(size));
            }
            if !details.data.is_empty() {
                *event_data_ref =
                    self.merge_binary_data(event_data_ref.as_deref(), details.data, Some(1024))?;
            }
            return Ok(());
        }

        let data_ref = self.put_binary_data(details.data, Some(1024));

        let pos = pos.clone();
        let path = path.to_string();
        let handle = get_nonzero(details.handle);
        let buffer = get_nonzero(details.buffer);
        let size = details.size;
        let open_flags = get_nonempty(details.disposition);
        let access_flags = get_nonempty(details.access);
        let event: AnyEvent = match event_type {
            EventType::FileCreate => {
                FileCreateEvent { pos, event: Literal, path, handle, open_flags, access_flags }.into()
            }
            EventType::FileOpen => {
                FileOpenEvent { pos, event: Literal, path, handle, open_flags, access_flags }.into()
            }
            EventType::FileRead => {
                FileReadEvent { pos, event: Literal, path, handle, size, data_ref, buffer }.into()
            }
            EventType::FileWrite => {
                FileWriteEvent { pos, event: Literal, path, handle, size, data_ref, buffer }.into()
            }
            EventType::FileDelete => FileDeleteEvent { pos, event: Literal, path }.into(),
            EventType::DirectoryCreate => DirectoryCreateEvent { pos, event: Literal, path }.into(),
            EventType::DirectoryDelete => DirectoryDeleteEvent { pos, event: Literal, path }.into(),
            _ => bail!(Value, "not a file event type: {event_type}"),
        };

        run.add_event(event);
        Ok(())
    }

    /// Record a registry event: open, create, list or delete of a key, or read, write or delete of a value.
    ///
    /// # Errors
    /// `Value`: if `event_type` is not a registry event type.
    pub fn record_registry_access_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        path: &str,
        event_type: EventType,
        details: AccessDetails,
    ) -> Result<()> {
        let data_ref = self.put_binary_data(details.data, Some(1024));

        let pos = pos.clone();
        let path = path.to_string();
        let handle = get_nonzero(details.handle);
        let buffer = get_nonzero(details.buffer);
        let size = details.size;
        let value_name = details.value_name;
        let open_flags = get_nonempty(details.disposition);
        let access_flags = get_nonempty(details.access);
        let event: AnyEvent = match event_type {
            EventType::RegOpenKey => {
                RegOpenKeyEvent { pos, event: Literal, path, handle, access_flags }.into()
            }
            EventType::RegCreateKey => {
                RegCreateKeyEvent { pos, event: Literal, path, handle, open_flags, access_flags }.into()
            }
            EventType::RegReadValue => {
                RegReadValueEvent { pos, event: Literal, path, handle, value_name, size, data_ref, buffer }
                    .into()
            }
            EventType::RegWriteValue => {
                RegWriteValueEvent { pos, event: Literal, path, handle, value_name, size, data_ref, buffer }
                    .into()
            }
            EventType::RegListSubkeys => RegListSubkeysEvent { pos, event: Literal, path, handle }.into(),
            EventType::RegDeleteKey => RegDeleteKeyEvent { pos, event: Literal, path, handle }.into(),
            EventType::RegDeleteValue => {
                RegDeleteValueEvent { pos, event: Literal, path, handle, value_name }.into()
            }
            _ => bail!(Value, "not a registry event type: {event_type}"),
        };

        run.add_event(event);
        Ok(())
    }

    /// Record a process, memory or thread event.
    ///
    /// `pos` gives the process and the thread that do the operation, and `proc` is the target process. The `pid` of the
    /// event is the target process ID, or `None` when the target is the process of the actor.
    ///
    /// Each memory read or write gets its own event, with all the bytes of the call. Above `MAX_EMBEDDED_FILE_SIZE`,
    /// the event has no `data_ref`.
    ///
    /// # Errors
    /// `Value`: if `event_type` is not a process, memory or thread event type, or if `details` does not have a value
    /// that the event type needs.
    pub fn record_process_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        proc: &Shared<Process>,
        event_type: EventType,
        details: ProcessEventDetails,
    ) -> Result<()> {
        let (id, path, command_line) = {
            let proc = proc.borrow();
            (proc.id, proc.path.clone(), proc.cmdline.clone())
        };
        let pid = (id != pos.pid).then_some(id);
        self.target_processes.entry(id).or_insert_with(|| proc.clone());

        let pos = pos.clone();
        let event: AnyEvent = match event_type {
            EventType::ProcessCreate => {
                if pos.pid != 0 {
                    self.parent_pids.insert(id, pos.pid);
                }
                ProcessCreateEvent { pos, event: Literal, path, command_line, pid }.into()
            }
            EventType::MemAlloc => MemAllocEvent {
                pos,
                event: Literal,
                path,
                base: details.base.unwrap_or(0),
                size: details.size.unwrap_or(0),
                permissions: get_required(details.permissions, "permissions")?,
                pid,
            }
            .into(),
            EventType::MemProtect => MemProtectEvent {
                pos,
                event: Literal,
                path,
                base: details.base.unwrap_or(0),
                size: details.size.unwrap_or(0),
                permissions: get_required(details.permissions, "permissions")?,
                pid,
            }
            .into(),
            EventType::MemFree => MemFreeEvent {
                pos,
                event: Literal,
                path,
                base: details.base.unwrap_or(0),
                size: details.size.unwrap_or(0),
                pid,
            }
            .into(),
            EventType::MemWrite | EventType::MemRead => {
                let data = get_required(details.data, "data")?;
                let data_ref = if data.len() <= MAX_EMBEDDED_FILE_SIZE {
                    self.put_binary_data(data, None)
                } else {
                    None
                };
                let base = get_required(details.base, "base")?;
                let size = get_required(details.size, "size")?;
                if event_type == EventType::MemWrite {
                    MemWriteEvent { pos, event: Literal, path, base, size, data_ref, pid }.into()
                } else {
                    MemReadEvent { pos, event: Literal, path, base, size, data_ref, pid }.into()
                }
            }
            EventType::ThreadInject | EventType::ThreadCreate => {
                let start_address = get_required(details.start_address, "start_address")?;
                let param = get_required(details.param, "param")?;
                let tid = details.tid;
                if event_type == EventType::ThreadInject {
                    ThreadInjectEvent { pos, event: Literal, path, start_address, param, pid, tid }.into()
                } else {
                    ThreadCreateEvent { pos, event: Literal, path, start_address, param, pid, tid }.into()
                }
            }
            _ => bail!(Value, "not a process event type: {event_type}"),
        };

        run.add_event(event);
        Ok(())
    }

    /// Record a DNS lookup. The profiler adds one event for each query and response in a run.
    pub fn record_dns_event(&mut self, run: &mut Run, pos: &TracePosition, domain: &str, ip: &str) {
        let is_known = run.events.iter().any(|event| {
            matches!(event, AnyEvent::NetDns(e) if e.query == domain && e.response.as_deref().unwrap_or_default() == ip)
        });
        if is_known {
            return;
        }
        run.add_event(NetDnsEvent {
            pos: pos.clone(),
            event: Literal,
            query: domain.to_string(),
            response: (!ip.is_empty()).then(|| ip.to_string()),
        });
    }

    /// Record an HTTP request. The profiler adds one event for each server, port, protocol and headers in a run.
    #[allow(clippy::too_many_arguments)]
    pub fn record_http_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        server: &str,
        port: u64,
        headers: &str,
        body: &[u8],
        secure: bool,
    ) {
        let proto = if secure { NetHttpProtocol::Https } else { NetHttpProtocol::Http };
        let headers = (!headers.is_empty()).then_some(headers);
        let is_known = run.events.iter().any(|event| {
            matches!(event, AnyEvent::NetHttp(e) if e.server == server
                && e.port == port
                && e.proto == proto
                && e.headers.as_deref() == headers)
        });
        if is_known {
            return;
        }
        run.add_event(NetHttpEvent {
            pos: pos.clone(),
            event: Literal,
            server: server.to_string(),
            port,
            proto,
            headers: headers.map(str::to_string),
            data_ref: self.put_binary_data(body, Some(0x3000)),
        });
    }

    /// Record a module that the guest loads at run time.
    pub fn record_module_load_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        name: &str,
        path: &str,
        base: u64,
        size: u64,
    ) {
        let (name, path) = (name.to_string(), path.to_string());
        run.add_event(ModuleLoadEvent { pos: pos.clone(), event: Literal, name, path, base, size });
    }

    /// Record a dynamic code region that the guest runs. The profiler adds each base address once per run.
    pub fn record_dynamic_code(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        tag: Option<String>,
        base: u64,
        size: u64,
        data: Option<&[u8]>,
    ) -> Result<()> {
        if run.dynamic_code.contains_key(&base) {
            return Ok(());
        }
        let data_ref = data.map(|data| self.artifact_store.put_bytes(data));
        let region = DynamicCode { base, size, tag, contents: Vec::new(), limit_reached: false };
        run.dynamic_code.insert(base, region);
        run.add_dynamic_code_contents(base, pos, data_ref)
    }

    /// Record one more snapshot of the dynamic code region at `base`.
    ///
    /// Return `false`, and record nothing, if the data is the same as the last snapshot of the region.
    ///
    /// # Errors
    /// `Value`: if the run has no dynamic code region at `base`.
    pub fn record_dynamic_code_snapshot(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        base: u64,
        data: &[u8],
    ) -> Result<bool> {
        let region = run.get_dynamic_code(base)?;
        let data_ref = Some(self.artifact_store.put_bytes(data));
        if region.contents.last().is_some_and(|contents| contents.data_ref == data_ref) {
            return Ok(false);
        }
        run.add_dynamic_code_contents(base, pos, data_ref)?;
        Ok(true)
    }

    /// Record that the dynamic code region at `base` changed again after its last allowed snapshot.
    ///
    /// # Errors
    /// `Value`: if the run has no dynamic code region at `base`.
    pub fn record_dynamic_code_limit(&mut self, run: &mut Run, base: u64) -> Result<()> {
        run.get_dynamic_code(base)?.limit_reached = true;
        Ok(())
    }

    /// Record socket traffic.
    #[allow(clippy::too_many_arguments)]
    pub fn record_network_event(
        &mut self,
        run: &mut Run,
        pos: &TracePosition,
        server: &str,
        port: u64,
        typ: Option<NetTrafficType>,
        proto: NetTrafficProtocol,
        data: &[u8],
        method: &str,
    ) {
        let data_ref = self.put_binary_data(data, Some(0x3000));
        run.add_event(NetTrafficEvent {
            pos: pos.clone(),
            event: Literal,
            server: server.to_string(),
            port,
            proto,
            r#type: typ,
            data_ref,
            method: (!method.is_empty()).then(|| method.to_string()),
        });
    }

    /// Record an exception that the emulator sends to a guest handler.
    pub fn record_exception_event(&mut self, run: &mut Run, pos: &TracePosition, details: ExceptionDetails) {
        run.add_event(ExceptionEvent {
            pos: pos.clone(),
            event: Literal,
            instruction: details.instruction,
            exception_code: details.exception_code,
            handler_address: details.handler_address,
            registers: details.registers,
            address: details.address,
            pc_module: details.pc_module,
            pc_offset: details.pc_offset,
            stack: details.stack,
        });
    }

    /// Get the report as compact JSON, with no indentation. Fields without a value are left out.
    pub fn get_json_report(&self, instructions_counted: bool) -> Result<String> {
        Ok(self.get_report(instructions_counted)?.model_dump_json(None))
    }

    /// Build the report from the runs, the strings and the artifacts.
    ///
    /// Without `instructions_counted`, no hook counted the instructions, and the runs have no `instruction_count`.
    ///
    /// # Errors
    /// `Value`: if a run has no start address or no type.
    pub fn get_report(&self, instructions_counted: bool) -> Result<Report> {
        let mut run_reports = Vec::with_capacity(self.runs.len());
        let mut processes = self.target_processes.clone();
        let mut process_runs: HashMap<u32, Vec<usize>> = HashMap::new();

        for (index, run) in self.runs.iter().enumerate() {
            let run = run.borrow();

            let mut pid = None;
            if let Some(process) = get_run_process(&run) {
                let id = process.borrow().id;
                pid = Some(id);
                processes.entry(id).or_insert(process);
                process_runs.entry(id).or_default().push(index);
            }

            let Some(start_address) = run.start_addr else { bail!(Value, "run has no start address") };
            let Some(run_type) = run.r#type else { bail!(Value, "run has no type") };
            let has_layout = !run.memory_regions.is_empty() || !run.loaded_modules.is_empty();
            run_reports.push(RunReport {
                r#type: run_type,
                name: run.name.clone().filter(|name| !name.is_empty()),
                start_address,
                args: run.args.clone(),
                pid,
                tid: run.thread.as_ref().map(|thread| thread.borrow().tid),
                instruction_count: instructions_counted.then_some(run.instr_cnt),
                api_call_count: run.num_apis,
                return_value: run.return_value,
                error: run.error.clone(),
                events: run.events.clone(),
                accesses: self.memory_config.accesses.then(|| get_memory_accesses(&run)),
                dynamic_code: self.get_dynamic_code_regions(&run),
                coverage: self.code_config.coverage.then(|| {
                    let mut coverage: Vec<u64> = run.coverage.iter().copied().collect();
                    coverage.sort_unstable();
                    coverage
                }),
                dropped_files: run.dropped_files.clone(),
                memory: has_layout.then(|| MemoryLayout {
                    layout: run.memory_regions.clone(),
                    modules: run.loaded_modules.clone(),
                }),
            });
        }

        let processes = processes
            .into_iter()
            .map(|(pid, process)| {
                let process = process.borrow();
                ProcessInfo {
                    pid,
                    parent_pid: self.parent_pids.get(&pid).copied(),
                    path: (!process.path.is_empty()).then(|| process.path.clone()),
                    command_line: (!process.cmdline.is_empty()).then(|| process.cmdline.clone()),
                    runs: process_runs.remove(&pid).unwrap_or_default(),
                }
            })
            .collect();

        let meta = self.meta.borrow();
        Ok(Report {
            report_version: REPORT_VERSION.to_string(),
            emulation_total_runtime: round_to_milliseconds(self.runtime),
            timestamp: self.start_time as i64,
            arch: meta.arch,
            path: meta.path.clone(),
            sha256: meta.sha256.clone(),
            size: meta.size,
            file_type: meta.file_type,
            image_base: meta.image_base,
            pid: meta.pid,
            errors: meta.errors.clone(),
            strings: self.memory_config.strings.then(|| StringsReport {
                r#static: self.strings.clone(),
                in_memory: self.decoded_strings.clone(),
            }),
            data: self.artifact_store.to_report_data(&get_data_refs(&run_reports)),
            processes,
            runs: run_reports,
        })
    }

    fn get_dynamic_code_regions(&self, run: &Run) -> Vec<DynamicCodeRegion> {
        let snapshots = self.memory_config.dynamic_code_contents.enabled;
        let regions = run.dynamic_code.values().map(|region| DynamicCodeRegion {
            region: region.base,
            size: region.size,
            tag: region.tag.clone(),
            contents: region.contents.clone(),
            limit_reached: snapshots.then_some(region.limit_reached),
        });
        regions.collect()
    }
}

fn get_memory_accesses(run: &Run) -> MemoryAccesses {
    let mut regions: Vec<_> = run.region_access.iter().collect();
    regions.sort_unstable_by_key(|(base, _)| **base);
    let regions = regions.into_iter().map(|(&region, access)| RegionAccesses {
        region,
        reads: access.reads,
        writes: access.writes,
        execs: access.execs,
    });

    let mut symbols: Vec<_> = run.sym_access.iter().collect();
    symbols.sort_unstable_by_key(|(address, _)| **address);
    let symbols = symbols.into_iter().filter_map(|(_, access)| {
        Some(SymbolAccesses {
            symbol: access.sym.clone()?,
            reads: access.reads,
            writes: access.writes,
            execs: access.execs,
        })
    });

    MemoryAccesses { regions: regions.collect(), symbols: symbols.collect() }
}

fn has_same_shown_args(a: &[ApiArg], b: &[ApiArg]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(a, b)| a.name == b.name && a.r#type == b.r#type && a.display == b.display)
}

fn get_nonzero(value: u64) -> Option<u64> {
    (value != 0).then_some(value)
}

fn get_nonempty(flags: Vec<String>) -> Option<Vec<String>> {
    (!flags.is_empty()).then_some(flags)
}

fn get_required<T>(value: Option<T>, name: &str) -> Result<T> {
    value.ok_or_else(|| EmuError::Value(format!("'{name}'")))
}

fn get_unix_time() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |elapsed| elapsed.as_secs_f64())
}

/// Round to the nearest value with three decimals. An exact half goes to the even digit.
fn round_to_milliseconds(seconds: f64) -> f64 {
    format!("{seconds:.3}").parse().unwrap_or(seconds)
}
