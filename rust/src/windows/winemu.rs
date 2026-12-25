//! The base of the user mode and kernel mode emulators.
//!
//! `WindowsEmulator` holds the whole state of an emulation: guest memory, the CPU engine, processes, threads, modules and
//! runs. Each file that needs it adds methods in its own `impl` block:
//!
//! - `memmgr` and `binemu` add memory, registers, the stack and hooks.
//! - `winemu::runs` has the run queue, the run loop and the limits.
//! - `winemu::faults` handles the memory faults, the interrupts and the instructions that stop the engine.
//! - `winemu::api_calls` runs the code of the APIs that the guest calls.
//! - `winemu::machine` creates the Windows structures and maps images.
//! - `winemu::regions` gives the memory regions, symbols and errors for the report.
//! - `win32` and `kernel` have what is different in user mode and in kernel mode.
use std::{
    collections::HashMap,
    rc::Rc,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

use indexmap::IndexMap;
use rustc_hash::FxHashMap;

use crate::{
    bail,
    binemu::DynCodeWatches,
    common::{Hook, HookId},
    config::{SpeakeasyConfig, parse_start_time},
    disasm::Disassembler,
    engines::icicle_eng::{EmuEngine, TSC_FREQUENCY},
    errors::{EmuError, Result},
    memmgr::MemoryManager,
    profiler::{AccessDetails, GuestCallbackFrame, InputMetadata, Profiler, Run},
    profiler_events::{EventType, NetTrafficProtocol, NetTrafficType, TracePosition},
    report::{ErrorType, RunType},
    rng::Random,
    shared::Shared,
    util::winpath,
    windows::{
        api_image::ApiModuleLoader,
        api_registry::ApiRegistry,
        call_site::CallSiteDecoder,
        com::Com,
        common::{EMU_RETURN_ADDR, EXIT_RETURN_ADDR, START_TICK_COUNT, get_filetime},
        cryptman::CryptoManager,
        driveman::DriveManager,
        fileman::{File, FileManager},
        handles::{CURRENT_PROCESS_HANDLE, CURRENT_THREAD_HANDLE, HANDLE_MASK, HandleTable},
        hardware_breakpoints::HardwareBreakpoints,
        ioman::IoManager,
        kernel::KernelState,
        loaders::{ImageSource, RuntimeModule},
        module_loader::ModuleLoader,
        netman::NetworkManager,
        objman::{HandleAllocator, Object, ObjectManager, Process, ProcessOptions, Thread},
        regman::{RegistryManager, WINDOWS_CURRENT_VERSION_KEY, get_program_files_values},
        sessman::SessionManager,
        thread_context,
        unwind::FunctionTable,
        win32::Win32State,
    },
    winenv::{
        api::{api::ApiContext, sigdb, state::ApiState},
        arch::{self, ARCH_AMD64, ARCH_X86},
        defs::windows::windows as windefs,
    },
};

mod api_calls;
mod faults;
mod machine;
mod regions;
mod runs;

pub use machine::get_export_aliases;
pub(crate) use machine::get_report_arch;
pub use regions::RegionPart;
use runs::SehRepeat;
pub use runs::{ExecutionBudget, NativeExit, ResumeAction, StopReason};

/// An event that stops the emulation from another thread.
#[derive(Clone, Debug, Default)]
pub struct ExitEvent {
    is_set: Arc<AtomicBool>,
    engine_stop: Arc<AtomicBool>,
}

impl ExitEvent {
    pub fn set(&self) {
        self.is_set.store(true, Ordering::Relaxed);
        self.stop_engine();
    }

    pub fn is_set(&self) -> bool {
        self.is_set.load(Ordering::Relaxed)
    }

    /// Stop only the CPU engine. The run loop then decides if the run ends.
    pub fn stop_engine(&self) {
        self.engine_stop.store(true, Ordering::Relaxed);
    }

    fn clear_engine_stop(&self) {
        self.engine_stop.store(self.is_set(), Ordering::Relaxed);
    }
}

/// The parameters of `WindowsEmulator::new` that do not come from the config.
#[derive(Clone, Debug, Default)]
pub struct EmulatorOptions {
    pub argv: Vec<String>,
    pub debug: bool,
    pub exit_event: Option<ExitEvent>,
    pub gdb_port: Option<u16>,
    pub gdb_host: Option<String>,
}

/// The emulator of a Windows process or a Windows driver.
pub struct WindowsEmulator {
    pub config: Rc<SpeakeasyConfig>,
    pub debug: bool,
    pub gdb_port: Option<u16>,
    pub gdb_host: Option<String>,
    pub exit_event: ExitEvent,

    // The CPU and its memory
    pub arch: u32,
    pub ptr_size: usize,
    pub emu_eng: EmuEngine,
    pub disasm_eng: Disassembler,
    pub call_site_decoder: Option<Box<CallSiteDecoder>>,
    pub memory: MemoryManager,
    pub hooks: Vec<Hook>,
    pub next_hook_id: u64,
    /// The hooks changed, so the run loop must give the engine new stops.
    pub are_stops_stale: bool,
    pub dyn_code_watches: DynCodeWatches,
    pub stack_base: u64,
    pub fs_addr: u64,
    pub gs_addr: u64,
    /// The address of the PEB pointer in the TEB: `fs:[0x30]` or `gs:[0x60]`.
    pub peb_addr: u64,
    /// The thread that used the memory of the TEB last.
    pub teb_thread: Option<Shared<Thread>>,

    // Runs
    pub curr_run: Option<Shared<Run>>,
    pub runs: Vec<Shared<Run>>,
    pub run_queue: Vec<Shared<Run>>,
    pub suspended_runs: Vec<Shared<Run>>,
    pub max_runs: usize,
    pub is_emu_complete: bool,
    has_trace_hooks: bool,
    /// The result of `curr_run` is recorded, and the next run is not prepared yet.
    run_completed: bool,
    pub(crate) native_exit: Option<NativeExit>,
    pub should_stop_on_faults: bool,
    pending_fault_stop: Option<StopReason>,
    /// A fault ended the current run, and the debugger got no stop for it.
    has_unreported_fault: bool,
    /// A hook, a handler or the user asked the engine to stop.
    stop_requested: bool,
    execution_budget: Option<ExecutionBudget>,
    seh_repeat: SehRepeat,
    is_reserved_range_unmapped: bool,
    /// The instruction that accesses the reserved range. The next instruction unmaps the range.
    reserved_access_pc: Option<u64>,
    counted_instructions: u64,
    /// The engine ran after the last call of `record_traces`.
    has_new_traces: bool,
    pub prev_pc: u64,
    /// The API entry that the guest came to last with `memory.accesses`, and the instruction that ran before it.
    api_call_site: Option<(u64, u64)>,
    pub return_hook: u64,
    pub exit_hook: u64,
    /// A jump in kernel32 to the return hook. The EXE entry point and thread start routines return to it.
    pub thread_return_addr: Option<u64>,
    pub active_api_frame: Option<Shared<GuestCallbackFrame>>,
    /// The context of the hooked API call in progress.
    pub api_ctx: ApiContext,

    // Modules and APIs
    pub modules: Vec<Shared<RuntimeModule>>,
    pub sys_modules: Vec<Shared<RuntimeModule>>,
    pub module_change_listeners: Vec<(HookId, Rc<dyn Fn()>)>,
    pub is_machine_ready: bool,
    pub curr_mod: Option<Shared<RuntimeModule>>,
    pub api_registry: ApiRegistry,
    pub module_loader: ModuleLoader,
    /// Other names than the exports of the loaded modules, by address: the module and the name.
    pub symbols: IndexMap<u64, (String, String)>,
    /// The state that API handlers keep between calls.
    pub api: ApiState,

    // Processes and objects
    pub processes: Vec<Shared<Process>>,
    /// The processes that the guest creates with CreateProcess. `processes` does not include them.
    pub child_processes: Vec<Shared<Process>>,
    pub curr_process: Option<Shared<Process>>,
    pub curr_thread: Option<Shared<Thread>>,
    pub om: ObjectManager,
    pub handle_allocator: HandleAllocator,
    /// The handles of the kernel, and of a user mode emulator before a process exists.
    pub handles: HandleTable<Object>,
    /// The protection that the first access to each guard page restores. Guard pages have no access.
    pub guard_pages: HashMap<u64, u32>,
    pub hardware_breakpoints: HardwareBreakpoints,

    // The state of the kernel, and of a user mode emulator before a process exists. Each process has its own copy.
    pub cd: String,
    pub env: IndexMap<String, String>,
    /// The size of the last heap block at each address.
    pub heap_sizes: FxHashMap<u64, u64>,
    pub veh_handlers: Vec<u64>,
    pub unhandled_exception_filter: u64,
    pub function_tables: Vec<FunctionTable>,

    // The parts of Windows that have no code of their own in the guest
    pub regman: RegistryManager,
    pub fileman: FileManager,
    pub netman: NetworkManager,
    pub driveman: DriveManager,
    pub ioman: IoManager,
    pub cryptman: CryptoManager,
    pub sessman: SessionManager,
    pub com: Com,
    pub rng: Random,
    /// The start of the emulation as a FILETIME.
    pub start_time: i64,
    user_shared_data_bases: Vec<u64>,
    pub virtual_mem_base: u64,

    pub profiler: Profiler,
    /// The metadata of the input, shared with the profiler.
    pub input: Shared<InputMetadata>,

    pub is_kernel_mode: bool,
    pub win32: Win32State,
    pub kernel: KernelState,
}

impl WindowsEmulator {
    /// Create an emulator for a machine of `arch`, with its Windows structures and modules. Load images after this.
    ///
    /// The container image of a DLL or shellcode input is not part of the machine. `load_container` loads it.
    ///
    /// # Errors
    /// `Windows`: if `arch` is not x86 or amd64.
    pub fn new(
        config: Rc<SpeakeasyConfig>,
        arch: u32,
        is_kernel_mode: bool,
        options: EmulatorOptions,
    ) -> Result<Box<Self>> {
        if ![ARCH_X86, ARCH_AMD64].contains(&arch) {
            bail!(Windows, "unsupported architecture: {arch}");
        }
        let is_x64 = arch == ARCH_AMD64;
        let exit_event = options.exit_event.unwrap_or_default();
        let mut emu_eng = EmuEngine::new(is_x64).map_err(|error| EmuError::Engine(error.to_string()))?;
        emu_eng.advance_tsc(START_TICK_COUNT * (TSC_FREQUENCY / 1000));
        emu_eng.set_exit_event(Some(exit_event.engine_stop.clone()));
        let handle_allocator = HandleAllocator::new(
            config.processes.iter().filter_map(|process| process.pid.map(|pid| pid as u32)),
        );
        // a kernel mode run has no GUI objects, so they must not take values from the handles of the run
        let gui_handles = if is_kernel_mode { HandleAllocator::new([]) } else { handle_allocator.clone() };
        let start_time = get_filetime(&parse_start_time(&config.system.start_time)?);
        let profiler = Profiler::new(config.memory.clone(), config.code.clone());
        let input = profiler.meta.clone();

        let mut emu = Box::new(Self {
            debug: options.debug,
            gdb_port: options.gdb_port,
            gdb_host: options.gdb_host,
            exit_event,
            arch,
            ptr_size: if is_x64 { 8 } else { 4 },
            emu_eng,
            disasm_eng: Disassembler::new(arch),
            call_site_decoder: Some(Box::new(CallSiteDecoder::new(arch)?)),
            memory: MemoryManager::default(),
            hooks: Vec::new(),
            next_hook_id: 0,
            are_stops_stale: true,
            dyn_code_watches: DynCodeWatches::default(),
            stack_base: 0,
            fs_addr: 0,
            gs_addr: 0,
            peb_addr: 0,
            teb_thread: None,
            curr_run: None,
            runs: Vec::new(),
            run_queue: Vec::new(),
            suspended_runs: Vec::new(),
            max_runs: 100,
            is_emu_complete: false,
            has_trace_hooks: false,
            run_completed: false,
            native_exit: None,
            should_stop_on_faults: false,
            pending_fault_stop: None,
            has_unreported_fault: false,
            stop_requested: false,
            execution_budget: None,
            seh_repeat: SehRepeat::default(),
            is_reserved_range_unmapped: true,
            reserved_access_pc: None,
            counted_instructions: 0,
            prev_pc: 0,
            has_new_traces: false,
            api_call_site: None,
            return_hook: EMU_RETURN_ADDR,
            exit_hook: EXIT_RETURN_ADDR,
            thread_return_addr: None,
            active_api_frame: None,
            api_ctx: ApiContext::none(),
            modules: Vec::new(),
            sys_modules: Vec::new(),
            module_change_listeners: Vec::new(),
            is_machine_ready: false,
            curr_mod: None,
            api_registry: ApiRegistry::default(),
            module_loader: ModuleLoader::default(),
            symbols: IndexMap::new(),
            api: ApiState::default(),
            processes: Vec::new(),
            child_processes: Vec::new(),
            curr_process: None,
            curr_thread: None,
            om: ObjectManager::new(handle_allocator.clone()),
            handles: HandleTable::new(handle_allocator.clone()),
            guard_pages: HashMap::new(),
            hardware_breakpoints: HardwareBreakpoints::default(),
            cd: config.process.current_dir.clone(),
            env: config
                .process
                .env
                .iter()
                .map(|(name, value)| (name.to_lowercase(), value.clone()))
                .collect(),
            heap_sizes: FxHashMap::default(),
            veh_handlers: Vec::new(),
            unhandled_exception_filter: 0,
            function_tables: Vec::new(),
            regman: RegistryManager::new(config.registry.clone(), Some(&config.system.os_ver))?,
            fileman: FileManager::new(config.clone())?,
            netman: NetworkManager::new(&handle_allocator, Rc::new(config.network.clone())),
            driveman: DriveManager::new(config.system.drives.clone()),
            ioman: IoManager::new(),
            cryptman: CryptoManager::new(&handle_allocator),
            sessman: SessionManager::new(&gui_handles),
            com: Com::default(),
            rng: Random::new(config.system.random_seed),
            start_time,
            user_shared_data_bases: Vec::new(),
            virtual_mem_base: 0x50000,
            profiler,
            input,
            is_kernel_mode,
            win32: Win32State { argv: options.argv, ..Default::default() },
            kernel: KernelState::default(),
            handle_allocator,
            config,
        });
        emu.init_machine()?;
        Ok(emu)
    }

    fn init_machine(&mut self) -> Result<()> {
        let is_x64 = self.is_x64();
        let mut set_default = |name: &str, value: String| {
            self.env.entry(name.to_owned()).or_insert(value);
        };
        set_default("processor_architecture", if is_x64 { "AMD64" } else { "x86" }.to_owned());
        if is_x64 {
            let program_files = self.env.get("programfiles").cloned();
            let program_files = program_files.unwrap_or_else(|| "C:\\Program Files".to_owned());
            for (name, value) in [
                ("programfiles(x86)", format!("{program_files} (x86)")),
                ("commonprogramfiles(x86)", format!("{program_files} (x86)\\Common Files")),
                ("programw6432", program_files.clone()),
            ] {
                self.env.entry(name.to_owned()).or_insert(value);
            }
        }
        let values = get_program_files_values(&self.env, is_x64);
        self.regman.add_default_values(WINDOWS_CURRENT_VERSION_KEY, values)?;

        self.allocations_from(crate::windows::common::MACHINE_BASE, |emu| {
            if emu.is_kernel_mode {
                emu.init_kernel_machine_structures()?;
            } else {
                emu.init_win32_machine_structures()?;
            }
            emu.is_machine_ready = true;
            for entry in emu.api_registry.data_entries.clone() {
                emu.initialize_api_data(&entry)?;
            }
            Ok(())
        })
    }

    // Managers

    pub fn file_open(
        &mut self,
        path: &str,
        options: crate::windows::fileman::OpenOptions,
    ) -> Result<Option<u64>> {
        FileManager::file_open(self, path, options)
    }

    pub fn does_file_exist(&mut self, path: &str) -> bool {
        FileManager::does_file_exist(self, path)
    }

    /// Send an IOCTL to the emulated device `device`. Return the NTSTATUS and the output data.
    pub fn dev_ioctl(
        &self,
        device: &Shared<crate::windows::objman::Device>,
        ioctl: u32,
        input: &[u8],
    ) -> (u32, Vec<u8>) {
        let Some(driver) = device.borrow().driver.clone() else {
            return (crate::winenv::defs::nt::ddk::STATUS_INVALID_DEVICE_REQUEST, Vec::new());
        };
        self.ioman.dev_ioctl(self.ptr_size, &driver.borrow().get_basename(), ioctl.into(), input)
    }

    // Events of the report

    /// Get the position of the current run, thread, process and program counter, for a report event.
    ///
    /// While the code of an API call runs, the program counter is the address of the call, or `None` if the emulator does
    /// not know it, for example in a thread that starts at the API.
    pub fn get_trace_position(&self) -> TracePosition {
        let pc = match &self.active_api_frame {
            Some(frame) => frame.borrow().call_pc,
            None => Some(self.get_pc()),
        };
        TracePosition {
            seq: None,
            tick: self.get_tick(self.curr_run.as_ref()),
            tid: self.curr_thread.as_ref().map_or(0, |thread| thread.borrow().tid),
            pid: self.curr_process.as_ref().map_or(0, |process| process.borrow().id),
            pc,
        }
    }

    /// Give the profiler, the current run and the current position to `record`, if a run is active.
    pub fn record_event<T>(
        &mut self,
        record: impl FnOnce(&mut Profiler, &mut Run, &TracePosition) -> T,
    ) -> Option<T> {
        let run = self.curr_run.clone()?;
        let pos = self.get_trace_position();
        let mut run = run.borrow_mut();
        Some(record(&mut self.profiler, &mut run, &pos))
    }

    pub fn record_file_event(
        &mut self,
        path: &str,
        event_type: EventType,
        details: AccessDetails,
    ) -> Result<()> {
        log::debug!("{}: {path}", event_type.as_str());
        self.record_event(|profiler, run, pos| {
            profiler.record_file_access_event(run, pos, path, event_type, details)
        })
        .unwrap_or(Ok(()))
    }

    pub fn record_registry_event(
        &mut self,
        path: &str,
        event_type: EventType,
        details: AccessDetails,
    ) -> Result<()> {
        log::debug!("{}: {path}", event_type.as_str());
        self.record_event(|profiler, run, pos| {
            profiler.record_registry_access_event(run, pos, path, event_type, details)
        })
        .unwrap_or(Ok(()))
    }

    pub fn record_dns_event(&mut self, domain: &str, ip: &str) {
        log::debug!("dns: {domain} -> {ip}");
        self.record_event(|profiler, run, pos| profiler.record_dns_event(run, pos, domain, ip));
    }

    pub fn record_network_event(
        &mut self,
        server: &str,
        port: u64,
        kind: Option<NetTrafficType>,
        proto: NetTrafficProtocol,
        data: &[u8],
        method: &str,
    ) {
        log::debug!("net: {server}:{port} {}", proto.as_str());
        self.record_event(|profiler, run, pos| {
            profiler.record_network_event(run, pos, server, port, kind, proto, data, method);
        });
    }

    pub fn record_http_event(&mut self, server: &str, port: u64, headers: &str, body: &[u8], secure: bool) {
        log::debug!("http: {server}:{port}");
        self.record_event(|profiler, run, pos| {
            profiler.record_http_event(run, pos, server, port, headers, body, secure);
        });
    }

    // The current run, module, process and thread

    pub fn get_current_run(&self) -> Option<Shared<Run>> {
        self.curr_run.clone()
    }

    /// Get the current run.
    ///
    /// # Errors
    /// `Windows`: if no run is active.
    pub fn get_running_run(&self) -> Result<Shared<Run>> {
        self.curr_run.clone().ok_or_else(|| EmuError::Windows("no run is active".to_owned()))
    }

    pub fn get_current_module(&self) -> Option<Shared<RuntimeModule>> {
        self.curr_mod.clone()
    }

    /// Get all files written by the sample from the file manager.
    pub fn get_dropped_files(&self) -> Result<Vec<Shared<File>>> {
        self.fileman.get_dropped_files()
    }

    /// Get the process list. It does not include the child processes.
    pub fn get_processes(&self) -> &[Shared<Process>] {
        &self.processes
    }

    /// Open a handle to the process or child process with the ID `pid`. Return 0 if no process has the ID.
    pub fn open_process(&mut self, pid: u32) -> u64 {
        let mut processes = self.processes.iter().chain(&self.child_processes);
        let Some(process) = processes.find(|process| process.borrow().id == pid).cloned() else { return 0 };
        let object = Object::from(process);
        if self.om.get_object_from_addr(object.address()).is_none() {
            self.om.add_object(object.clone());
        }
        self.get_object_handle(&object).unwrap_or(0)
    }

    /// Remove `process` from the process list.
    pub fn kill_process(&mut self, process: &Shared<Process>) {
        if let Some(index) = self.processes.iter().position(|other| other == process) {
            self.processes.remove(index);
        }
    }

    pub fn get_current_thread(&self) -> Option<Shared<Thread>> {
        self.curr_thread.clone()
    }

    fn get_running_thread(&self) -> Result<Shared<Thread>> {
        self.curr_thread.clone().ok_or_else(|| EmuError::Value("no thread is active".to_owned()))
    }

    /// Write `code` to `TEB.LastErrorValue` of the current thread.
    ///
    /// # Errors
    /// `Value`: if the current thread has no TEB.
    pub fn set_last_error(&mut self, code: u32) -> Result<()> {
        let thread = self.get_running_thread()?;
        let mut thread = thread.borrow_mut();
        let teb = thread.get_teb(self)?;
        teb.object.LastErrorValue = code;
        teb.write_back(self)
    }

    /// Read `TEB.LastErrorValue` of the current thread.
    ///
    /// # Errors
    /// `Value`: if the current thread has no TEB.
    pub fn get_last_error(&mut self) -> Result<u32> {
        let thread = self.get_running_thread()?;
        let mut thread = thread.borrow_mut();
        Ok(thread.get_teb(self)?.object.LastErrorValue)
    }

    /// Map a block for a heap, and record it in the heap allocations. Return 0 if there is no free memory.
    pub fn heap_alloc(&mut self, size: u64, heap: &str) -> Result<u64> {
        let address = match self.mem_alloc(size, &format!("api.heap.{heap}")) {
            Err(EmuError::OutOfMemory(_)) => return Ok(0),
            result => result?,
        };
        match self.get_state_process().cloned() {
            Some(process) => process.borrow_mut().heap_sizes.insert(address, size),
            None => self.heap_sizes.insert(address, size),
        };
        Ok(address)
    }

    pub fn get_current_process(&self) -> Option<Shared<Process>> {
        self.curr_process.clone()
    }

    pub fn set_current_process(&mut self, process: &Shared<Process>) {
        self.curr_process = Some(process.clone());
    }

    pub fn set_current_thread(&mut self, thread: &Shared<Thread>) {
        self.curr_thread = Some(thread.clone());
        self.update_hardware_breakpoints();
    }

    /// Give `thread` the debug registers of `context`, which arm its hardware breakpoints.
    pub fn set_debug_registers(&mut self, thread: &Shared<Thread>, context: &thread_context::Context) {
        thread_context::set_debug_registers(&mut thread.borrow_mut(), context);
        if self.curr_thread.as_ref() == Some(thread) {
            self.update_hardware_breakpoints();
        }
    }

    // The state that each process has. In kernel mode, and before a process exists, the emulator has it.

    /// Get the current process, or `None` in kernel mode.
    ///
    /// A driver runs in the context of any process, and KeStackAttachProcess changes the current process. The function
    /// tables, heap blocks, handles, current directory and environment of the kernel do not change with it.
    fn get_state_process(&self) -> Option<&Shared<Process>> {
        self.curr_process.as_ref().filter(|_| !self.is_kernel_mode)
    }

    /// Get the vectored exception handlers of the current process, in the order that the dispatcher calls them.
    pub fn get_veh_handlers(&self) -> Vec<u64> {
        self.get_state_process()
            .map_or_else(|| self.veh_handlers.clone(), |p| p.borrow().veh_handlers.clone())
    }

    /// Change the vectored exception handlers of the current process.
    pub fn with_veh_handlers<T>(&mut self, change: impl FnOnce(&mut Vec<u64>) -> T) -> T {
        match self.get_state_process().cloned() {
            Some(process) => change(&mut process.borrow_mut().veh_handlers),
            None => change(&mut self.veh_handlers),
        }
    }

    /// Get the filter that SetUnhandledExceptionFilter set for the current process, or 0.
    pub fn get_unhandled_exception_handler(&self) -> u64 {
        self.get_state_process()
            .map_or(self.unhandled_exception_filter, |p| p.borrow().unhandled_exception_filter)
    }

    /// Set the unhandled exception filter of the current process.
    pub fn set_unhandled_exception_handler(&mut self, handler: u64) {
        match self.get_state_process().cloned() {
            Some(process) => process.borrow_mut().unhandled_exception_filter = handler,
            None => self.unhandled_exception_filter = handler,
        }
    }

    /// Get the function tables that the current process added at runtime.
    pub fn get_function_tables(&self) -> Vec<FunctionTable> {
        self.get_state_process()
            .map_or_else(|| self.function_tables.clone(), |p| p.borrow().function_tables.clone())
    }

    fn with_function_tables<T>(&mut self, change: impl FnOnce(&mut Vec<FunctionTable>) -> T) -> T {
        match self.get_state_process().cloned() {
            Some(process) => change(&mut process.borrow_mut().function_tables),
            None => change(&mut self.function_tables),
        }
    }

    pub fn add_function_table(&mut self, table: FunctionTable) {
        self.with_function_tables(|tables| tables.push(table));
    }

    /// Remove the function table with `identifier`. Return whether the process had it.
    pub fn remove_function_table(&mut self, identifier: u64) -> bool {
        self.with_function_tables(|tables| {
            let index = tables.iter().position(|table| table.identifier == identifier);
            index.map(|index| tables.remove(index)).is_some()
        })
    }

    /// Get the size that the last `heap_alloc` of the current process at `address` got, also after the block is free.
    pub fn get_heap_block_size(&self, address: u64) -> Option<u64> {
        match self.get_state_process() {
            Some(process) => process.borrow().heap_sizes.get(&address).copied(),
            None => self.heap_sizes.get(&address).copied(),
        }
    }

    /// Get the path of the current directory of the current process.
    pub fn get_cd(&mut self) -> String {
        let process = self.get_state_process().cloned();
        let cd = process.as_ref().map_or_else(|| self.cd.clone(), |process| process.borrow().cd.clone());
        if !cd.is_empty() {
            return cd;
        }
        let mut cd = self.get_env().get("cd").cloned().unwrap_or_else(|| "C:\\WINDOWS\\system32".to_owned());
        if !cd.ends_with('\\') {
            cd.push('\\');
        }
        self.set_cd(&cd);
        cd
    }

    /// Set the path of the current directory of the current process.
    pub fn set_cd(&mut self, cd: &str) {
        match self.get_state_process().cloned() {
            Some(process) => process.borrow_mut().cd = cd.to_owned(),
            None => self.cd = cd.to_owned(),
        }
    }

    /// Get the environment variables of the current process, by lower-case name.
    pub fn get_env(&self) -> IndexMap<String, String> {
        self.get_state_process().map_or_else(|| self.env.clone(), |process| process.borrow().env.clone())
    }

    pub fn get_env_var(&self, name: &str) -> Option<String> {
        let name = name.to_lowercase();
        match self.get_state_process() {
            Some(process) => process.borrow().env.get(&name).cloned(),
            None => self.env.get(&name).cloned(),
        }
    }

    /// Change the environment variables of the current process.
    pub fn with_env<T>(&mut self, change: impl FnOnce(&mut IndexMap<String, String>) -> T) -> T {
        match self.get_state_process().cloned() {
            Some(process) => change(&mut process.borrow_mut().env),
            None => change(&mut self.env),
        }
    }

    pub fn set_env(&mut self, name: &str, value: &str) {
        self.with_env(|env| env.insert(name.to_lowercase(), value.to_owned()));
    }

    /// Get the path of the `SYSTEMROOT` environment variable, with a backslash at its end.
    pub fn get_system_root(&self) -> String {
        let mut root = self.get_env_var("systemroot").unwrap_or_else(|| "C:\\Windows".to_owned());
        if !root.ends_with('\\') {
            root.push('\\');
        }
        root
    }

    // Handles and objects

    /// Change the handle table of the current process, or the table of the emulator if no process exists.
    ///
    /// The kernel keeps all handles in one table.
    pub fn with_handle_table<T>(&mut self, change: impl FnOnce(&mut HandleTable<Object>) -> T) -> T {
        match self.get_state_process().cloned() {
            Some(process) => change(&mut process.borrow_mut().handles),
            None => change(&mut self.handles),
        }
    }

    /// Open a handle for `object` in the current process. The handle holds a reference to the object.
    pub fn new_handle(&mut self, object: impl Into<Object>) -> u64 {
        let object = object.into();
        object.with_header(|header| header.ref_cnt += 1);
        self.with_handle_table(|table| table.new_handle(object))
    }

    /// Get the current process for the pseudo handle -1, the current thread for -2, else `None`.
    pub fn get_pseudo_handle_object(&self, handle: u64) -> Option<Object> {
        match handle & HANDLE_MASK {
            CURRENT_PROCESS_HANDLE => self.get_current_process().map(Object::from),
            CURRENT_THREAD_HANDLE => self.get_current_thread().map(Object::from),
            _ => None,
        }
    }

    /// Get the object of an open handle or a pseudo handle.
    pub fn get_object_from_handle(&self, handle: u64) -> Option<Object> {
        self.get_pseudo_handle_object(handle).or_else(|| match self.get_state_process() {
            Some(process) => process.borrow().handles.get(handle),
            None => self.handles.get(handle),
        })
    }

    /// Get the object of an open handle or a pseudo handle, if it has the type `T`.
    pub fn get_handle_object<T: TryFrom<Object>>(&self, handle: u64) -> Option<T> {
        T::try_from(self.get_object_from_handle(handle)?).ok()
    }

    /// Close a handle and release its reference. Closing a pseudo handle does nothing.
    ///
    /// Return `false` if the handle is not open.
    pub fn close_handle(&mut self, handle: u64) -> bool {
        if self.get_pseudo_handle_object(handle).is_some() {
            return true;
        }
        let Some(object) = self.with_handle_table(|table| table.close(handle)) else { return false };
        self.om.dec_ref(&object);
        true
    }

    /// Close each open handle of a process and release its reference, as Windows does when the process ends.
    pub fn close_all_handles(&mut self, process: &Shared<Process>) {
        let handles = process.borrow().handles.handles();
        for handle in handles {
            let object = process.borrow_mut().handles.close(handle);
            if let Some(object) = object {
                self.om.dec_ref(&object);
            }
        }
    }

    pub fn get_object_from_addr(&self, address: u64) -> Option<Object> {
        self.om.get_object_from_addr(address)
    }

    pub fn get_object_from_id(&self, id: u64) -> Option<Object> {
        self.om.get_object_from_id(id)
    }

    pub fn get_object_from_name(&self, name: &str) -> Option<Object> {
        self.om.get_object_from_name(name)
    }

    /// Open a handle for the object that the object manager has at the address of `object`.
    pub fn get_object_handle(&mut self, object: &Object) -> Option<u64> {
        let object = self.om.get_registered_object(object)?;
        Some(self.new_handle(object))
    }

    pub fn add_object(&mut self, object: impl Into<Object>) {
        self.om.add_object(object.into());
    }

    /// Decrement the reference count of `object`.
    pub fn dec_ref(&mut self, object: &Object) -> Option<i64> {
        self.om.dec_ref(object)
    }

    /// Give `object` a name and one handle.
    ///
    /// The handle takes the reference of the object manager, so the last close of a handle removes the object.
    fn new_named_handle(&mut self, object: Object, name: &str) -> u64 {
        self.om.add_object(object.clone());
        object.with_header(|header| header.name = name.to_owned());
        let handle = self.new_handle(object.clone());
        self.om.dec_ref(&object);
        handle
    }

    pub fn create_event(&mut self, name: &str) -> Result<(u64, Shared<crate::windows::objman::Event>)> {
        let event = Shared::new(crate::windows::objman::Event::new(self)?);
        Ok((self.new_named_handle(event.clone().into(), name), event))
    }

    pub fn create_mutant(&mut self, name: &str) -> Result<(u64, Shared<crate::windows::objman::Mutant>)> {
        let mutant = Shared::new(crate::windows::objman::Mutant::new(self)?);
        Ok((self.new_named_handle(mutant.clone().into(), name), mutant))
    }

    pub fn create_semaphore(
        &mut self,
        name: &str,
    ) -> Result<(u64, Shared<crate::windows::objman::Semaphore>)> {
        let semaphore = Shared::new(crate::windows::objman::Semaphore::new(self)?);
        Ok((self.new_named_handle(semaphore.clone().into(), name), semaphore))
    }

    // Processes and threads

    /// Create a thread object without a stack of its own, and add it to the object manager.
    pub fn new_thread(&mut self) -> Result<Shared<Thread>> {
        let thread = Shared::new(Thread::new(self, 0, 0)?);
        self.om.add_object(thread.clone().into());
        Ok(thread)
    }

    /// Create a process with one thread for the program in `path`, or in `cmdline` if `path` is empty.
    ///
    /// Add the process to `child_processes` if `is_child` is set, else to `processes`. An empty `cd` gives the process
    /// the current directory of the current process.
    ///
    /// # Errors
    /// `FileSystem`: if there is no program name, if the program path is a directory or ends in a separator, or if the
    /// configuration names a host file that does not exist.
    pub fn create_process(
        &mut self,
        path: &str,
        cmdline: &str,
        is_child: bool,
        cd: &str,
    ) -> Result<Shared<Process>> {
        // Unicode white space, and the ASCII separators 0x1C to 0x1F
        let is_space = |c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c);
        let file_path = if !path.is_empty() {
            path.trim_matches(is_space).trim_matches('"')
        } else {
            // As CreateProcess does: a quoted program name ends at the next quote, any other at white space
            let head = cmdline.trim_start_matches(is_space);
            match head.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next().unwrap_or(""),
                None => head.split(is_space).next().unwrap_or(""),
            }
        };
        if file_path.is_empty() {
            bail!(FileSystem, "process creation needs a program name");
        }
        if self.fileman.is_directory(file_path) {
            return Err(EmuError::IsADirectory(file_path.to_owned()));
        }
        if file_path.ends_with(['\\', '/']) {
            bail!(FileSystem, "process creation needs a file name: {file_path}");
        }

        let data = self.get_module_data_from_emu_file(file_path)?;
        // Give the values to the constructor, because it writes them into the PEB ProcessParameters.
        let process =
            Process::new(self, ProcessOptions { path: file_path, cmdline, cd, ..Default::default() })?;
        self.om.add_object(process.clone().into());

        // A program such as cmd.exe has placeholder data in the default config. It gets a synthetic module, so that the
        // guest sees an image base, for example to hollow the process.
        match data.filter(|data| data.starts_with(b"MZ")) {
            Some(data) => process.borrow_mut().pe_data = Some(data),
            None => {
                let module = self.load_module_by_name(file_path, Some(file_path), None, None, None)?;
                process.borrow_mut().pe = Some(module);
            }
        }

        let thread = self.new_thread()?;
        thread.borrow_mut().process = Some(process.clone());

        let pe = process.borrow().pe.clone();
        let (base, ep) = pe.map_or((0, 0), |pe| {
            let pe = pe.borrow();
            (pe.base, pe.base.wrapping_add(pe.ep))
        });
        if base != 0 {
            let mut process = process.borrow_mut();
            process.peb.object.ImageBaseAddress = base;
            process.peb.write_back(self)?;
        }
        let peb_address = process.borrow().peb.address;
        if let Some(context) = &mut thread.borrow_mut().ctx {
            context.set_thread_start(ep, peb_address);
        }

        process.borrow_mut().threads.push(thread);
        if is_child {
            self.child_processes.push(process.clone());
        } else {
            self.processes.push(process.clone());
        }
        Ok(process)
    }

    /// Create a thread of `process` and a run that starts at `address`.
    ///
    /// Add the run to the queue, or to the suspended runs if `is_suspended` is set. Return the handle and the thread, or
    /// `None` if the queue has `max_runs` runs.
    pub fn create_thread(
        &mut self,
        address: u64,
        parameter: u64,
        process: Option<&Shared<Process>>,
        name: Option<&str>,
        is_suspended: bool,
    ) -> Result<Option<(u64, Shared<Thread>)>> {
        if self.run_queue.len() >= self.max_runs {
            return Ok(None);
        }
        let thread = self.new_thread()?;
        thread.borrow_mut().process = process.cloned();
        if let Some(context) = &mut thread.borrow_mut().ctx {
            context.set_thread_start(address, parameter);
        }
        let handle = self.new_handle(thread.clone());
        let run = Shared::new(Run {
            r#type: Some(RunType::Thread),
            name: name.map(str::to_owned),
            start_addr: Some(address),
            args: vec![parameter],
            process_context: process.cloned(),
            thread: Some(thread.clone()),
            ..Run::new()
        });
        if is_suspended {
            thread.borrow_mut().suspend_count = 1;
            self.suspended_runs.push(run);
        } else {
            self.run_queue.push(run);
        }
        Ok(Some((handle, thread)))
    }

    /// Get the main thread of `process` and the threads of its queued and suspended runs.
    pub fn get_process_threads(&self, process: &Shared<Process>) -> Vec<Shared<Thread>> {
        let mut threads = process.borrow().threads.clone();
        for run in self.run_queue.iter().chain(&self.suspended_runs) {
            let run = run.borrow();
            if let Some(thread) = &run.thread
                && run.process_context.as_ref() == Some(process)
                && !threads.contains(thread)
            {
                threads.push(thread.clone());
            }
        }
        threads
    }

    /// Increment the suspend count of `thread`, and move its queued run to the suspended runs.
    ///
    /// The current thread does not stop: its run continues. Return the previous suspend count.
    pub fn suspend_thread(&mut self, thread: &Shared<Thread>) -> u32 {
        let count = thread.borrow().suspend_count;
        thread.borrow_mut().suspend_count += 1;
        if count == 0 && self.curr_thread.as_ref() != Some(thread) {
            let index = self.run_queue.iter().position(|run| run.borrow().thread.as_ref() == Some(thread));
            if let Some(index) = index {
                let run = self.run_queue.remove(index);
                self.suspended_runs.push(run);
            }
        }
        count
    }

    /// Decrement the suspend count of `thread`, and start the thread when the count becomes zero.
    ///
    /// Return the previous suspend count.
    pub fn resume_thread(&mut self, thread: &Shared<Thread>) -> Result<u32> {
        let count = thread.borrow().suspend_count;
        if count > 0 {
            thread.borrow_mut().suspend_count -= 1;
        }
        if count == 1 {
            self.start_resumed_thread(thread)?;
        }
        Ok(count)
    }

    /// Add a run for an APC of `thread`. Return false if the emulator has too many runs.
    ///
    /// The APC runs as a new thread in the process of the target thread, and not when the target thread waits. The APC
    /// of a suspended thread runs after the resume of the thread, before the thread.
    pub fn queue_apc(&mut self, thread: &Shared<Thread>, address: u64, parameter: u64) -> Result<bool> {
        let process = thread.borrow().process.clone();
        let is_suspended = self.curr_thread.as_ref() != Some(thread) && thread.borrow().suspend_count > 0;
        let apc = self.create_thread(address, parameter, process.as_ref(), Some("apc"), is_suspended)?;
        let Some((_, apc)) = apc else { return Ok(false) };
        if is_suspended {
            // The run of the APC waits for the resume of the target, not for a resume of its own thread.
            apc.borrow_mut().suspend_count = 0;
            thread.borrow_mut().pending_apcs.push(apc);
        }
        Ok(true)
    }

    /// Set the exit code of `thread`, and remove its suspended runs. A thread that ended keeps its exit code.
    ///
    /// A queued run stays, because on Windows the thread runs from its creation and not only after the current run.
    /// The run of the current thread ends.
    pub fn terminate_thread(&mut self, thread: &Shared<Thread>, exit_code: u64) {
        thread.borrow_mut().exit_code.get_or_insert(exit_code);
        if self.curr_thread.as_ref() == Some(thread) {
            self.end_run(None, false);
        }
        let mut ended = std::mem::take(&mut thread.borrow_mut().pending_apcs);
        ended.push(thread.clone());
        self.suspended_runs
            .retain(|run| !run.borrow().thread.as_ref().is_some_and(|thread| ended.contains(thread)));
    }

    /// Change the sections of the context of `thread` that the flags of `context` select.
    ///
    /// A thread that has not run starts with the changed context. The registers of a thread that runs do not change.
    pub fn set_thread_context(
        &mut self,
        thread: &Shared<Thread>,
        context: &thread_context::Context,
    ) -> Result<()> {
        let mut stored = self.get_thread_context(Some(thread))?;
        thread_context::copy_sections(context, &mut stored, context.flags());
        thread.borrow_mut().ctx = Some(stored);
        if thread_context::has(context.flags(), thread_context::CONTEXT_DEBUG_REGISTERS) {
            self.set_debug_registers(thread, context);
        }
        if let Some(process) = &thread.borrow().process {
            process.borrow_mut().is_modified = true;
        }
        Ok(())
    }

    /// Move the suspended runs of the APCs of `thread` and of `thread` to the queue. The run of the thread starts with the
    /// thread context.
    ///
    /// If `thread` has no suspended run and belongs to a child process that the guest changed, add a run at the start
    /// address of the thread context. Leave an unchanged child for child emulation.
    fn start_resumed_thread(&mut self, thread: &Shared<Thread>) -> Result<()> {
        let apcs = std::mem::take(&mut thread.borrow_mut().pending_apcs);
        let is_apc =
            |run: &mut Shared<Run>| run.borrow().thread.as_ref().is_some_and(|thread| apcs.contains(thread));
        self.run_queue.extend(self.suspended_runs.extract_if(.., is_apc));

        let context = self.get_thread_context(Some(thread))?;
        let index = self.suspended_runs.iter().position(|run| run.borrow().thread.as_ref() == Some(thread));
        if let Some(index) = index {
            let run = self.suspended_runs.remove(index);
            if run.borrow().r#type == Some(RunType::Thread) {
                let mut run = run.borrow_mut();
                run.start_addr = Some(context.start_address());
                run.args = vec![context.start_parameter()];
                run.registers = context.start_registers();
            }
            self.run_queue.push(run);
            return Ok(());
        }

        let Some(process) = thread.borrow().process.clone() else { return Ok(()) };
        if !self.child_processes.contains(&process) || !process.borrow().is_modified {
            return Ok(());
        }
        if thread.borrow().exit_code.is_some() {
            return Ok(());
        }
        let start = context.start_address();
        // The context of a child that has an image in the emulated file system gets its entry point only when child
        // emulation loads the image, so the child stays for child emulation unless the parent set a start address.
        if start == 0 {
            return Ok(());
        }
        // The image of any other program has no code and no entry point, so the context gives the MZ header at its base. A
        // run there faults on the first instruction, unless the parent wrote code over the header.
        if let Some(map) = self.get_address_map(start) {
            let pe = process.borrow().pe.clone();
            let is_header = pe.is_some_and(|pe| pe.borrow().ep == 0 && pe.borrow().base == start);
            if is_header && self.mem_read(start, 2)? == b"MZ" {
                return Ok(());
            }
            let base = map.borrow().base;
            self.ensure_pe_import_hooks(base);
        }
        let name = winpath::basename(&process.borrow().path).to_owned();
        if self.create_thread(start, 0, Some(&process), Some(&name), false)?.is_some()
            && let Some(run) = self.run_queue.last()
        {
            run.borrow_mut().registers = context.start_registers();
        }
        self.child_processes.retain(|other| *other != process);
        Ok(())
    }

    /// Get the saved CONTEXT of `thread`, or the CONTEXT of the CPU if `thread` is `None`.
    pub fn get_thread_context(&mut self, thread: Option<&Shared<Thread>>) -> Result<thread_context::Context> {
        if let Some(thread) = thread
            && let Some(context) = &thread.borrow().ctx
        {
            return Ok(context.clone());
        }
        let is_amd64 = self.is_x64();
        let mut context = thread_context::Context::new(is_amd64);
        context.set_flags(if is_amd64 {
            thread_context::CONTEXT_ALL_AMD64
        } else {
            thread_context::CONTEXT_ALL_I386
        });
        context.read_registers(self);
        if let Some(thread) = &self.curr_thread {
            thread_context::get_debug_registers(&thread.borrow(), &mut context);
        }
        Ok(context)
    }

    /// Write `context` to the CPU registers, and its debug registers to the current thread.
    pub fn load_thread_context(&mut self, context: &thread_context::Context) {
        context.write_registers(self);
        if let Some(thread) = self.get_current_thread()
            && thread_context::has(context.flags(), thread_context::CONTEXT_DEBUG_REGISTERS)
        {
            self.set_debug_registers(&thread, context);
        }
        let flags = context.eflags() as u64;
        if flags & crate::windows::hardware_breakpoints::RESUME_FLAG != 0 {
            self.reg_write(arch::X86_REG_EFLAGS, flags & !crate::windows::hardware_breakpoints::RESUME_FLAG);
            self.resume_at_breakpoint(context.instruction_pointer());
        }
    }

    /// Read a structure from guest memory.
    pub fn mem_cast<T: crate::emu_struct::EmuStruct>(&mut self, object: &mut T, address: u64) -> Result<()> {
        let data = self.mem_read(address, object.sizeof())?;
        object.cast(&data);
        Ok(())
    }

    /// Read string data from a UNICODE_STRING structure at `address`.
    pub fn read_unicode_string(&mut self, address: u64) -> Result<String> {
        let mut string = windefs::UNICODE_STRING::new(self.ptr_size);
        self.mem_cast(&mut string, address)?;
        self.read_mem_string(string.Buffer, 2, 0)
    }

    // Modules

    /// Get the address of an entry for the handler `mod_name!func_name` in the `speakeasy_callbacks` module.
    ///
    /// The guest calls such a function through a pointer that a handler wrote, for example in a function table or a
    /// vtable, not through an import.
    pub fn add_callback(&mut self, mod_name: &str, func_name: &str) -> Result<u64> {
        const NAME: &str = "speakeasy_callbacks";
        let module = match self.get_mod_by_name(NAME) {
            Some(module) => module,
            None => {
                let (base, _) = self.get_valid_ranges(0x20000, Some(0x6E00_0000), None)?;
                let loader = ApiModuleLoader {
                    name: NAME,
                    arch: self.arch,
                    base,
                    emu_path: "speakeasy_callbacks.dll",
                    signature_db: sigdb::get_default_database(),
                    handler: None,
                    nt_handler: None,
                };
                let mut image = loader.make_image()?;
                image.visible_in_peb = false;
                self.load_image(image, None, false)?
            }
        };
        let reference = format!("{mod_name}!{func_name}").as_str().into();
        let entry = self.get_dynamic_api_entry(&module, &reference)?;
        let mut entry = entry.borrow_mut();
        entry.binding_module = Some(mod_name.into());
        entry.binding_name = Some(func_name.into());
        Ok(entry.address)
    }

    pub fn get_mod_from_addr(&self, address: u64) -> Option<Shared<RuntimeModule>> {
        let contains = |module: &&Shared<RuntimeModule>| {
            let module = module.borrow();
            address >= module.base && address - module.base < module.image_size
        };
        self.curr_mod.as_ref().filter(contains).cloned().or_else(|| self.get_module_from_addr(address))
    }

    pub fn get_mod_by_name(&self, name: &str) -> Option<Shared<RuntimeModule>> {
        let name = name.to_lowercase();
        let is_match = |module: &&Shared<RuntimeModule>| {
            let module = module.borrow();
            module.file_stem == name || (!module.name.is_empty() && module.name.to_lowercase() == name)
        };
        self.modules.iter().find(is_match).cloned()
    }

    pub fn get_peb_modules(&self) -> Vec<Shared<RuntimeModule>> {
        self.modules.iter().filter(|module| module.borrow().visible_in_peb).cloned().collect()
    }

    /// Get the system modules in config order. In kernel mode, add the other loaded modules in load order.
    pub fn get_kernel_modules(&self) -> Vec<Shared<RuntimeModule>> {
        let mut modules = self.sys_modules.clone();
        if self.is_kernel_mode {
            modules.extend(
                self.get_peb_modules().into_iter().filter(|module| !self.sys_modules.contains(module)),
            );
        }
        modules
    }

    fn is_synthetic(module: &Shared<RuntimeModule>) -> bool {
        module.borrow().image.source == ImageSource::Synthetic
    }
}

/// The values that the errors of the run loop share.
impl From<runs::LimitKind> for ErrorType {
    fn from(kind: runs::LimitKind) -> Self {
        match kind {
            runs::LimitKind::PerRunTimeLimit => Self::PerRunTimeLimit,
            runs::LimitKind::TotalTimeLimit => Self::TotalTimeLimit,
            runs::LimitKind::InstructionLimit => Self::InstructionLimit,
        }
    }
}
