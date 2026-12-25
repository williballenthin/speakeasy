//! The part of the emulator that is only for user mode processes.
use std::{rc::Rc, sync::Arc, time::Instant};

use crate::{
    artifacts::get_sha256,
    bail,
    binemu::{get_ansi_strings, get_unicode_strings},
    common::InvalidAccess,
    errors::{EmuError, Result},
    memmgr::{MapOptions, MemMap, PAGE_SIZE, ReportedRegions},
    pe::Pe,
    profiler::{InputMetadata, Run, StoredFile},
    report::{DroppedFile, ErrorInfo, ErrorType, FileType, LoadedModule, MemoryRegion, RunType},
    shared::Shared,
    util::{command_line::join_windows, winpath},
    windows::{
        common::{MACHINE_BASE, THISCALL_MEMBER, get_host_file_name},
        fileman::FileManager,
        loaders::{
            DLL_PROCESS_ATTACH, ExportEntry, ImageSource, RuntimeModule, ShellcodeLoader, get_prot_string,
            make_pe_image,
        },
        objman::{Device, Process, ProcessOptions, Thread},
        winemu::{WindowsEmulator, get_export_aliases, get_report_arch},
    },
    winenv::{
        api::usermode::{kernel32::PROCESSOR_COUNT, shell32::split_command_line},
        arch::{self, ARCH_X86, CALL_CONV_STDCALL},
        codepage::{encode_ansi, encode_utf16},
        defs::windows::windows as windefs,
    },
};

/// The base of the placeholder arguments of a run.
const ARGS_BASE: u64 = 0x4142_0000;
/// The report has no contents of a larger region, because a reservation can have terabytes.
const MAX_CONTENT_SIZE: u64 = 0x1_0000_0000;

/// The state of the emulator that only user mode uses.
#[derive(Default)]
pub struct Win32State {
    pub argv: Vec<String>,
    /// The image of the process in which a DLL or shellcode input runs.
    pub container_image: Option<Shared<RuntimeModule>>,
    pub(super) file_name: String,
    pub(super) mod_name: String,
    /// The image whose strings are the static strings of the report, until `find_static_strings` reads them.
    pub(super) static_strings_image: Option<Rc<Vec<u8>>>,
    /// Whether the emulator runs the child processes after the current process.
    pub(super) runs_child_processes: bool,
    /// Whether the report needs the strings of the memory, see `find_memory_strings`.
    pub(super) needs_memory_strings: bool,
}

/// Get whether an export run gets arguments of its own: a ServiceMain, or `this` for an x86 member.
fn has_export_args(module: &RuntimeModule, export: &ExportEntry) -> bool {
    let name = export.name.as_deref().unwrap_or("");
    name.starts_with("ServiceMain") || (module.arch == ARCH_X86 && THISCALL_MEMBER.is_match(name))
}

/// Get the character width of the arguments of a ServiceMain from the suffix of its name.
fn get_service_main_char_width(export_name: &str) -> usize {
    if export_name.ends_with('A') { 1 } else { 2 }
}

/// The largest number of processes that lead to a child process that runs.
const MAX_PROCESS_DEPTH: usize = 16;

/// A child process does not run if this number of its ancestors ran the same image with the same arguments.
const MAX_EQUAL_ANCESTORS: usize = 2;

/// Get the reason if a child process does not run because it continues a chain of processes that can have no end.
fn find_chain_end(child: &Process) -> Option<&'static str> {
    let is_equal = |process: &Shared<Process>| {
        let process = process.borrow();
        process.image_hash == child.image_hash && process.get_arguments() == child.get_arguments()
    };
    if child.get_ancestors().filter(is_equal).count() >= MAX_EQUAL_ANCESTORS {
        return Some("two processes before it ran the same image with the same arguments");
    }
    (child.get_ancestors().count() > MAX_PROCESS_DEPTH).then_some("the chain of processes is too long")
}

impl WindowsEmulator {
    /// Get the command line of the current process, or an empty string if there is no process.
    pub fn get_command_line(&self) -> String {
        self.get_current_process().map(|process| process.borrow().cmdline.clone()).unwrap_or_default()
    }

    /// Get the `argv` of the current process, split from its command line.
    pub fn get_argv(&self) -> Vec<String> {
        let command_line = self.get_command_line();
        if command_line.is_empty() { Vec::new() } else { split_command_line(&command_line) }
    }

    /// Point the CRT command line globals, such as msvcrt `_acmdln`, at the command line of the current process.
    ///
    /// The globals initialize with the machine, before a process exists, and all processes share one CRT image.
    fn init_crt_command_line(&mut self) -> Result<()> {
        for entry in self.api_registry.data_entries.clone() {
            let is_command_line = {
                let entry = entry.borrow();
                entry.initialized && ["_acmdln", "_wcmdln"].contains(&&*entry.name())
            };
            if is_command_line {
                entry.borrow_mut().initialized = false;
                self.initialize_api_data(&entry)?;
            }
        }
        Ok(())
    }

    /// Get the command line of the process in which the input runs.
    ///
    /// `process.command_line` wins over `configured`, the command line of the container entry. Without either, the command
    /// line is the quoted image path followed by `argv`.
    fn get_main_command_line(&self, path: &str, configured: Option<&str>) -> String {
        if let Some(command_line) = self.config.process.command_line.as_deref().or(configured) {
            return command_line.to_owned();
        }
        let args = join_windows(&self.win32.argv);
        match (path.is_empty(), args.is_empty()) {
            (true, _) => args,
            (false, true) => format!("\"{path}\""),
            (false, false) => format!("\"{path}\" {args}"),
        }
    }

    /// Write the arguments of a ServiceMain to memory. Return `argc` and the address of `argv`.
    pub(crate) fn build_service_main_args(
        &mut self,
        service_name: &str,
        char_width: usize,
    ) -> Result<(u64, u64)> {
        let ptr_size = self.ptr_size as u64;
        let text = format!("{service_name}\0");
        let name = if char_width == 1 { encode_ansi(&text) } else { encode_utf16(&text) };
        // The argument and the NULL pointer at the end
        let pointers_size = 2 * ptr_size;
        let options =
            MapOptions { base: Some(ARGS_BASE), tag: Some("emu.service_main_argv"), ..Default::default() };
        let argv = self.mem_map(pointers_size + name.len() as u64, options)?;
        self.write_ptr(argv, argv + pointers_size)?;
        self.mem_write(argv + pointers_size, &name)?;
        self.write_ptr(argv + ptr_size, 0)?;
        Ok((1, argv))
    }

    /// Add a vectored exception handler. If `is_first` is true, the handler goes before the others.
    pub fn add_vectored_exception_handler(&mut self, is_first: bool, handler: u64) {
        self.with_veh_handlers(|handlers| {
            if !handlers.contains(&handler) {
                handlers.insert(if is_first { 0 } else { handlers.len() }, handler);
            }
        });
    }

    pub fn remove_vectored_exception_handler(&mut self, handler: u64) {
        self.with_veh_handlers(|handlers| {
            if let Some(index) = handlers.iter().position(|other| *other == handler) {
                handlers.remove(index);
            }
        });
    }

    /// Add the processes of the config to the process list.
    ///
    /// Skip the entry with `is_main_exe`: the main process is the container process or the process of the input EXE.
    fn init_win32_processes(&mut self) -> Result<()> {
        let config = self.config.clone();
        for entry in config.processes.iter().filter(|entry| entry.is_main_exe != Some(true)) {
            // The fixed PEB address is for the main process, which the emulator creates later
            let options = ProcessOptions {
                name: &entry.name,
                path: &entry.path,
                base: entry.base_addr,
                cmdline: entry.command_line.as_deref().unwrap_or(""),
                session: entry.session.unwrap_or(0) as u32,
                fixed_peb: false,
                ..Default::default()
            };
            let process = Process::new(self, options)?;
            self.om.add_object(process.clone().into());
            if let Some(pid) = entry.pid {
                process.borrow_mut().id = pid as u32;
            }
            self.processes.push(process);
        }
        Ok(())
    }

    /// Load the input image. `pe` is the parsed `data`, and `path` is the host file of the data.
    pub fn load_module(
        &mut self,
        pe: Pe,
        path: Option<&str>,
        data: Vec<u8>,
        filename: Option<&str>,
    ) -> Result<Shared<RuntimeModule>> {
        if self.is_kernel_mode {
            return self.load_kernel_module(pe, path, &data, filename);
        }
        self.init_name(path, &data, filename);

        let mut emu_path = self.get_cd();
        if !emu_path.ends_with('\\') {
            emu_path.push('\\');
        }
        emu_path.push_str(&self.win32.file_name);
        self.set_input_metadata(&pe, path, &data);
        self.fileman.add_existing_file(&emu_path, data);

        let mut image = make_pe_image(pe);
        image.name = self.win32.mod_name.clone();
        image.emu_path = emu_path;
        let module = self.load_image(image, None, true)?;
        let (sp, return_hook) = (self.get_stack_ptr(), self.return_hook);
        self.set_func_args(sp, return_hook, &[], CALL_CONV_STDCALL, true)?;
        let base = module.borrow().base;
        self.input.borrow_mut().image_base = Some(base);
        Ok(module)
    }

    /// Add the runs of a module to the queue: the TLS callbacks, the entry point and the exports.
    ///
    /// Return the runs of the TLS callbacks and the entry point.
    fn prepare_module_for_emulation(
        &mut self,
        module: &Shared<RuntimeModule>,
        entry_point: Option<u64>,
    ) -> Result<Vec<Shared<Run>>> {
        let mut startup = Vec::new();
        let (base, image_size, ep, is_exe, callbacks) = {
            let module = module.borrow();
            let callbacks = module.get_tls_callbacks().to_vec();
            (module.base, module.image_size, module.get_ep(), module.is_exe(), callbacks)
        };
        // TLS callbacks run before the entry point of the module.
        for (index, address) in callbacks.into_iter().enumerate() {
            if base < address && address - base < image_size {
                let run = Self::new_run(RunType::TlsCallback, address, vec![base, DLL_PROCESS_ATTACH, 0]);
                startup.push(Shared::new(Run { name: Some(index.to_string()), ..run }));
            }
        }

        let start = entry_point.map_or(ep, |offset| base.wrapping_add(offset));
        let run = if is_exe {
            let args: Vec<u64> = (0..4)
                .map(|index| self.mem_alloc(8, &format!("emu.module_arg_{index}")))
                .collect::<Result<_>>()?;
            Self::new_run(RunType::ModuleEntry, start, args)
        } else {
            let run = Self::new_run(RunType::DllEntry, start, vec![base, DLL_PROCESS_ATTACH, 0]);
            Run { name: Some("DLL_PROCESS_ATTACH".to_owned()), ..run }
        };
        if entry_point.is_some() || is_exe || start != base {
            startup.push(Shared::new(run));
        }
        self.run_queue.extend(startup.iter().cloned());

        if self.config.runs.exports {
            // The export runs come after the DllMain run in the queue, because an export can depend on the state that DllMain
            // sets up.
            self.queue_exports(module)?;
        }
        Ok(startup)
    }

    fn queue_exports(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        let aliases = get_export_aliases(&module.borrow().get_exports());
        if aliases.is_empty() {
            return Ok(());
        }
        let map_arg = |emu: &mut Self, tag: &str| {
            emu.mem_map(8, MapOptions { base: Some(ARGS_BASE), tag: Some(tag), ..Default::default() })
        };
        let args: Vec<u64> =
            (0..4).map(|index| map_arg(self, &format!("emu.export_arg_{index}"))).collect::<Result<_>>()?;
        let mut this = None;
        for exports in aliases {
            // Run the alias that gets its own arguments, if one does.
            let export = exports
                .iter()
                .find(|export| has_export_args(&module.borrow(), export))
                .unwrap_or(&exports[0]);
            let name = export.name.as_deref().unwrap_or("");
            let args = if name.starts_with("ServiceMain") {
                let (argc, argv) =
                    self.build_service_main_args("IPRIP", get_service_main_char_width(name))?;
                vec![argc, argv]
            } else {
                // Each export gets the same placeholder arguments.
                args.clone()
            };
            let mut run = Self::new_run(RunType::Export, export.address, args);
            run.name = Some(if name.is_empty() { format!("#{}", export.ordinal) } else { name.to_owned() });
            if module.borrow().arch == ARCH_X86 && THISCALL_MEMBER.is_match(name) {
                let this = match this {
                    Some(this) => this,
                    None => *this.insert(map_arg(self, "emu.export_this")?),
                };
                run.registers.insert(arch::X86_REG_ECX, this);
            }
            self.add_run(Shared::new(run));
        }
        Ok(())
    }

    /// Add the runs of a loaded module to the run queue, and run the queue.
    ///
    /// With `runs.exports`, the runs include the exports of the module. With `runs.children`, the child processes that the
    /// module creates run after the module. `entry_point` is the RVA to start at instead of the module entry point.
    pub fn run_module(&mut self, module: &Shared<RuntimeModule>, entry_point: Option<u64>) -> Result<()> {
        if self.is_kernel_mode {
            return self.run_kernel_module(module, entry_point);
        }
        self.with_execution_budget(|emu| emu.run_win32_module(module, entry_point))
    }

    fn run_win32_module(&mut self, module: &Shared<RuntimeModule>, entry_point: Option<u64>) -> Result<()> {
        self.prepare_main_process(module, entry_point)?;
        if !self.config.runs.children {
            return self.start();
        }
        self.win32.runs_child_processes = true;
        let result = self.start().and_then(|()| self.run_child_processes());
        self.win32.runs_child_processes = false;
        self.find_memory_strings()?;
        result
    }

    /// Add the runs of a loaded module to the run queue, and set up the process and the thread in which they run.
    pub fn prepare_main_process(
        &mut self,
        module: &Shared<RuntimeModule>,
        entry_point: Option<u64>,
    ) -> Result<Shared<Process>> {
        let startup = self.prepare_module_for_emulation(module, entry_point)?;
        let (base, emu_path, stack_commit) = {
            let module = module.borrow();
            (module.base, module.emu_path.clone(), module.stack_commit)
        };

        // The main module gets a new process if there is no container process.
        let process = match self.get_current_process() {
            Some(process) => process,
            None => {
                let cmdline = self.get_main_command_line(&emu_path, None);
                let options = ProcessOptions {
                    path: &emu_path,
                    base,
                    pe: Some(module.clone()),
                    cmdline: &cmdline,
                    ..Default::default()
                };
                let process = Process::new(self, options)?;
                self.processes.push(process.clone());
                self.set_current_process(&process);
                self.init_crt_command_line()?;
                self.om.add_object(process.clone().into());
                if let Some(map) = self.get_address_map(base) {
                    map.borrow_mut().process = Some(process.clone());
                }
                process
            }
        };
        self.input.borrow_mut().pid = Some(process.borrow().id);
        process.borrow_mut().image_hash = self.input.borrow().sha256.clone();

        let thread = self.new_process_thread(&process, stack_commit)?;
        for run in &startup {
            run.borrow_mut().thread = Some(thread.clone());
        }
        self.alloc_win32_peb(&process)?;
        let peb = process.borrow().peb.address;
        self.init_teb(&thread, peb)?;
        Ok(process)
    }

    /// Create the main thread of `process` and make it the current thread.
    fn new_process_thread(&mut self, process: &Shared<Process>, stack_commit: u64) -> Result<Shared<Thread>> {
        let thread = Shared::new(Thread::new(self, self.stack_base, stack_commit)?);
        thread.borrow_mut().process = Some(process.clone());
        self.om.add_object(thread.clone().into());
        process.borrow_mut().threads.push(thread.clone());
        self.curr_thread = Some(thread.clone());
        Ok(thread)
    }

    /// Run the child processes that the guest created, until none is left or the total time ran out.
    fn run_child_processes(&mut self) -> Result<()> {
        if self.child_processes.is_empty() {
            return Ok(());
        }
        let mut not_run = 0;
        let mut finished = self.get_current_process();
        while !self.child_processes.is_empty() && !self.is_execution_budget_exhausted() {
            let child = self.child_processes.remove(0);
            // The load of a child counts against limits.total_time. Each load maps and protects memory, and this gets slow
            // when many children ran before.
            let started = Instant::now();
            let result = self.load_child_process(&child, &mut finished);
            let is_exhausted = self.add_execution_time(started.elapsed().as_secs_f64());
            if !result? {
                continue;
            }
            if is_exhausted {
                // The load used up the time, so the queued runs of this child do not start.
                self.cancel_execution_runs(None);
                not_run = 1;
                break;
            }
            if let Some(thread) = self.get_current_thread() {
                self.om.add_object(thread.into());
            }
            self.start()?;
            finished = Some(child);
        }

        not_run += self.child_processes.len();
        if not_run > 0 {
            let noun = if not_run == 1 { "process" } else { "processes" };
            self.profiler.record_error_event(ErrorInfo {
                context_summary: Some(format!("{not_run} child {noun} did not run")),
                ..ErrorInfo::new(ErrorType::TotalTimeLimit)
            });
        }
        Ok(())
    }

    /// Load the image of a child process and queue its runs. Return `false` if the child does not run.
    fn load_child_process(
        &mut self,
        child: &Shared<Process>,
        finished: &mut Option<Shared<Process>>,
    ) -> Result<bool> {
        let data = child.borrow_mut().pe_data.take().filter(|data| !data.is_empty());
        let Some(data) = data else {
            self.skip_child_process(child, "no PE image in the emulated file system");
            return Ok(false);
        };
        let path = child.borrow().path.clone();
        child.borrow_mut().image_hash = Some(get_sha256(&data));
        if let Some(reason) = find_chain_end(&child.borrow()) {
            self.find_memory_strings()?;
            self.skip_child_process(child, reason);
            return Ok(false);
        }
        let image = Pe::parse(&data).map(make_pe_image);
        // A child that does not run leaves the strings of the process before it in the report.
        let replaced =
            finished.as_ref().and_then(|process| process.borrow().pe.as_ref().map(|pe| pe.borrow().base));
        if !image.as_ref().is_ok_and(|image| self.supports_image(image) && self.is_base_free(image, replaced))
        {
            self.find_memory_strings()?;
        }

        // All processes share one address space. The process that ran before gives up its image, PEB and heap, so that the
        // child loads at its preferred base and gets its own PEB and heap. It also closes its handles, so a named object that
        // only it had open, such as a mutex, is gone when the child looks for it.
        if let Some(process) = finished.take() {
            self.free_process_memory(&process)?;
            self.close_all_handles(&process);
        }

        let thread = child.borrow().threads[0].clone();
        self.set_current_process(child);
        self.curr_thread = Some(thread.clone());
        // The command line comes before the image, and must not take its base.
        let reserved = image.as_ref().ok().filter(|image| self.is_base_free(image, None));
        if let Some(image) = reserved {
            self.mem_reserve(image.image_size, Some(image.image_base), None, None, 0, false)?;
        }
        let result = self.init_crt_command_line();
        if let Some(image) = reserved {
            self.mem_unreserve(image.image_base);
        }
        result?;

        let module = image.and_then(|mut image| {
            image.name = winpath::file_stem(&path).to_owned();
            image.emu_path = path.clone();
            self.load_image(image, None, false)
        });
        let module = match module {
            Ok(module) => module,
            Err(error)
                if error.is_windows_error() || matches!(error, EmuError::Value(_) | EmuError::Input(_)) =>
            {
                self.skip_child_process(child, &error.to_string());
                return Ok(false);
            }
            Err(error) => return Err(error),
        };

        {
            let mut child = child.borrow_mut();
            child.base = module.borrow().base;
            child.pe = Some(module.clone());
            let mut thread = thread.borrow_mut();
            thread.stack_base = self.stack_base;
            thread.stack_commit = module.borrow().stack_commit;
        }
        self.alloc_win32_peb(child)?;
        let dlls: Vec<_> =
            self.get_peb_modules().into_iter().filter(|module| module.borrow().is_dll()).collect();
        self.init_peb(&dlls, child)?;
        for run in self.prepare_module_for_emulation(&module, None)? {
            run.borrow_mut().thread = Some(thread.clone());
        }
        Ok(true)
    }

    /// Log a warning and add a child_process_skipped error for a child process that does not run.
    fn skip_child_process(&mut self, child: &Shared<Process>, reason: &str) {
        let child = child.borrow();
        log::warn!("skipping child process {}: {reason}", child.path);
        self.profiler.record_error_event(ErrorInfo {
            pid: Some(child.id),
            context_summary: Some(format!("{}: {reason}", child.path)),
            ..ErrorInfo::new(ErrorType::ChildProcessSkipped)
        });
    }

    /// Unmap the image, PEB, loader list and heap blocks of a process that finished.
    ///
    /// Memory that API handlers keep a pointer to stays mapped.
    fn free_process_memory(&mut self, process: &Shared<Process>) -> Result<()> {
        let pe = process.borrow().pe.clone();
        if let Some(pe) = pe.filter(|pe| self.modules.contains(pe)) {
            self.discard_module(&pe)?;
        }
        let mut addresses = {
            let mut process = process.borrow_mut();
            let mut addresses = vec![process.peb.address, process.peb.object.ProcessParameters];
            if process.is_peb_active {
                addresses.push(process.peb_ldr_data.address);
                addresses.extend(process.ldr_entries.iter().map(|entry| entry.address));
            }
            process.is_peb_active = false;
            process.remove_all_modules_from_peb();
            addresses
        };
        addresses.extend(self.get_mem_maps().iter().filter_map(|map| {
            let map = map.borrow();
            (map.process.as_ref() == Some(process) && map.get_tag().starts_with("api.heap"))
                .then_some(map.base)
        }));
        addresses.into_iter().try_for_each(|address| self.mem_free(address))
    }

    fn init_name(&mut self, path: Option<&str>, data: &[u8], filename: Option<&str>) {
        (self.win32.file_name, self.win32.mod_name) = get_input_names(path, data, filename, "exe");
    }

    /// Load shellcode for the architecture `arch`. Return its address.
    pub fn load_shellcode(
        &mut self,
        path: Option<&str>,
        arch: u32,
        data: Option<Vec<u8>>,
        filename: Option<&str>,
    ) -> Result<u64> {
        let filename = filename.filter(|name| !name.is_empty());
        let data = match data {
            Some(data) => data,
            None => read_host_file(path.unwrap_or(""))?,
        };
        self.init_name(path, &data, filename);
        let hash = get_sha256(&data);
        let size = data.len() as u64;

        let mut image = ShellcodeLoader::new(data, arch).make_image();
        image.name = if filename.is_some() { self.win32.mod_name.clone() } else { hash.clone() };
        let module = self.load_image(image, None, true)?;
        let address = module.borrow().base;
        let metadata = InputMetadata {
            path: path.map(str::to_owned),
            sha256: Some(hash),
            size: Some(size),
            arch: get_report_arch(arch),
            file_type: Some(FileType::Shellcode),
            image_base: Some(address),
            emu_version: self.get_emu_version().to_owned(),
            os_run: self.get_osver_string(),
            ..Default::default()
        };
        self.add_input_metadata(metadata);
        Ok(address)
    }

    /// Add a run for the loaded shellcode at `address` + `offset`, and run the queue.
    ///
    /// # Errors
    /// `Win32`: if no loaded module starts at `address`.
    pub fn run_shellcode(&mut self, address: u64, stack_commit: u64, offset: u64) -> Result<()> {
        if address == 0 || !self.modules.iter().any(|module| module.borrow().base == address) {
            bail!(Win32, "Invalid shellcode address");
        }
        let stack_size = self.config.runs.stack_size;
        let (stack_base, sp) = self.alloc_stack(if stack_size != 0 { stack_size } else { stack_commit })?;
        self.stack_base = stack_base;
        self.set_func_args(sp, self.return_hook, &[0x7000], CALL_CONV_STDCALL, true)?;

        let map_arg = |index: u64| {
            let tag = format!("emu.shellcode_arg_{index}");
            self.mem_map(
                1024,
                MapOptions { base: Some(ARGS_BASE + index), tag: Some(&tag), ..Default::default() },
            )
        };
        let args: Vec<u64> = (0..4).map(map_arg).collect::<Result<_>>()?;
        self.reg_write(arch::X86_REG_ECX, 1024);
        self.add_run(Shared::new(Self::new_run(RunType::Shellcode, address.wrapping_add(offset), args)));

        // The shellcode gets a new process if there is no container process.
        let process = match self.get_current_process() {
            Some(process) => process,
            None => {
                let cmdline = self.get_main_command_line("", None);
                let process = Process::new(self, ProcessOptions { cmdline: &cmdline, ..Default::default() })?;
                self.processes.push(process.clone());
                self.set_current_process(&process);
                self.init_crt_command_line()?;
                process
            }
        };
        self.input.borrow_mut().pid = Some(process.borrow().id);
        if let Some(map) = self.get_address_map(address) {
            map.borrow_mut().process = Some(process.clone());
        }

        let thread = self.new_process_thread(&process, stack_commit)?;
        thread.borrow_mut().process = None;
        self.alloc_win32_peb(&process)?;
        let peb = process.borrow().peb.address;
        self.init_teb(&thread, peb)?;
        self.start()
    }

    /// Set up the PEB of a process.
    pub(crate) fn alloc_peb(&mut self, process: &Shared<Process>) -> Result<()> {
        if self.is_kernel_mode { self.alloc_kernel_peb(process) } else { self.alloc_win32_peb(process) }
    }

    /// Set up the PEB of a user mode process.
    ///
    /// Map the loader data, fill in the version fields and add the modules to the loader lists.
    fn alloc_win32_peb(&mut self, process: &Shared<Process>) -> Result<()> {
        if process.borrow().is_peb_active {
            return Ok(());
        }
        let size = process.borrow().peb_ldr_data.sizeof() as u64;
        let (base, size) = self.get_valid_ranges(size, None, None)?;
        self.mem_reserve(size, Some(base), None, Some("emu.struct.PEB_LDR_DATA"), 0, false)?;
        let version = self.config.system.os_ver.clone();
        {
            let mut process = process.borrow_mut();
            process.set_peb_ldr_address(self, base)?;
            process.is_peb_active = true;
            let image_base = process.base;
            let peb = &mut process.peb;
            peb.object.ImageBaseAddress = image_base;
            peb.object.OSMajorVersion = version.major.unwrap_or(0) as u32;
            peb.object.OSMinorVersion = version.minor.unwrap_or(0) as u32;
            peb.object.OSBuildNumber = version.build.unwrap_or(0) as u16;
            peb.object.OSPlatformId = windefs::VER_PLATFORM_WIN32_NT;
            peb.object.NumberOfProcessors = PROCESSOR_COUNT;
            peb.write_back(self)?;
        }
        self.mem_map_reserve(base)?;

        let main = {
            let process = process.borrow();
            process.pe.clone().or_else(|| {
                let is_main = |module: &&Shared<RuntimeModule>| {
                    let module = module.borrow();
                    module.base == process.base && module.is_exe()
                };
                self.modules.iter().find(is_main).cloned()
            })
        };
        if let Some(main) = main.filter(|main| main.borrow().visible_in_peb) {
            process.borrow_mut().add_module_to_peb(self, &main)?;
        }
        process.borrow_mut().initializing_peb = true;
        let result = self.ensure_core_dlls_loaded().and_then(|()| {
            let modules = self.get_ordered_peb_modules(process, true);
            self.init_peb(&modules, process)
        });
        process.borrow_mut().initializing_peb = false;
        result
    }

    /// Get the modules of the loader lists of a process: the main image, then the core DLLs, then the other DLLs.
    fn get_ordered_peb_modules(
        &self,
        process: &Shared<Process>,
        include_defaults: bool,
    ) -> Vec<Shared<RuntimeModule>> {
        const CORE_ORDER: [&str; 3] = ["ntdll", "kernel32", "kernelbase"];
        let process = process.borrow();
        let mut exe_modules = Vec::new();
        let mut core_modules = Vec::new();
        let mut other_modules = Vec::new();
        for shared in self.get_peb_modules() {
            let module = shared.borrow();
            if module.is_driver() {
                continue;
            }
            if module.is_exe() {
                if process.pe.as_ref() == Some(&shared) || module.base == process.base {
                    exe_modules.push(shared.clone());
                }
                continue;
            }
            let is_default = include_defaults && self.module_loader.shared_peb_modules.contains(&module.base);
            if !process.peb_modules().contains_key(&module.base) && !is_default {
                continue;
            }
            let mut name = module.name.to_lowercase();
            if name.is_empty() {
                name = winpath::file_stem(&module.emu_path).to_lowercase();
            }
            match CORE_ORDER.iter().position(|core| *core == name) {
                Some(order) => core_modules.push((order, shared.clone())),
                None => other_modules.push(shared.clone()),
            }
        }
        core_modules.sort_by_key(|(order, _)| *order);
        exe_modules.extend(core_modules.into_iter().map(|(_, module)| module));
        exe_modules.extend(other_modules);
        exe_modules
    }

    /// Get the return address that the code of `run` returns to. A return to it ends the run.
    ///
    /// On Windows, BaseThreadInitThunk of kernel32 calls the entry point of an EXE and the start routine of a thread. So these
    /// runs return to a jump in kernel32 that goes to the return hook. A search down from the return address finds the headers
    /// of kernel32. The other runs return to the return hook.
    pub(crate) fn get_run_return_address(&mut self, run: &Shared<Run>) -> Result<u64> {
        if self.is_kernel_mode || !matches!(run.borrow().r#type, Some(RunType::ModuleEntry | RunType::Thread))
        {
            return Ok(self.return_hook);
        }
        if let Some(address) = self.thread_return_addr {
            return Ok(address);
        }
        let Some(kernel32) = self.get_mod_by_name("kernel32") else { return Ok(self.return_hook) };
        match self.add_api_jump(&kernel32, self.return_hook) {
            Err(error) if error.is_windows_error() => {
                log::debug!("thread start routines return to the return hook: {error}");
                Ok(self.return_hook)
            }
            address => {
                let address = address?;
                self.thread_return_addr = Some(address);
                Ok(address)
            }
        }
    }

    fn ensure_core_dlls_loaded(&mut self) -> Result<()> {
        for dll in ["ntdll", "kernel32", "kernelbase"] {
            let module = match self.get_mod_by_name(dll) {
                Some(module) => module,
                None => self.load_module_by_name(dll, None, None, None, None)?,
            };
            let base = module.borrow().base;
            self.module_loader.shared_peb_modules.insert(base);
        }
        Ok(())
    }

    pub(super) fn init_win32_machine_structures(&mut self) -> Result<()> {
        self.setup_gdt()?;
        self.setup_user_shared_data()?;
        self.peb_addr = if self.is_x64() { self.gs_addr + 0x60 } else { self.fs_addr + 0x30 };
        self.add_config_symlinks();

        self.init_win32_sys_modules()?;
        let config = self.config.clone();
        let user: Vec<_> = config
            .modules
            .user
            .iter()
            .map(|module| (module.name.clone(), module.base_addr, module.path.clone()))
            .collect();
        self.init_module_group(&user, Some(0x6F00_0000))?;
        self.init_win32_processes()
    }

    /// Load the system modules of the config, hide them from the PEB and create their devices.
    fn init_win32_sys_modules(&mut self) -> Result<()> {
        let config = self.config.clone();
        let modules = &config.modules.system;
        let group: Vec<_> = modules
            .iter()
            .map(|module| (module.name.clone(), module.base_addr, module.path.clone()))
            .collect();
        self.sys_modules = self.init_module_group(&group, None)?;
        for module in &self.sys_modules {
            module.borrow_mut().visible_in_peb = false;
        }
        for driver in modules.iter().filter_map(|module| module.driver.as_ref()) {
            for config in &driver.devices {
                let device = Shared::new(Device::new(self));
                self.om.add_object(device.clone().into());
                device.borrow_mut().name = config.name.clone();
            }
        }
        Ok(())
    }

    /// Load the container image and make its process the current process.
    ///
    /// A DLL or shellcode input runs in this process. Call this method before the input image loads.
    ///
    /// The container image is the image of the entry in `processes` of the config that has `is_main_exe` set. If the config has
    /// no such entry, do nothing.
    ///
    /// # Errors
    /// `Windows`: if the container is already loaded. `OutOfMemory`: if, on x86, the container image does not fit below the
    /// TEB. `Config`: if `argv` and the `command_line` of the entry are both set.
    pub fn load_container(&mut self) -> Result<Option<Shared<Process>>> {
        if self.win32.container_image.is_some() {
            bail!(Windows, "the container is already loaded");
        }
        let config = self.config.clone();
        let Some(entry) = config.processes.iter().find(|entry| entry.is_main_exe == Some(true)) else {
            return Ok(None);
        };
        if !self.win32.argv.is_empty() && entry.command_line.is_some() {
            bail!(Config, "argv conflicts with the command_line of the is_main_exe process: set only one");
        }

        // Load the container image in the machine range, so that the input image can use its preferred base.
        let image = self.allocations_from(MACHINE_BASE, |emu| {
            emu.init_module_group(
                &[(entry.name.clone(), MACHINE_BASE, entry.path.clone())],
                Some(0x6F00_0000),
            )
        })?;
        let image = image[0].clone();
        self.win32.container_image = Some(image.clone());
        let cmdline = self.get_main_command_line(&entry.path, entry.command_line.as_deref());
        let base = image.borrow().base;
        let options = ProcessOptions {
            name: &entry.name,
            path: &entry.path,
            base,
            cmdline: &cmdline,
            session: entry.session.unwrap_or(0) as u32,
            ..Default::default()
        };
        let process = Process::new(self, options)?;
        self.processes.push(process.clone());
        self.set_current_process(&process);
        self.init_crt_command_line()?;
        Ok(Some(process))
    }

    /// End the current run, because the guest ended its process.
    ///
    /// The other runs of the process still run, and they can use the handles of the process. So with `runs.children`,
    /// `run_module` closes the handles after the last run, before the next child process starts.
    ///
    /// # Errors
    /// `Windows`: if the emulator runs in kernel mode, which has no process to end.
    pub fn exit_process(&mut self) -> Result<()> {
        if self.is_kernel_mode {
            bail!(Windows, "process exit needs user mode");
        }
        self.end_run(None, false);
        Ok(())
    }

    /// Map the loader data of the current process when the guest reads it. Return whether the access can continue.
    pub(crate) fn map_loader_data(&mut self, access: InvalidAccess, address: u64) -> Result<bool> {
        if self.is_kernel_mode || access != InvalidAccess::Read {
            return Ok(false);
        }
        let Some(process) = self.get_current_process() else { return Ok(false) };
        let (base, size) = {
            let process = process.borrow();
            (process.peb_ldr_data.address, process.peb_ldr_data.sizeof() as u64)
        };
        if address <= base || address >= base + size {
            return Ok(false);
        }
        self.mem_map_reserve(base)?;
        let modules = self.get_ordered_peb_modules(&process, false);
        self.init_peb(&modules, &process)?;
        Ok(true)
    }

    /// Find the static strings of the report in the image that the emulator loaded last from a file.
    pub(crate) fn find_static_strings(&mut self) {
        let Some(image) = self.win32.static_strings_image.take() else { return };
        let get_texts =
            |strings: Vec<(usize, String)>| strings.into_iter().map(|(_, string)| string).collect();
        self.profiler.strings.ansi = get_texts(get_ansi_strings(&image));
        self.profiler.strings.unicode = get_texts(get_unicode_strings(&image));
    }

    /// Find the strings in memory if an emulation completed after the last call.
    fn find_memory_strings(&mut self) -> Result<()> {
        if !std::mem::take(&mut self.win32.needs_memory_strings) {
            return Ok(());
        }
        self.find_static_strings();
        let (ansi, unicode) = self.get_mem_strings()?;
        let get_new = |strings: Vec<(usize, String)>, known: &[String]| {
            let known: std::collections::HashSet<&String> = known.iter().collect();
            let strings = strings.into_iter().map(|(_, string)| string);
            let new: indexmap::IndexSet<String> = strings.filter(|string| !known.contains(string)).collect();
            new.into_iter().collect::<Vec<_>>()
        };
        self.profiler.decoded_strings.ansi = get_new(ansi, &self.profiler.strings.ansi);
        self.profiler.decoded_strings.unicode = get_new(unicode, &self.profiler.strings.unicode);
        Ok(())
    }

    /// Find the strings in memory if the config asks for them, then stop the emulation.
    ///
    /// If a child process runs next, the strings of the memory after that process replace the ones of this process, so
    /// `run_child_processes` finds them.
    pub(crate) fn on_emu_complete(&mut self) -> Result<()> {
        if !std::mem::replace(&mut self.is_emu_complete, true) && self.config.memory.strings {
            self.win32.needs_memory_strings = true;
            if !self.win32.runs_child_processes || self.child_processes.is_empty() {
                self.find_memory_strings()?;
            }
        }
        self.stop_engine();
        self.profiler.stop_run_clock();
        Ok(())
    }

    /// Record the result of the run: the return value, the exit code of the thread, and the memory layout.
    pub(super) fn on_win32_run_complete(&mut self) -> Result<()> {
        let Some(run) = self.curr_run.clone() else { return Ok(()) };
        let value = self.get_return_val();
        run.borrow_mut().return_value = Some(value);
        if let Some(thread) = run.borrow().thread.clone() {
            thread.borrow_mut().exit_code.get_or_insert(value & 0xFFFF_FFFF);
        }
        FileManager::save_all_views(self)?;
        let mut files = Vec::new();
        for file in self.get_dropped_files()? {
            let mut file = file.borrow_mut();
            let data = file.get_buffer()?;
            let mut data = data.borrow_mut();
            let size = data.len() as u64;
            let StoredFile { sha256, data_ref } =
                data.get_stored(|data| self.profiler.store_dropped_file(data)).clone();
            files.push(DroppedFile { path: file.path.clone(), size, sha256, data_ref });
        }
        run.borrow_mut().dropped_files = Some(files);
        self.capture_memory_layout(&run);
        Ok(())
    }

    /// Get whether the guest owns the data of a memory map, so that the report keeps its contents.
    ///
    /// The guest owns its allocations and heaps (`api.*` tags), the regions with no tag that API handlers allocate for it, its
    /// static TLS data (`emu.tls.*` tags) and the images of the modules that load from a file, such as the input. The emulator
    /// owns the stub images of the system modules, its other structures and the stacks.
    fn is_guest_memory(&self, map: &MemMap) -> bool {
        let tag = map.get_tag();
        if tag.is_empty() || tag.starts_with("api.") || tag.starts_with("emu.tls.") {
            return true;
        }
        let module = self.get_image_module(map);
        module.is_some_and(|module| module.borrow().image.source != ImageSource::Synthetic)
    }

    /// Get the key of the contents of mapped memory in the data of the report.
    fn store_memory_content(&mut self, address: u64, size: u64) -> String {
        let get_pages = || {
            let pages = self.emu_eng.written_pages(address, size).into_iter().flatten();
            pages.map(|(page, data)| (page - address, data))
        };
        self.profiler.artifact_store.put_sparse(size, get_pages)
    }

    /// Get whether the regions of the last run still show a memory map. The map of an image depends also on its module.
    fn is_reported(&self, map: &MemMap, changed_pages: &[u64]) -> bool {
        if map.free && !self.config.memory.freed_regions {
            return map.reported.is_none();
        }
        !map.get_tag().starts_with("emu.module.")
            && !has_changed_page(map, changed_pages)
            && map.reported.as_ref().is_some_and(|known| (known.prot, known.is_free) == (map.prot, map.free))
    }

    /// Update the regions of the report in a memory map. `changed_pages` are the pages that changed after the last run.
    fn update_reported_regions(&mut self, shared: &Shared<MemMap>, changed_pages: &[u64]) {
        let captures_dumps = self.config.memory.final_contents;
        let keeps_freed = self.config.memory.freed_regions;
        let map = {
            let mut map = shared.borrow_mut();
            let reported = map.reported.take();
            MemMap { reported, ..map.clone() }
        };
        if map.free && !keeps_freed {
            return;
        }
        let has_contents =
            captures_dumps && self.is_guest_memory(&map) && self.emu_eng.is_mapped(map.base, map.size);
        let is_changed = has_changed_page(&map, changed_pages);
        let known = map.reported.iter().flat_map(|reported| &reported.regions);
        let mut known = known.map(Some).chain(std::iter::repeat(None));
        let mut regions = Vec::new();
        for part in self.get_region_parts(shared) {
            let known =
                known.next().flatten().filter(|known| (known.base, known.size) == (part.base, part.size));
            let start = (part.base - map.base).min(map.size);
            let size = start.saturating_add(part.size).min(map.size) - start;
            let known_data = known.filter(|_| !is_changed).and_then(|known| known.data_ref.clone());
            let data_ref = (has_contents && size <= MAX_CONTENT_SIZE)
                .then(|| known_data.unwrap_or_else(|| self.store_memory_content(map.base + start, size)));
            let region = MemoryRegion {
                base: part.base,
                size: part.size,
                permissions: get_prot_string(part.perms.unwrap_or(0)),
                tag: part.tag,
                module: part.module,
                section: part.section,
                freed: keeps_freed.then_some(map.free),
                data_ref,
            };
            // The runs share the regions that are the same.
            regions
                .push(known.filter(|known| ***known == region).cloned().unwrap_or_else(|| Arc::new(region)));
        }
        shared.borrow_mut().reported = Some(ReportedRegions { prot: map.prot, is_free: map.free, regions });
    }

    /// Record the memory layout and the loaded modules in the report of the run.
    fn capture_memory_layout(&mut self, run: &Shared<Run>) {
        let changed_pages = self.emu_eng.take_changed_pages();
        let maps = self.get_mem_maps().iter();
        let changed: Vec<_> =
            maps.filter(|map| !self.is_reported(&map.borrow(), &changed_pages)).cloned().collect();
        for map in changed {
            self.update_reported_regions(&map, &changed_pages);
        }
        let mut regions = Vec::new();
        for map in self.get_mem_maps().iter() {
            regions.extend(map.borrow().reported.iter().flat_map(|reported| &reported.regions).cloned());
        }
        let mut run = run.borrow_mut();
        run.memory_regions.extend(regions);
        for module in &self.modules {
            let module = module.borrow();
            if module.image_size == 0 {
                continue;
            }
            let base_name = module.get_base_name();
            run.loaded_modules.push(LoadedModule {
                name: if base_name.is_empty() { module.name.clone() } else { base_name.to_owned() },
                path: module.emu_path.clone(),
                base: module.base,
                size: module.image_size,
            });
        }
    }
}

/// Get whether one of the pages with the addresses `pages`, which are in order, is in a memory map.
fn has_changed_page(map: &MemMap, pages: &[u64]) -> bool {
    let next = pages.partition_point(|page| page.saturating_add(PAGE_SIZE) <= map.base);
    pages.get(next).is_some_and(|page| *page < map.base.saturating_add(map.size))
}

/// Get the file name and the module name of the input. An input without a name gets its SHA-256 as its name.
pub(super) fn get_input_names(
    path: Option<&str>,
    data: &[u8],
    filename: Option<&str>,
    extension: &str,
) -> (String, String) {
    let file_name = match (filename.filter(|name| !name.is_empty()), path) {
        (Some(filename), _) => winpath::basename(filename).to_owned(),
        (None, Some(path)) => get_host_file_name(path),
        (None, None) => format!("{}.{extension}", get_sha256(data)),
    };
    let mod_name = winpath::split_extension(&file_name).0.to_owned();
    (file_name, mod_name)
}

pub(crate) fn read_host_file(path: &str) -> Result<Vec<u8>> {
    std::fs::read(path).map_err(|error| EmuError::Input(format!("cannot read {path}: {error}")))
}
