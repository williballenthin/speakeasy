//! The events that stop the CPU engine: memory faults, interrupts, privileged and invalid instructions, and hooks.
use crate::{
    common::{
        HookId, HookKind, InstructionCallback, InvalidAccess, MemAccessKind, PERM_MEM_EXEC, PERM_MEM_NONE,
        PERM_MEM_RW,
    },
    disasm::DecodedInstruction,
    engines::icicle_eng::EngineExit,
    errors::{EmuError, Result},
    memmgr::PAGE_SIZE,
    profiler::{ExceptionDetails, GuestCallbackFrame},
    report::ErrorType,
    shared::Shared,
    windows::{
        common::{EMU_RESERVE_SIZE, EMU_RESERVED, EMU_RESERVED_END, EMU_RETURN_ADDR},
        cpu_exceptions::{self, CpuException},
        guest_callbacks::{self, CallbackError},
        loaders::ImageSource,
        seh,
        winemu::{NativeExit, WindowsEmulator, runs::RaisedCpuException},
    },
    winenv::{
        arch::{self, DISASM_SIZE},
        defs::nt::ddk,
    },
};

/// The trap flag of EFLAGS.
const TRAP_FLAG: u64 = 0x100;

fn get_invalid_error_type(access_type: &str) -> ErrorType {
    match access_type {
        "read" => ErrorType::InvalidRead,
        "write" => ErrorType::InvalidWrite,
        _ => ErrorType::InvalidFetch,
    }
}

fn get_protect_error_type(access_type: &str) -> ErrorType {
    match access_type {
        "read" => ErrorType::InvalidProtectRead,
        "write" => ErrorType::InvalidProtectWrite,
        _ => ErrorType::InvalidProtectFetch,
    }
}

impl WindowsEmulator {
    // Engine stops

    /// Give the engine the addresses and events where it must stop for the hooks, if they changed.
    pub(super) fn update_engine_stops(&mut self) {
        if !std::mem::take(&mut self.are_stops_stale) {
            return;
        }
        const ALL: (u64, u64) = (0, u64::MAX);
        let mut code_stops = Vec::new();
        let mut block_stops = self.get_changed_dyn_code_ranges();
        let mut watches = Vec::new();
        let mut needs_accesses = false;
        for hook in self.hooks.iter().filter(|hook| hook.is_enabled) {
            let range = if hook.begin > hook.end { ALL } else { (hook.begin, hook.end) };
            match &hook.kind {
                HookKind::Code(_) | HookKind::Block(_) => code_stops.push(range),
                HookKind::ApiEntry => block_stops.push(range),
                HookKind::ReadMem(_) | HookKind::WriteMem(_) if range == ALL => needs_accesses = true,
                HookKind::ReadMem(_) => watches.push((range.0, range.1, false)),
                HookKind::WriteMem(_) => watches.push((range.0, range.1, true)),
                _ => {}
            }
        }
        code_stops.extend_from_slice(self.get_dyn_code_entries());
        code_stops.extend(self.hardware_breakpoints.addresses().iter().map(|address| (*address, *address)));
        if self.debug || self.logs_execution() || self.reserved_access_pc.is_some() {
            code_stops = vec![ALL];
        }
        self.emu_eng.set_code_stops(code_stops);
        self.emu_eng.set_block_stops(block_stops);
        self.emu_eng.set_access_stops(needs_accesses);
        self.emu_eng.watch_accesses(if needs_accesses { &[] } else { &watches });
        self.emu_eng.enable_trace(self.is_tracing());
    }

    /// Get whether the engine records the executed instructions and the memory accesses.
    pub(super) fn is_tracing(&self) -> bool {
        self.config.memory.accesses || self.config.code.coverage
    }

    /// Get whether the log gets the address and the disassembly of each instruction.
    fn logs_execution(&self) -> bool {
        self.config.memory.accesses && log::log_enabled!(log::Level::Debug)
    }

    /// Log the kinds of traces that the engine records, before the first run.
    pub(super) fn log_trace_hooks(&mut self) {
        if std::mem::replace(&mut self.has_trace_hooks, true) {
            return;
        }
        if self.config.memory.accesses {
            log::debug!("installing memory tracing hooks");
        }
        if self.config.code.coverage {
            log::debug!("installing coverage hooks");
        }
    }

    /// Record the call site of each API entry from `begin` to `end`, an inclusive range.
    pub(crate) fn add_api_entry_hook(&mut self, begin: u64, end: u64) -> HookId {
        self.add_hook(HookKind::ApiEntry, begin, end)
    }

    /// Handle an exit of the engine that is not the end of its time or its instructions.
    ///
    /// The engine continues after this, unless the handler records a native exit or asks for a stop.
    ///
    /// # Errors
    /// The error ends the run, for example if no hook handles an invalid instruction.
    pub(super) fn handle_engine_exit(&mut self, exit: EngineExit) -> Result<EngineResult> {
        match exit {
            EngineExit::InvalidMemory { access, address, size, value } => {
                return self.hook_invalid_memory(access, address, size, value);
            }
            EngineExit::Interrupt(number) => self.dispatch_interrupt(number)?,
            EngineExit::InvalidInstruction | EngineExit::Unsupported(_) => {
                return self.dispatch_invalid_instruction();
            }
            EngineExit::In { port, size } => self.dispatch_in(port, size)?,
            EngineExit::Out { port, size, value } => self.dispatch_out(port, size, value)?,
            EngineExit::Syscall | EngineExit::Sysenter => self.dispatch_syscall()?,
            EngineExit::Halt => self.handle_halt(),
            EngineExit::PrivilegedInstruction => self.raise_privileged_instruction(self.get_pc()),
            EngineExit::Code { address } => self.hook_code(address)?,
            EngineExit::Access { is_write, address, size, value } => {
                self.dispatch_access(is_write, address, size, value)?;
            }
            EngineExit::WatchedWrite { address, size } => self.mark_dyn_code_written(address, size as u64),
            EngineExit::WatchedBlock { address } => self.hook_block(address)?,
            EngineExit::EnteredRange { .. } | EngineExit::NewCode { .. } => {}
            EngineExit::Count | EngineExit::Timeout | EngineExit::ExitEvent => {}
        }
        Ok(EngineResult::Continue)
    }

    /// Handle the first instruction of a block that comes from other code into a watched range.
    fn hook_block(&mut self, address: u64) -> Result<()> {
        self.record_api_call_site(address);
        self.enter_changed_dyn_code(address)
    }

    /// Keep the last instruction as the call site, if an API starts at `address`.
    fn record_api_call_site(&mut self, address: u64) {
        let is_api = self.api_registry.get_entry(address).is_some_and(|entry| entry.borrow().trap.is_some());
        if is_api && self.prev_pc != 0 {
            self.api_call_site = Some((address, self.prev_pc));
        }
    }

    fn hook_code(&mut self, address: u64) -> Result<()> {
        if self.reserved_access_pc.is_some_and(|pc| pc != address) {
            self.reserved_access_pc = None;
            self.are_stops_stale = true;
            // The range is still mapped, so a return to a reserved address does not fault.
            if let Some(native_exit) = self.get_exit_at_pc() {
                self.record_exit(native_exit);
                return Ok(());
            }
            self.unmap_reserved_range()?;
        }
        if self.hit_hardware_breakpoint(address)? {
            return Ok(());
        }
        self.record_api_call_site(address);
        // The engine also stops at the exit address of the run, which has no instruction.
        if self.logs_execution() && self.get_mem_region(address).is_some() {
            let text = self.get_disasm(address, DISASM_SIZE).map(|(_, _, text)| text).unwrap_or_default();
            log::debug!("exec: 0x{address:x} {text}");
        }
        if self.debug {
            self.log_instruction(address);
        }

        if self.is_executable(address) {
            self.call_execution_hooks(address)?;
        }
        self.enter_new_dyn_code(address)
    }

    /// Call the block hooks and the code hooks for the instruction at `address`.
    fn call_execution_hooks(&mut self, address: u64) -> Result<()> {
        let is_block_start =
            self.has_hook(address, |kind| matches!(kind, HookKind::Block(_))) && self.is_block_start(address);
        if is_block_start {
            let size = self.get_block_size(address);
            for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Block(_))) {
                if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(address, 1))
                    && let HookKind::Block(callback) = &hook.kind
                {
                    (callback.borrow_mut())(self, address, size)?;
                }
            }
        }
        if self.has_hook(address, |kind| matches!(kind, HookKind::Code(_))) {
            let size = self.get_instruction_size(address);
            for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Code(_))) {
                if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(address, 1))
                    && let HookKind::Code(callback) = &hook.kind
                {
                    (callback.borrow_mut())(self, address, size)?;
                }
            }
        }
        Ok(())
    }

    fn is_executable(&self, address: u64) -> bool {
        self.get_mem_region(address).is_some_and(|region| region.perms & PERM_MEM_EXEC != 0)
    }

    fn has_hook(&self, address: u64, is_kind: impl Fn(&HookKind) -> bool) -> bool {
        self.hooks.iter().any(|hook| hook.is_enabled && is_kind(&hook.kind) && hook.covers(address, 1))
    }

    fn get_instruction_size(&mut self, address: u64) -> u32 {
        self.decode_instruction(address).map_or(1, |instruction| instruction.size as u32)
    }

    fn decode_instruction(&mut self, address: u64) -> Option<DecodedInstruction> {
        let available = self.get_mem_region(address)?.end - address + 1;
        let data = self.mem_read(address, available.min(DISASM_SIZE as u64) as usize).ok()?;
        self.disasm_eng.decode(&data, address)
    }

    /// Get whether a basic block starts at `address`: control comes from a branch or from another place.
    fn is_block_start(&mut self, address: u64) -> bool {
        let Some(previous) = self.emu_eng.last_instruction().filter(|_| self.has_run_since_start()) else {
            return true;
        };
        self.decode_instruction(previous).is_none_or(|instruction| {
            instruction.ends_block() || previous.wrapping_add(instruction.size as u64) != address
        })
    }

    fn has_run_since_start(&self) -> bool {
        self.emu_eng.previous_address != 0
    }

    /// Get the size of the instructions from `address` to the next branch.
    fn get_block_size(&mut self, address: u64) -> u32 {
        let mut current = address;
        while let Some(instruction) = self.decode_instruction(current) {
            current = current.wrapping_add(instruction.size as u64);
            if instruction.ends_block() {
                break;
            }
        }
        current.wrapping_sub(address) as u32
    }

    /// Log the disassembly and the registers of an instruction in debug mode.
    fn log_instruction(&mut self, address: u64) {
        if !log::log_enabled!(log::Level::Debug) {
            return;
        }
        let text = self.get_disasm(address, DISASM_SIZE).map(|(_, _, text)| text).unwrap_or_default();
        let names: &[&str] = if self.is_x64() {
            &["rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9"]
        } else {
            &["eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp"]
        };
        let state = self.get_register_state();
        let values: Vec<String> =
            names.iter().filter_map(|name| Some(format!("{name}=0x{:x}", state.get(*name)?))).collect();
        log::debug!("0x{address:x}: {text}, {}", values.join(" : "));
    }

    fn dispatch_access(&mut self, is_write: bool, address: u64, size: u32, value: u64) -> Result<()> {
        let kind = if is_write { MemAccessKind::Write } else { MemAccessKind::Read };
        let is_kind = |hook: &HookKind| match hook {
            HookKind::ReadMem(_) => !is_write,
            HookKind::WriteMem(_) => is_write,
            _ => false,
        };
        for id in self.get_hook_ids(is_kind) {
            if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(address, size as u64))
                && let HookKind::ReadMem(callback) | HookKind::WriteMem(callback) = &hook.kind
            {
                (callback.borrow_mut())(self, kind, address, size, value)?;
            }
        }
        Ok(())
    }

    // Traps and faults

    fn hook_invalid_memory(
        &mut self,
        access: InvalidAccess,
        address: u64,
        size: u32,
        value: u64,
    ) -> Result<EngineResult> {
        let is_handled = self.intercept_api_trap(access, address, size)
            || (self.hook_mem_invalid_dispatch(MemAccessKind::Invalid(access), address, size, value)?
                && self.hook_mem_unmapped(access, address, size)?);
        if is_handled || self.stop_requested || self.native_exit.is_some() {
            return Ok(EngineResult::Continue);
        }
        Ok(EngineResult::Fail(EmuError::Memory { access, address, size: size as u64 }))
    }

    /// Record the native exit of a fetch from a return address or an API trap, and fault other trap accesses.
    ///
    /// Return `true` if the access is one of these, so that the other hooks for invalid memory do not run.
    fn intercept_api_trap(&mut self, access: InvalidAccess, address: u64, size: u32) -> bool {
        if access == InvalidAccess::Exec
            && self.curr_run.is_some()
            && let Some(native_exit) = self.get_exit_at_pc()
        {
            self.record_exit(native_exit);
            return true;
        }
        if self.api_registry.overlaps_traps(address, size as u64) {
            let access_type = match access {
                InvalidAccess::Write => "write",
                InvalidAccess::Exec => "fetch",
                _ => "read",
            };
            self.raise_memory_fault(address, access_type);
            return true;
        }
        false
    }

    /// Raise the access violation of an access to unmapped memory.
    fn raise_memory_fault(&mut self, address: u64, access_type: &'static str) {
        let pc = if access_type == "fetch" { address } else { self.get_pc() };
        let exception =
            cpu_exceptions::memory_fault(pc, address, Some(access_type), ddk::STATUS_ACCESS_VIOLATION);
        self.record_cpu_exception(RaisedCpuException {
            access_type: Some(access_type),
            ..RaisedCpuException::new(exception, get_invalid_error_type(access_type))
        });
    }

    fn record_cpu_exception(&mut self, raised: RaisedCpuException) {
        self.record_exit(NativeExit::RaisedCpuException(raised));
    }

    /// Record the exception as a native exit and stop the engine. Then the run loop sends it to the guest handlers.
    pub(crate) fn raise_cpu_exception(&mut self, exception: CpuException, error_type: ErrorType) {
        self.record_cpu_exception(RaisedCpuException::new(exception, error_type));
    }

    pub(super) fn dispatch_cpu_exception(&mut self, raised: RaisedCpuException) -> Result<()> {
        let RaisedCpuException { exception, error_type, interrupt_num, access_type, guard_page } = raised;
        if let Some((page, perms)) = guard_page {
            self.mem_protect(page, PAGE_SIZE, perms)?;
        }
        self.set_pc(exception.pc);
        self.prev_pc = exception.pc;
        let faulting_address = access_type.and_then(|_| exception.params.get(1).copied());
        let error = CallbackError {
            access_type,
            pc: Some(exception.pc),
            interrupt_num,
            ..CallbackError::new(error_type, faulting_address.unwrap_or(exception.address))
        };
        if self.config.exceptions.dispatch && self.dispatch_seh(faulting_address, exception, &error)? {
            return Ok(());
        }
        guest_callbacks::fail(self, error)
    }

    pub(super) fn can_raise_api_fault(&self) -> bool {
        !self.is_kernel_mode && self.config.exceptions.dispatch
    }

    /// Raise an access violation in the caller of an API, because the handler of the API accessed a bad pointer.
    ///
    /// On Windows, the code of the API raises this access violation. Return `false` if the dispatch fails before it calls
    /// guest code.
    pub(super) fn raise_api_fault(
        &mut self,
        frame: &Shared<GuestCallbackFrame>,
        access_type: &'static str,
        address: u64,
    ) -> Result<bool> {
        let params =
            cpu_exceptions::memory_fault(0, address, Some(access_type), ddk::STATUS_ACCESS_VIOLATION).params;
        let result = guest_callbacks::start(self, frame, |mut co| {
            Box::pin(
                async move { seh::raise_in_caller(&mut co, ddk::STATUS_ACCESS_VIOLATION, 0, &params).await },
            )
        });
        match result {
            Err(EmuError::Callback(_)) => {
                self.get_running_run()?.borrow_mut().guest_callbacks.retain(|other| other != frame);
                Ok(false)
            }
            result => result.map(|()| true),
        }
    }

    /// Raise the exception for an access that page protections deny.
    fn raise_protection_fault(&mut self, address: u64, access_type: &'static str) {
        let page = address & !(PAGE_SIZE - 1);
        let pc = if access_type == "fetch" { address } else { self.get_pc() };
        let (code, error_type, guard_page) = match self.guard_pages.remove(&page) {
            Some(perms) => (
                cpu_exceptions::STATUS_GUARD_PAGE_VIOLATION,
                ErrorType::GuardPageViolation,
                Some((page, perms)),
            ),
            None => (ddk::STATUS_ACCESS_VIOLATION, get_protect_error_type(access_type), None),
        };
        let exception = cpu_exceptions::memory_fault(pc, address, Some(access_type), code);
        self.record_cpu_exception(RaisedCpuException {
            access_type: Some(access_type),
            guard_page,
            ..RaisedCpuException::new(exception, error_type)
        });
    }

    /// Handle an access to unmapped memory, or an access that the page protection denies.
    ///
    /// Return whether the engine can complete the access.
    fn hook_mem_unmapped(&mut self, access: InvalidAccess, address: u64, size: u32) -> Result<bool> {
        log::debug!("mem_unmapped: access={} addr=0x{address:x} size=0x{size:x}", access as u32);
        if access != InvalidAccess::Exec {
            self.prev_pc = self.get_pc();
        }
        if self.map_loader_data(access, address)? {
            return Ok(true);
        }
        let is_guarded = self.guard_pages.contains_key(&(address & !(PAGE_SIZE - 1)));
        let has_no_access = self.get_mem_region(address).is_some_and(|region| region.perms == PERM_MEM_NONE);
        match access {
            InvalidAccess::Exec => self.raise_memory_fault(address, "fetch"),
            InvalidAccess::Read => return self.complete_access(address, size, "read"),
            InvalidAccess::Write => return self.complete_access(address, size, "write"),
            InvalidAccess::PermExec if is_guarded || has_no_access => {
                self.raise_protection_fault(address, "fetch")
            }
            InvalidAccess::PermExec => return self.handle_prot_fetch(address),
            InvalidAccess::PermRead if !self.is_kernel_mode => self.raise_protection_fault(address, "read"),
            InvalidAccess::PermRead => {}
            InvalidAccess::PermWrite => return self.handle_prot_write(address, size, is_guarded),
        }
        Ok(false)
    }

    /// Complete an access to the reserved range, or raise the fault of an access to other unmapped memory.
    ///
    /// Map the reserved range for the access. An access past the end of the range faults at the first unmapped byte.
    fn complete_access(&mut self, address: u64, size: u32, access_type: &'static str) -> Result<bool> {
        if !(EMU_RESERVED..EMU_RESERVED_END).contains(&address) {
            self.raise_memory_fault(address, access_type);
            return Ok(false);
        }
        self.map_reserved_range()?;
        let first = guest_callbacks::get_first_unmapped(self, address, size as u64);
        if first != address {
            self.unmap_reserved_range()?;
            self.raise_memory_fault(first, access_type);
            return Ok(false);
        }
        self.reserved_access_pc = Some(self.get_pc());
        self.are_stops_stale = true;
        Ok(true)
    }

    fn map_reserved_range(&mut self) -> Result<()> {
        if self.is_reserved_range_unmapped {
            self.emu_eng
                .mem_map(EMU_RETURN_ADDR, EMU_RESERVE_SIZE, crate::common::PERM_MEM_RWX)
                .map_err(|error| EmuError::Cpu(error.to_string()))?;
        }
        self.is_reserved_range_unmapped = false;
        Ok(())
    }

    /// Unmap the reserved range, so that a return to the return hook or the exit hook faults.
    pub(super) fn unmap_reserved_range(&mut self) -> Result<()> {
        if self.reserved_access_pc.take().is_some() {
            self.are_stops_stale = true;
        }
        if !self.is_reserved_range_unmapped {
            self.mem_unmap(EMU_RETURN_ADDR, EMU_RESERVE_SIZE)?;
            self.is_reserved_range_unmapped = true;
        }
        Ok(())
    }

    fn handle_prot_write(&mut self, address: u64, size: u32, is_guarded: bool) -> Result<bool> {
        if !is_guarded && size <= 8 && self.unprotect_resource_write(address)? {
            return Ok(true);
        }
        if !self.is_kernel_mode && (is_guarded || self.config.exceptions.dispatch) {
            self.raise_protection_fault(address, "write");
            return Ok(false);
        }
        let error = self.get_error_info(ErrorType::InvalidProtectWrite, address, Some("write"), None, None);
        self.set_run_error(error);
        self.end_run_on_fault();
        Ok(true)
    }

    /// Make the resource pages of an image writable when the guest writes into its resource data.
    ///
    /// The unhandled exception filter of Windows does the same for an access violation in resource data.
    fn unprotect_resource_write(&mut self, address: u64) -> Result<bool> {
        let Some(module) = self.get_mod_from_addr(address) else { return Ok(false) };
        let (directory, image_end) = {
            let module = module.borrow();
            (module.image.resource_directory, module.base + module.image_size)
        };
        let Some((start, size)) = directory else { return Ok(false) };
        if address < start || address - start >= size {
            return Ok(false);
        }
        let base = start & !0xFFF;
        let end = ((start + size + 0xFFF) & !0xFFF).min(image_end);
        self.mem_protect(base, end - base, PERM_MEM_RW)?;
        Ok(true)
    }

    /// Handle a fetch from memory without execute permission.
    ///
    /// Without a debugger, the guest can run code in its own memory without execute permission. A fetch from a synthetic
    /// module or the trap range, or any fetch with a debugger, is a fault.
    fn handle_prot_fetch(&mut self, address: u64) -> Result<bool> {
        let is_synthetic = self.get_mod_from_addr(address).is_some_and(|module| Self::is_synthetic(&module));
        if !self.should_stop_on_faults && !is_synthetic && !self.api_registry.overlaps_traps(address, 1) {
            let page = address & !(PAGE_SIZE - 1);
            let is_guest_pe = self
                .get_mod_from_addr(address)
                .is_some_and(|module| module.borrow().image.source == ImageSource::GuestPe);
            if is_guest_pe {
                let Some(region) = self.get_mem_region(address) else { return Ok(false) };
                self.mem_protect(page, PAGE_SIZE, region.perms | PERM_MEM_EXEC)?;
            } else {
                self.emu_eng.allow_execution(page);
            }
            return Ok(true);
        }
        let error = self.get_error_info(ErrorType::InvalidProtectFetch, address, Some("fetch"), None, None);
        self.set_run_error(error);
        self.end_run_on_fault();
        Ok(false)
    }

    // Instructions

    /// Raise the exception of a `hlt`, which user mode cannot run. The pc is after the instruction.
    ///
    /// In kernel mode, the engine stops and the run ends.
    fn handle_halt(&mut self) {
        if self.is_kernel_mode || !self.config.exceptions.dispatch {
            self.stop_requested = true;
            return;
        }
        self.raise_privileged_instruction(self.get_pc().wrapping_sub(1));
    }

    fn raise_privileged_instruction(&mut self, pc: u64) {
        self.raise_cpu_exception(
            cpu_exceptions::privileged_instruction(pc),
            ErrorType::PrivilegedInstruction,
        );
    }

    fn dispatch_invalid_instruction(&mut self) -> Result<EngineResult> {
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::InvalidInstruction(_))) {
            if let Some(hook) = self.get_enabled_hook(id)
                && let HookKind::InvalidInstruction(callback) = &hook.kind
                && (callback.borrow_mut())(self)?
            {
                return Ok(EngineResult::Continue);
            }
        }
        let pc = self.get_pc();
        if self.config.exceptions.dispatch {
            let exception = cpu_exceptions::from_invalid_instruction(pc, &self.mem_read(pc, 1)?);
            let error_type = self.get_invalid_instruction_error(pc);
            self.raise_cpu_exception(exception, error_type);
            return Ok(EngineResult::Continue);
        }
        Ok(EngineResult::Fail(EmuError::InvalidInstruction))
    }

    /// Get the error type of the instruction at `pc`, which the engine cannot run.
    ///
    /// The engine does not run the instructions that AVX, AVX2, AVX-512 and FMA add in all forms. A valid VEX or EVEX
    /// instruction is an `unsupported_cpu_feature`, because a CPU with AVX runs it.
    pub(super) fn get_invalid_instruction_error(&mut self, pc: u64) -> ErrorType {
        let Ok(data) = self.mem_read(pc, DISASM_SIZE) else { return ErrorType::InvalidInstruction };
        let is_vex = self.disasm_eng.decode(&data, pc).is_some_and(|instruction| instruction.is_vex());
        if is_vex { ErrorType::UnsupportedCpuFeature } else { ErrorType::InvalidInstruction }
    }

    /// Run an `in`. The first hook gives the value. In user mode, `in` and `out` raise an exception without a hook.
    fn dispatch_in(&mut self, port: u32, size: u32) -> Result<()> {
        let pc = self.get_pc();
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Instruction(InstructionCallback::In(_))))
        {
            if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(pc, 1))
                && let HookKind::Instruction(InstructionCallback::In(callback)) = &hook.kind
            {
                let value = (callback.borrow_mut())(self, port, size)?;
                self.emu_eng.finish_in(value, size);
                return Ok(());
            }
        }
        if !self.raise_privileged_io(pc) {
            self.emu_eng.finish_in(0, size);
        }
        Ok(())
    }

    fn dispatch_out(&mut self, port: u32, size: u32, value: u32) -> Result<()> {
        let pc = self.get_pc();
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Instruction(InstructionCallback::Out(_))))
        {
            if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(pc, 1))
                && let HookKind::Instruction(InstructionCallback::Out(callback)) = &hook.kind
            {
                (callback.borrow_mut())(self, port, size, value)?;
            }
        }
        if !self.raise_privileged_io(pc) {
            self.emu_eng.finish_out(size);
        }
        Ok(())
    }

    fn raise_privileged_io(&mut self, pc: u64) -> bool {
        let is_privileged = !self.is_kernel_mode && self.config.exceptions.dispatch;
        if is_privileged {
            self.raise_privileged_instruction(pc);
        }
        is_privileged
    }

    fn dispatch_syscall(&mut self) -> Result<()> {
        let pc = self.get_pc();
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Instruction(_))) {
            if let Some(hook) = self.get_enabled_hook(id).filter(|hook| hook.covers(pc, 1))
                && let HookKind::Instruction(InstructionCallback::Syscall(callback)) = &hook.kind
            {
                (callback.borrow_mut())(self)?;
            }
        }
        if self.get_pc() == pc {
            self.emu_eng.skip_instruction();
        }
        Ok(())
    }

    fn dispatch_interrupt(&mut self, number: u32) -> Result<()> {
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::Interrupt(_))) {
            if let Some(hook) = self.get_enabled_hook(id)
                && let HookKind::Interrupt(callback) = &hook.kind
            {
                (callback.borrow_mut())(self, number)?;
            }
        }
        self.hook_interrupt(number)
    }

    /// Handle a software interrupt or a processor exception.
    fn hook_interrupt(&mut self, number: u32) -> Result<()> {
        let pc = self.get_pc();
        // An `int3` or `into` at the start of a region has nothing mapped before it.
        let code_bytes = self
            .mem_read(pc.wrapping_sub(2), 2)
            .or_else(|_| self.mem_read(pc.wrapping_sub(1), 1))
            .unwrap_or_default();
        if !self.is_kernel_mode
            && self.config.exceptions.dispatch
            && !cpu_exceptions::get_system_gates(self.arch).contains(&number)
        {
            let trap_flag = self.reg_read(arch::X86_REG_EFLAGS) & TRAP_FLAG != 0;
            let rax = self.get_return_val();
            match cpu_exceptions::from_interrupt(number, pc, &code_bytes, rax, trap_flag) {
                None => self.set_pc(cpu_exceptions::skip_debug_service(pc)),
                Some(exception) => self.record_cpu_exception(RaisedCpuException {
                    interrupt_num: Some(number),
                    ..RaisedCpuException::new(exception, ErrorType::UnhandledInterrupt)
                }),
            }
            return Ok(());
        }

        // int 0x29 is __fastfail (Windows 8 and later). __security_init_cookie raises FAST_FAIL_GS_COOKIE_INIT (6).
        // Return to its caller.
        if number == 0x29 && self.reg_read(arch::X86_REG_ECX) == 6 {
            let return_address = self.pop_stack()?;
            self.set_pc(return_address);
            return Ok(());
        }

        let pc = cpu_exceptions::get_interrupt_instruction(number, pc, &code_bytes);
        log::error!("0x{pc:x}: Unhandled interrupt: intnum=0x{number:x}");
        let mut error = self.get_error_info(ErrorType::UnhandledInterrupt, pc, None, None, Some(pc));
        error.interrupt_num = Some(number as u64);
        self.set_run_error(error);
        self.end_run_on_fault();
        Ok(())
    }

    // Guest exception handlers

    /// Log an exception at `pc` that is offered to a guest handler, and record it in the report.
    ///
    /// `pc` is `None` for an exception that an API raises when the emulator does not know the address of the call.
    pub(crate) fn record_exception(
        &mut self,
        code: u32,
        pc: Option<u64>,
        handler: u64,
        registers: indexmap::IndexMap<String, u64>,
        faulting_address: Option<u64>,
    ) -> Result<()> {
        let instruction = pc.and_then(|pc| self.get_disasm(pc, DISASM_SIZE).ok()).map(|(_, _, text)| text);
        let (pc_module, pc_offset) = pc.and_then(|pc| self.resolve_module_offset(pc)).unzip();
        let mut handler_text = format!("0x{handler:x}");
        if self.resolve_module_offset(handler).is_some() {
            handler_text += &format!(" ({})", self.format_module_offset(handler));
        }
        let text: Vec<String> = registers.iter().map(|(name, value)| format!("{name}=0x{value:x}")).collect();
        log::info!(
            "{}: Exception caught: code=0x{code:x} handler={handler_text} instr=\"{}\"\n  pc: {}\n  regs: {}",
            pc.map_or_else(|| "?".to_owned(), |pc| format!("0x{pc:x}")),
            instruction.as_deref().unwrap_or("None"),
            pc.map_or_else(|| "?".to_owned(), |pc| self.format_module_offset(pc)),
            text.join("  "),
        );
        let stack = self.get_stack_trace(16);
        self.record_event(|profiler, run, pos| {
            let mut pos = pos.clone();
            pos.pc = pc;
            let details = ExceptionDetails {
                instruction,
                exception_code: code as u64,
                handler_address: handler,
                registers,
                address: faulting_address,
                pc_module,
                pc_offset,
                stack: Some(stack),
            };
            profiler.record_exception_event(run, &pos, details);
        });
        Ok(())
    }

    /// Send `exception` to the guest handlers with SEH dispatch. Return `true` if a handler takes it.
    ///
    /// Return `false` if the same fault occurs too many times in a row, so that a handler that does not fix the fault
    /// cannot make an infinite loop.
    fn dispatch_seh(
        &mut self,
        faulting_address: Option<u64>,
        exception: CpuException,
        error: &CallbackError,
    ) -> Result<bool> {
        let pc = self.get_pc();
        if !self.seh_repeat.record((pc, faulting_address)) {
            return Ok(false);
        }
        seh::dispatch_fault(self, exception, Some(error.clone()))
    }

    /// Record that a guest exception handler continues execution at `pc`.
    ///
    /// If `pc` is not the address of the last fault, clear the repeat count. If it is, keep the count until the pc moves
    /// away.
    pub(crate) fn note_seh_resume(&mut self, pc: u64) {
        match self.seh_repeat.fault {
            Some((fault, _)) if fault == pc => self.seh_repeat.resume_pc = Some(pc),
            Some(_) => self.seh_repeat.reset(),
            None => {}
        }
    }
}

/// What the run loop does after it handled an exit of the engine.
pub(super) enum EngineResult {
    Continue,
    /// No hook handled the exit, so the run ends with this error.
    Fail(EmuError),
}
