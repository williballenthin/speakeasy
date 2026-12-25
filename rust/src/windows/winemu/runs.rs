//! The run queue, the run loop and the limits of a run.
use std::time::{Duration, Instant};

use crate::{
    common::PERM_MEM_NONE,
    engines::icicle_eng::EngineExit,
    errors::{EmuError, Result},
    gdb::GdbServer,
    memmgr::PAGE_SIZE,
    profiler::{MemAccess, Run},
    report::{ErrorInfo, ErrorType, RunType},
    shared::Shared,
    windows::{
        api_registry::ApiEntry,
        api_resolution::ApiImplementation,
        call_site::{GuestState, find_call_site},
        common::{EMU_RESERVED, EMU_RESERVED_END, GUEST_CALLBACK_RETURN_ADDR},
        cpu_exceptions::CpuException,
        guest_callbacks,
        loaders::LoadState,
        module_loader::{cancel_initializers, finish_initializer},
        objman::Thread,
        winemu::{WindowsEmulator, faults::EngineResult},
    },
    winenv::arch::{self, CALL_CONV_STDCALL},
};

/// The signal number that the GDB server reports for memory faults.
const GDB_SIGSEGV: u8 = 11;

/// The registers that a callee must preserve. The emulator restores them after the guest callbacks of an API.
const NONVOLATILE_X86: [arch::Register; 4] =
    [arch::X86_REG_EBX, arch::X86_REG_EBP, arch::X86_REG_ESI, arch::X86_REG_EDI];
const NONVOLATILE_AMD64: [arch::Register; 8] = [
    arch::AMD64_REG_RBX,
    arch::AMD64_REG_RBP,
    arch::AMD64_REG_RSI,
    arch::AMD64_REG_RDI,
    arch::AMD64_REG_R12,
    arch::AMD64_REG_R13,
    arch::AMD64_REG_R14,
    arch::AMD64_REG_R15,
];

/// How the client of the debugger continues the target.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ResumeAction {
    pub step: bool,
    pub detach: bool,
    pub kill: bool,
}

/// Why the target stopped, for the debugger.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopReason {
    pub signal: u8,
    pub kind: &'static str,
    pub address: Option<u64>,
}

impl StopReason {
    pub fn new(kind: &'static str) -> Self {
        Self { kind, ..Self::default() }
    }

    pub fn at(kind: &'static str, address: u64) -> Self {
        Self { address: Some(address), ..Self::new(kind) }
    }
}

impl Default for StopReason {
    fn default() -> Self {
        Self { signal: 5, kind: "", address: None }
    }
}

/// The time that all runs of one emulation can use.
#[derive(Clone, Debug, Default)]
pub struct ExecutionBudget {
    pub limit: f64,
    pub elapsed: f64,
    pub exhausted: bool,
}

impl ExecutionBudget {
    /// Add seconds to the elapsed time. Return `true` if the elapsed time is at or past the limit.
    pub fn add(&mut self, seconds: f64) -> bool {
        self.elapsed += seconds;
        if self.limit <= 0.0 || self.elapsed < self.limit {
            return false;
        }
        if !self.exhausted {
            log::error!("* Total execution time of {} sec(s) reached.", self.limit as i64);
        }
        self.exhausted = true;
        true
    }
}

/// The guest called an API. The run loop calls the handler of the API next.
///
/// The stack pointer, the return address and the code of the API are the values when the guest fetched the API trap. If a
/// debugger changes one of them, the emulator drops the exit, and the guest runs the code of the API again.
#[derive(Clone, Debug, PartialEq)]
pub struct SuspendedApiCall {
    entry: Shared<ApiEntry>,
    stack_pointer: u64,
    return_address: Option<Vec<u8>>,
    code: Option<Vec<u8>>,
}

/// A CPU exception that the run loop sends to the exception handlers of the guest.
#[derive(Clone, Debug, PartialEq)]
pub struct RaisedCpuException {
    pub exception: CpuException,
    /// The error of the run if no handler takes the exception.
    pub error_type: ErrorType,
    pub interrupt_num: Option<u32>,
    pub access_type: Option<&'static str>,
    /// A guard page and its permissions. The run loop restores the permissions of the page before dispatch.
    pub guard_page: Option<(u64, u32)>,
}

impl RaisedCpuException {
    pub fn new(exception: CpuException, error_type: ErrorType) -> Self {
        Self { exception, error_type, interrupt_num: None, access_type: None, guard_page: None }
    }
}

/// The reason why the engine stopped. If two events record an exit, the emulator keeps the first.
#[derive(Clone, Debug, PartialEq)]
pub enum NativeExit {
    SuspendedApiCall(SuspendedApiCall),
    /// The guest returned to the return hook or the exit hook. The run is complete.
    RunReturn,
    /// A guest callback returned to `GUEST_CALLBACK_RETURN_ADDR`. The API handler that called it continues.
    CallbackReturn,
    /// A fault, an API handler, a hook or the user ended the run. See `WindowsEmulator::end_run`.
    ///
    /// The run loop completes the run after the engine stops. If `stop_emulation` is set, the loop then ends the
    /// emulation and does not start the next run.
    RunEnd {
        stop_emulation: bool,
    },
    RaisedCpuException(RaisedCpuException),
}

/// A limit that ends a run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LimitKind {
    PerRunTimeLimit,
    TotalTimeLimit,
    InstructionLimit,
}

impl LimitKind {
    /// Get the kind of the debugger stop.
    fn as_str(self) -> &'static str {
        ErrorType::from(self).as_str()
    }
}

/// The last fault that the guest SEH handlers took, and how many times in a row it occurred.
///
/// A handler that does not fix a fault can make an infinite loop, so the emulator stops the dispatch after the same fault
/// occurs `MAX_REPEAT` times in a row.
#[derive(Clone, Debug, Default)]
pub(super) struct SehRepeat {
    /// The pc and the faulting address of the last fault.
    pub fault: Option<(u64, Option<u64>)>,
    count: u32,
    /// A guest handler continued at the pc of the fault. The count is cleared when the pc leaves it.
    pub resume_pc: Option<u64>,
}

impl SehRepeat {
    const MAX_REPEAT: u32 = 4;

    pub fn reset(&mut self) {
        *self = Self::default();
    }

    /// Count the fault. Return `false` if it occurred `MAX_REPEAT` times in a row.
    pub fn record(&mut self, fault: (u64, Option<u64>)) -> bool {
        self.resume_pc = None;
        if self.fault == Some(fault) {
            self.count += 1;
            return self.count < Self::MAX_REPEAT;
        }
        self.fault = Some(fault);
        self.count = 1;
        true
    }
}

/// The time and instruction limits of one call of the run loop, and the instruction count of the call.
struct RunLimits {
    started: Instant,
    /// The execution time of the run before the call started.
    spent: f64,
    /// The time limit of the run in seconds, or 0 for no limit.
    timeout: f64,
    deadline: Option<Instant>,
    deadline_kind: LimitKind,
    /// The instruction limit of the run, or 0 for no limit.
    budget: u64,
    /// The instructions that the run can still execute, if there is a limit.
    remaining: u64,
    /// The address of the last instruction that ran.
    last_executed: Option<u64>,
}

/// Get the time `seconds` after `start`. A time that `Instant` cannot hold is no limit.
fn get_deadline(start: Instant, seconds: f64) -> Option<Instant> {
    start.checked_add(Duration::try_from_secs_f64(seconds.max(0.0)).ok()?)
}

impl RunLimits {
    /// Get the limits that apply to `run` from now. The deadline is the nearer of the two time limits.
    fn from_run(run: &Run, timeout: f64, budget: u64, total_budget: Option<&ExecutionBudget>) -> Self {
        let started = Instant::now();
        let spent = run.execution_elapsed;
        let mut deadline = if timeout > 0.0 { get_deadline(started, timeout - spent) } else { None };
        let mut deadline_kind = LimitKind::PerRunTimeLimit;
        if let Some(total) = total_budget.filter(|total| total.limit > 0.0)
            && let Some(total_deadline) = get_deadline(started, total.limit - total.elapsed)
            && deadline.is_none_or(|deadline| total_deadline < deadline)
        {
            deadline = Some(total_deadline);
            deadline_kind = LimitKind::TotalTimeLimit;
        }
        let remaining = budget.saturating_sub(run.budget_instructions);
        Self { started, spent, timeout, deadline, deadline_kind, budget, remaining, last_executed: None }
    }

    fn is_deadline_reached(&self) -> bool {
        self.deadline.is_some_and(|deadline| Instant::now() >= deadline)
    }

    /// Get the kind of the limit that the run reached, or `None` if it reached no limit.
    fn get_reached_limit(&self) -> Option<LimitKind> {
        if self.is_deadline_reached() {
            return Some(self.deadline_kind);
        }
        (self.budget > 0 && self.remaining == 0).then_some(LimitKind::InstructionLimit)
    }

    /// Get whether the run reached the total execution time of all runs.
    fn is_total_time_reached(&self) -> bool {
        self.deadline_kind == LimitKind::TotalTimeLimit && self.is_deadline_reached()
    }

    fn get_native_timeout(&self) -> Option<Duration> {
        self.deadline.map(|deadline| deadline.saturating_duration_since(Instant::now()))
    }

    /// Get the instruction count for the next start of the engine, or 0 for no limit.
    fn get_native_count(&self) -> u64 {
        if self.budget > 0 { self.remaining } else { 0 }
    }
}

impl WindowsEmulator {
    /// Apply one `limits.total_time` limit to all emulation in `body`.
    ///
    /// A nested call uses the limit of the outer call.
    pub fn with_execution_budget<T>(&mut self, body: impl FnOnce(&mut Self) -> T) -> T {
        if self.execution_budget.is_some() {
            return body(self);
        }
        let limit = self.config.limits.total_time;
        self.execution_budget = Some(ExecutionBudget { limit, ..Default::default() });
        let result = body(self);
        self.execution_budget = None;
        result
    }

    /// Add seconds to the total execution time. Return whether it reached its limit.
    pub(crate) fn add_execution_time(&mut self, seconds: f64) -> bool {
        self.execution_budget.as_mut().is_some_and(|budget| budget.add(seconds))
    }

    pub(crate) fn is_execution_budget_exhausted(&self) -> bool {
        self.execution_budget.as_ref().is_some_and(|budget| budget.exhausted)
    }

    // The end of a run

    /// Get whether a fault, an API handler, a hook or the user ended the current run with `end_run`.
    pub fn is_end_requested(&self) -> bool {
        matches!(self.native_exit, Some(NativeExit::RunEnd { .. }))
    }

    /// Get whether the current run ended: `end_run` was called, or the run loop completed the run.
    pub fn is_run_complete(&self) -> bool {
        self.run_completed || self.is_end_requested()
    }

    /// End the current run, with `error` as its error. API handlers and hooks use this to end a run.
    ///
    /// The run loop completes the run after the handler or the hook returns and the engine stops. Then it starts the next
    /// run, or, if `stop_emulation` is set, it ends the emulation. If the run already ended, keep its error.
    pub fn end_run(&mut self, error: Option<ErrorInfo>, stop_emulation: bool) {
        if self.is_end_requested() {
            if stop_emulation {
                self.native_exit = Some(NativeExit::RunEnd { stop_emulation });
            }
            return;
        }
        if let Some(error) = error {
            self.set_run_error(error);
        }
        // An end replaces other native exits, such as a CPU exception that a hook raised before.
        self.native_exit = Some(NativeExit::RunEnd { stop_emulation });
        self.stop_requested = true;
    }

    /// End the current run and the emulation. The runs in the queue do not run.
    pub fn stop(&mut self) {
        self.cancel_execution_runs(None);
        self.end_run(None, true);
        self.profiler.stop_run_clock();
    }

    /// Find the instruction that took the guest to the API at `entry`.
    fn find_call_site(&mut self, entry: u64) -> Result<Option<u64>> {
        let sp = self.get_stack_ptr();
        let Ok(return_address) = self.read_ptr(sp) else { return Ok(None) };
        let Some(mut decoder) = self.call_site_decoder.take() else { return Ok(None) };
        let site = find_call_site(&mut decoder, self, return_address, entry);
        self.call_site_decoder = Some(decoder);
        site
    }

    /// Ask the engine to stop after the current instruction.
    pub(crate) fn stop_engine(&mut self) {
        self.stop_requested = true;
    }

    /// End the current run after a handled memory fault.
    ///
    /// With a debugger attached, stop the engine at the fault, and end the run after the debugger resumes. A fault at a pc
    /// in the reserved range, such as the return hook, is not a fault of the guest, so it does not stop the debugger.
    pub fn end_run_on_fault(&mut self) {
        let pc = self.get_pc();
        let is_reserved = (EMU_RESERVED..EMU_RESERVED_END).contains(&pc);
        if !self.should_stop_on_faults || is_reserved {
            self.has_unreported_fault = !is_reserved;
            self.end_run(None, false);
            return;
        }
        self.pending_fault_stop = Some(StopReason { signal: GDB_SIGSEGV, ..StopReason::at("exception", pc) });
        self.stop_requested = true;
    }

    /// Save `error` as the error of the current run, if a run is active.
    pub(super) fn set_run_error(&mut self, error: ErrorInfo) {
        if let Some(run) = &self.curr_run {
            run.borrow_mut().error = Some(error);
        }
    }

    // The run queue

    /// Add a run to the run queue.
    pub fn add_run(&mut self, run: Shared<Run>) {
        self.run_queue.push(run);
    }

    /// Record the result of the current run. Only the run loop calls this. Then it calls `start_next_run`.
    ///
    /// If `stop` ended the run, also end the emulation.
    fn complete_run(&mut self) -> Result<()> {
        let run = self.curr_run.clone();
        let stop_emulation = matches!(self.native_exit, Some(NativeExit::RunEnd { stop_emulation: true }));
        self.native_exit = None;
        self.run_completed = true;
        self.end_dyn_code_watches();
        if self.is_kernel_mode {
            self.on_kernel_run_complete()?;
        } else {
            self.on_win32_run_complete()?;
        }
        if let Some(run) = run {
            self.finish_run_initializers(&run)?;
        }
        if stop_emulation {
            // The end of a run can add runs, for example the routines of a driver after DriverEntry.
            self.cancel_execution_runs(None);
            self.on_emu_complete()?;
        }
        Ok(())
    }

    /// Prepare the next run from the queue. Only the run loop calls this, after `complete_run`.
    ///
    /// Return whether there is a next run. If the queue is empty or the emulation is complete, complete the emulation.
    fn start_next_run(&mut self) -> Result<bool> {
        if self.is_emu_complete || self.run_queue.is_empty() {
            self.on_emu_complete()?;
            return Ok(false);
        }
        let run = self.run_queue.remove(0);
        self.has_unreported_fault = false;
        self.clear_stack()?;
        self.prepare_run_context(run)?;
        Ok(true)
    }

    /// Reset the registers, and write zeros to the stack.
    fn clear_stack(&mut self) -> Result<()> {
        self.reset_stack(self.stack_base);
        self.reset_cpu_context();
        let Some(map) = self.get_address_map(self.stack_base.wrapping_sub(1)) else {
            crate::bail!(Windows, "the stack is not mapped");
        };
        let (base, size) = {
            let map = map.borrow();
            (map.base, map.size)
        };
        let has_data = |page: &(u64, &[u8])| page.1.iter().any(|byte| *byte != 0);
        // The write of a range that is not mapped gives the error.
        let parts = self.emu_eng.written_pages(base, size).map_or_else(
            || vec![(base, size as usize)],
            |pages| pages.filter(has_data).map(|(address, data)| (address, data.len())).collect(),
        );
        parts.into_iter().try_for_each(|(address, size)| self.mem_write(address, &vec![0; size]))
    }

    /// Add a run for each DllMain and TLS callback of the DLLs that the process loaded at start.
    ///
    /// Put these runs before the first run in the queue.
    fn queue_startup_initializers(&mut self) {
        if self.is_kernel_mode || self.run_queue.is_empty() {
            return;
        }
        let thread = self.run_queue[0].borrow().thread.clone().or_else(|| self.curr_thread.clone());
        let mut queued = Vec::new();
        for routine in self.collect_initializers() {
            let kind = if routine.is_entry_point {
                RunType::DependencyDllEntry
            } else {
                RunType::DependencyTlsCallback
            };
            let run = Run {
                r#type: Some(kind),
                name: Some(routine.module.borrow().name.clone()),
                start_addr: Some(routine.address),
                args: routine.args().to_vec(),
                thread: thread.clone(),
                process_context: self.curr_process.clone(),
                guest_initialization: Some(routine.clone()),
                ..Run::new()
            };
            queued.push(Shared::new(run));
        }
        self.run_queue.splice(..0, queued);
    }

    /// Undo the loads that the run did not complete.
    ///
    /// If the run is a startup initializer and it failed, set the state of its module to `InitError`, and remove the other
    /// startup initializers of the module from the queue.
    fn finish_run_initializers(&mut self, run: &Shared<Run>) -> Result<()> {
        let frames = std::mem::take(&mut run.borrow_mut().guest_callbacks);
        for frame in &frames {
            self.rollback_guest_load(frame)?;
        }
        guest_callbacks::abandon(self, frames);
        let (routine, is_faulted) = {
            let run = run.borrow();
            (run.guest_initialization.clone(), run.error.is_some())
        };
        let Some(routine) = routine else { return Ok(()) };
        if finish_initializer(&routine, self.get_return_val(), is_faulted) {
            return Ok(());
        }
        let pc = self.get_pc();
        let mut run = run.borrow_mut();
        let error = run.error.get_or_insert_with(|| ErrorInfo {
            pc: Some(pc),
            ..ErrorInfo::new(ErrorType::DllInitializationFailed)
        });
        log::warn!(
            "guest initializer failed for {} in process {}: {}",
            routine.module.borrow().name,
            routine.pid,
            error.r#type.as_str()
        );
        // Keep the module mapped, because bound import slots can point into it.
        routine.module.borrow_mut().load_states.insert(routine.pid, LoadState::InitError);
        self.run_queue.retain(|queued| {
            !matches!(&queued.borrow().guest_initialization,
                Some(pending) if pending.module == routine.module && pending.pid == routine.pid)
        });
        Ok(())
    }

    /// Add a run that starts at `address`. If the queue is empty, start the emulation.
    pub fn call(&mut self, address: u64, args: &[u64]) -> Result<()> {
        self.clear_stack()?;
        let run =
            Run { r#type: Some(RunType::Call), start_addr: Some(address), args: args.to_vec(), ..Run::new() };
        let is_first = self.run_queue.is_empty();
        self.add_run(Shared::new(run));
        if is_first { self.start() } else { Ok(()) }
    }

    /// Set the registers, the stack, the process and the thread for `run`. Do not start the engine.
    fn prepare_run_context(&mut self, run: Shared<Run>) -> Result<()> {
        if self.is_kernel_mode {
            // A run that ended while it held a spin lock does not change the IRQL of the next run.
            self.kernel.irql = crate::winenv::defs::nt::ddk::PASSIVE_LEVEL;
        }
        log::info!("* exec: {}", run.borrow().get_label());
        self.curr_run = Some(run.clone());
        self.run_completed = false;
        self.seh_repeat.reset();
        let (start, args, registers) = {
            let run = run.borrow();
            let Some(start) = run.start_addr else { crate::bail!(Windows, "the run has no start address") };
            (start, run.args.clone(), run.registers.clone())
        };
        self.curr_mod = self.get_module_from_addr(start);
        self.profiler.add_run(run.clone());
        self.runs.push(run.clone());

        let mut sp = self.get_stack_ptr();
        if self.ptr_size == 8 {
            // Win64 callees expect RSP + 8 to be 16-byte aligned at entry
            sp &= !0xF;
            if args.len().saturating_sub(4) % 2 == 1 {
                sp -= 8;
            }
        }
        let return_address = self.get_run_return_address(&run)?;
        self.set_func_args(sp, return_address, &args, CALL_CONV_STDCALL, true)?;
        for (register, value) in registers {
            self.reg_write(register, value);
        }
        let sp = self.get_stack_ptr();
        if let Some(map) = self.get_address_map(sp) {
            let map = map.borrow();
            run.borrow_mut().stack =
                Some(MemAccess { base: Some(map.base), size: map.size, ..Default::default() });
        }

        let (process, thread) = {
            let run = run.borrow();
            (run.process_context.clone(), run.thread.clone())
        };
        if let Some(process) = process {
            if self.curr_process.as_ref() != Some(&process) {
                self.alloc_peb(&process)?;
            }
            self.set_current_process(&process);
        }
        if let Some(thread) = thread {
            self.set_current_thread(&thread);
        } else if self.is_kernel_mode {
            self.curr_thread = None;
        } else {
            let thread = Shared::new(Thread::new(self, self.stack_base, 0)?);
            self.om.add_object(thread.clone().into());
            if let Some(process) = &self.curr_process {
                thread.borrow_mut().process = Some(process.clone());
                process.borrow_mut().threads.push(thread.clone());
            }
            run.borrow_mut().thread = Some(thread.clone());
            self.set_current_thread(&thread);
        }

        if !self.is_kernel_mode
            && let Some(thread) = self.get_current_thread()
        {
            thread.borrow_mut().exit_code = None;
            if let Some(process) = self.get_current_process() {
                let peb = process.borrow().peb.address;
                self.init_teb(&thread, peb)?;
            }
            self.init_tls(&thread)?;
        }

        if (EMU_RESERVED..=EMU_RESERVED_END).contains(&start) {
            // A run that starts in the reserved range must fault at its first fetch.
            self.unmap_reserved_range()?;
        }
        self.set_pc(start);
        Ok(())
    }

    /// Remove the runs in the queue, the suspended runs and the run `prepared`.
    ///
    /// Clear the `Initializing` state of the DllMain and TLS callbacks of these runs.
    pub(crate) fn cancel_execution_runs(&mut self, prepared: Option<Shared<Run>>) {
        let canceled = self.run_queue.drain(..).chain(self.suspended_runs.drain(..)).chain(prepared);
        for run in canceled {
            cancel_initializers(&run.borrow().guest_initialization);
        }
    }

    // The run loop

    /// Run the current run from `address` until it ends, it reaches a limit, or the debugger stops.
    ///
    /// The engine runs guest code until an event records a native exit. Then the loop handles the exit, for example it
    /// calls the handler of an API, and starts the engine again. A `count` of 0 sets no limit.
    fn execute_current_run(
        &mut self,
        address: u64,
        timeout: f64,
        count: u64,
        debugger: Option<&GdbServer>,
    ) -> Result<()> {
        let address = self.drop_stale_exit(address);
        let run = self.get_running_run()?;
        let is_stepping = debugger.is_some() && count == 1;
        let budget = if debugger.is_some() { self.config.limits.instructions } else { count };
        let mut limits = RunLimits::from_run(&run.borrow(), timeout, budget, self.execution_budget.as_ref());
        let result = self.execute_until_stop(address, &run, &mut limits, debugger, is_stepping);
        self.finish_current_run_execution(&run, &limits, debugger);
        result
    }

    fn execute_until_stop(
        &mut self,
        mut address: u64,
        run: &Shared<Run>,
        limits: &mut RunLimits,
        debugger: Option<&GdbServer>,
        is_stepping: bool,
    ) -> Result<()> {
        let has_pending_stop = || debugger.is_some_and(GdbServer::has_pending_stop);
        while !self.is_emu_complete && !self.run_completed {
            if self.exit_event.is_set() {
                return Ok(());
            }
            if self.native_exit.is_none() {
                if let Some(reached) = limits.get_reached_limit() {
                    return self.stop_at_limit(reached, run, limits, debugger);
                }
                self.start_engine(address, run, limits, debugger, is_stepping)?;
                if self.native_exit.is_none() && self.pending_fault_stop.is_some() {
                    return Ok(());
                }
                if self.native_exit.is_none() {
                    self.native_exit = self.get_exit_at_pc();
                }
                if !matches!(self.native_exit, Some(NativeExit::RaisedCpuException(_))) {
                    if has_pending_stop() {
                        return Ok(());
                    }
                    if self.native_exit.is_none() {
                        return self.stop_without_exit(run, limits, debugger);
                    }
                    continue;
                }
            }
            if !self.handle_exit(run, limits, debugger)? {
                return Ok(());
            }
            address = self.get_pc();
            // A step ends the run if the exception that it raised ended the run.
            let is_step_done = debugger.is_some() && is_stepping && self.native_exit.is_none();
            if self.pending_fault_stop.is_some() || has_pending_stop() || is_step_done {
                return Ok(());
            }
        }
        Ok(())
    }

    /// Run guest code in the engine from `address` until an event stops it.
    fn start_engine(
        &mut self,
        address: u64,
        run: &Shared<Run>,
        limits: &mut RunLimits,
        debugger: Option<&GdbServer>,
        is_stepping: bool,
    ) -> Result<()> {
        // An instruction of an earlier start did not jump to the code of this start.
        self.prev_pc = 0;
        self.stop_requested = false;
        self.exit_event.clear_engine_stop();
        // The other thread of the debugger can request a stop before the start of the engine.
        let has_immediate_stop = || debugger.is_some_and(GdbServer::has_immediate_stop);
        if has_immediate_stop() {
            return Ok(());
        }
        self.update_engine_stops();
        self.counted_instructions = self.emu_eng.instruction_count();
        let count = if is_stepping { 1 } else { limits.get_native_count() };
        let mut exit = self.emu_eng.start(address, limits.get_native_timeout(), count);
        loop {
            // A stop before a memory access is in the middle of an instruction, which counts already.
            let last = match exit {
                EngineExit::Access { .. } => Some(self.get_pc()),
                _ => self.emu_eng.last_instruction(),
            };
            self.count_executed_instructions(run, limits, last);
            if debugger.is_some_and(|debugger| debugger.stop_at_engine_exit(self, &exit)) {
                return Ok(());
            }
            match exit {
                EngineExit::Count | EngineExit::Timeout | EngineExit::ExitEvent => return Ok(()),
                exit => {
                    let ends_emulation =
                        matches!(exit, EngineExit::InvalidMemory { .. } | EngineExit::WatchedBlock { .. });
                    match self.handle_engine_exit(exit) {
                        Ok(EngineResult::Continue) => {}
                        Ok(EngineResult::Fail(error)) => return Err(error),
                        Err(error) if ends_emulation => self.end_run_on_hook_error(&error),
                        Err(error) => return Err(error),
                    }
                }
            }
            if self.stop_requested
                || self.native_exit.is_some()
                || self.pending_fault_stop.is_some()
                || has_immediate_stop()
            {
                let last = self.emu_eng.last_instruction();
                self.count_executed_instructions(run, limits, last);
                return Ok(());
            }
            self.update_engine_stops();
            exit = self.emu_eng.resume();
        }
    }

    /// Add the instructions since the last exit of the engine to the run and its limits. `last` is the address of the last
    /// of them.
    fn count_executed_instructions(&mut self, run: &Shared<Run>, limits: &mut RunLimits, last: Option<u64>) {
        let count = self.emu_eng.instruction_count();
        let executed = count - std::mem::replace(&mut self.counted_instructions, count);
        if executed > 0 {
            limits.last_executed = last;
            let mut run = run.borrow_mut();
            if limits.budget > 0 {
                limits.remaining = limits.remaining.saturating_sub(executed);
                run.budget_instructions += executed;
            }
            if self.counts_instructions() {
                run.instr_cnt += executed;
            }
            // A guest exception handler continued at the fault address. Clear the repeat count of the fault when the pc
            // leaves that address.
            if let Some(resume_pc) = self.seh_repeat.resume_pc
                && (executed > 1 || last != Some(resume_pc))
            {
                self.seh_repeat.reset();
            }
        }
        if self.is_tracing() {
            self.has_new_traces = true;
            if self.config.memory.accesses && executed > 0 {
                self.prev_pc = last.unwrap_or(0);
            }
        }
    }

    /// Record `native_exit` and stop the engine. If an exit is already recorded, keep that exit.
    pub(super) fn record_exit(&mut self, native_exit: NativeExit) {
        self.native_exit.get_or_insert(native_exit);
        self.stop_requested = true;
    }

    /// Get the exit at the address where the engine stopped.
    ///
    /// The exit is the call of an API, the return of a guest callback, or the return of the run.
    pub(super) fn get_exit_at_pc(&mut self) -> Option<NativeExit> {
        let pc = self.get_pc();
        if let Some(entry) = self.api_registry.get_trap_entry(pc) {
            return Some(NativeExit::SuspendedApiCall(self.get_suspended_api_call(&entry)));
        }
        if pc == GUEST_CALLBACK_RETURN_ADDR
            && self.curr_run.as_ref().is_some_and(|run| !run.borrow().guest_callbacks.is_empty())
        {
            return Some(NativeExit::CallbackReturn);
        }
        (pc == self.return_hook || pc == self.exit_hook).then_some(NativeExit::RunReturn)
    }

    pub(super) fn get_suspended_api_call(&mut self, entry: &Shared<ApiEntry>) -> SuspendedApiCall {
        let stack_pointer = self.get_stack_ptr();
        let address = entry.borrow().address;
        SuspendedApiCall {
            entry: entry.clone(),
            stack_pointer,
            return_address: self.mem_read(stack_pointer, self.ptr_size).ok(),
            code: self.mem_read(address, 16).ok(),
        }
    }

    /// Add the time of the call to `run` and to the total execution time.
    ///
    /// End the run if the exit event stopped it, and cancel all runs if the total time ran out.
    fn finish_current_run_execution(
        &mut self,
        run: &Shared<Run>,
        limits: &RunLimits,
        debugger: Option<&GdbServer>,
    ) {
        self.record_traces();
        let elapsed = limits.started.elapsed().as_secs_f64();
        run.borrow_mut().execution_elapsed = limits.spent + elapsed;
        if self.exit_event.is_set() && debugger.is_none() && !self.is_run_complete() {
            if run.borrow().error.is_none() {
                let error = self.get_limit_error_info(ErrorType::PerRunTimeLimit);
                run.borrow_mut().error = Some(error);
            }
            self.cancel_execution_runs(None);
        }
        if self.add_execution_time(elapsed) {
            self.cancel_execution_runs(None);
            if !self.is_run_complete() && run.borrow().error.is_none() {
                let error = self.get_limit_error_info(ErrorType::TotalTimeLimit);
                run.borrow_mut().error = Some(error);
            }
            if let Some(debugger) = debugger {
                debugger.request_stop(StopReason::at(LimitKind::TotalTimeLimit.as_str(), self.get_pc()));
            }
        }
    }

    /// Handle the native exit.
    ///
    /// Return `false` if the run loop must return, because the debugger stops, a limit is reached, or the run ended.
    fn handle_exit(
        &mut self,
        run: &Shared<Run>,
        limits: &mut RunLimits,
        debugger: Option<&GdbServer>,
    ) -> Result<bool> {
        let has_pending_stop = debugger.is_some_and(GdbServer::has_pending_stop);
        match self.native_exit.clone() {
            Some(NativeExit::RaisedCpuException(raised)) => {
                self.native_exit = None;
                self.dispatch_cpu_exception(raised)?;
                return Ok(true);
            }
            Some(NativeExit::SuspendedApiCall(call)) => {
                if let Some(reached) = limits.get_reached_limit() {
                    self.stop_at_limit(reached, run, limits, debugger)?;
                    return Ok(false);
                }
                if has_pending_stop {
                    return Ok(false);
                }
                return self.dispatch_api_entry(&call.entry, run, limits, debugger);
            }
            _ => {}
        }
        if has_pending_stop {
            return Ok(false);
        }
        if limits.is_total_time_reached() {
            self.stop_at_limit(LimitKind::TotalTimeLimit, run, limits, debugger)?;
            return Ok(false);
        }
        match self.native_exit {
            Some(NativeExit::RunReturn | NativeExit::RunEnd { .. }) => {
                self.complete_run()?;
                Ok(false)
            }
            _ => {
                self.native_exit = None;
                self.continue_guest_callback()?;
                Ok(true)
            }
        }
    }

    /// Call the handler of the API that the guest called, and complete the run if the handler ended it.
    ///
    /// Return `false` if the call of the run loop must return, because the debugger stops at an API with no
    /// implementation, a fault stops the debugger, or the total execution time ran out.
    fn dispatch_api_entry(
        &mut self,
        entry: &Shared<ApiEntry>,
        run: &Shared<Run>,
        limits: &mut RunLimits,
        debugger: Option<&GdbServer>,
    ) -> Result<bool> {
        let (dll, name, address) = {
            let entry = entry.borrow();
            (entry.dll(), entry.name(), entry.address)
        };
        // With a debugger, an API without an implementation stops the debugger at the API, and the run continues.
        if let Some(debugger) = debugger
            && matches!(self.resolve_api_implementation(&dll, &name)?, ApiImplementation::Unsupported)
        {
            self.set_pc(address);
            debugger.request_stop(StopReason::at("unsupported_api", address));
            return Ok(false);
        }
        if debugger.is_some_and(|debugger| debugger.stop_at_api(address)) {
            self.set_pc(address);
            return Ok(false);
        }
        self.native_exit = None;
        self.stop_requested = false;
        let exact = self.api_call_site.take().filter(|(entry, _)| *entry == address).map(|(_, site)| site);
        self.prev_pc = match exact {
            Some(site) => site,
            None => self.find_call_site(address)?.unwrap_or(0),
        };
        self.record_dyn_code_api_entry(address);
        self.dispatch_api_call(&dll, &name)?;
        if self.pending_fault_stop.is_some() {
            return Ok(false);
        }
        if self.is_end_requested() {
            if limits.is_total_time_reached() {
                self.stop_at_limit(LimitKind::TotalTimeLimit, run, limits, debugger)?;
                return Ok(false);
            }
            self.complete_run()?;
        }
        Ok(true)
    }

    /// Stop `run` after the engine stopped with no native exit.
    ///
    /// If a limit is reached, stop at the limit. Otherwise, end the run with an `engine_stopped` error, if the run is not
    /// complete and no debugger is attached.
    fn stop_without_exit(
        &mut self,
        run: &Shared<Run>,
        limits: &mut RunLimits,
        debugger: Option<&GdbServer>,
    ) -> Result<()> {
        if self.exit_event.is_set() {
            return Ok(());
        }
        if let Some(reached) = limits.get_reached_limit() {
            return self.stop_at_limit(reached, run, limits, debugger);
        }
        if debugger.is_none() && !self.is_run_complete() {
            let pc = self.get_pc();
            log::error!("0x{pc:x}: Emulation engine stopped");
            let error = self.get_error_info(ErrorType::EngineStopped, pc, None, None, None);
            run.borrow_mut().error = Some(error);
            self.complete_run()?;
        }
        Ok(())
    }

    /// Stop `run` at the limit of the given kind.
    ///
    /// Without a debugger, the limit becomes the error of the run and the run ends. With a debugger, the debugger stops.
    fn stop_at_limit(
        &mut self,
        kind: LimitKind,
        run: &Shared<Run>,
        limits: &RunLimits,
        debugger: Option<&GdbServer>,
    ) -> Result<()> {
        if let Some(NativeExit::SuspendedApiCall(call)) = &self.native_exit {
            let address = call.entry.borrow().address;
            self.set_pc(address);
        }
        match kind {
            // Each debugger resume of a timed out run stops at once; log only the first stop.
            LimitKind::PerRunTimeLimit if limits.spent < limits.timeout => {
                log::error!("* Timeout of {} sec(s) reached.", limits.timeout as i64);
            }
            LimitKind::PerRunTimeLimit => {}
            LimitKind::TotalTimeLimit => {
                if let Some(budget) = &mut self.execution_budget {
                    log::error!("* Total execution time of {} sec(s) reached.", budget.limit as i64);
                    budget.exhausted = true;
                }
                self.cancel_execution_runs(None);
                // If the run already has an error, such as a fault, keep that error.
                if !self.run_completed && run.borrow().error.is_none() {
                    let error = self.get_limit_error_info(kind.into());
                    run.borrow_mut().error = Some(error);
                }
            }
            LimitKind::InstructionLimit => log::error!("* Instruction limit of {} reached.", limits.budget),
        }
        if let Some(debugger) = debugger {
            debugger.request_stop(StopReason::at(kind.as_str(), self.get_pc()));
        } else if !self.run_completed {
            if run.borrow().error.is_none() {
                let mut error = self.get_limit_error_info(kind.into());
                error.limit = (kind == LimitKind::InstructionLimit).then_some(limits.budget);
                run.borrow_mut().error = Some(error);
            }
            self.complete_run()?;
        }
        Ok(())
    }

    /// Drop the native exit that a debugger made stale while the target was stopped.
    ///
    /// Return the address where execution continues.
    fn drop_stale_exit(&mut self, address: u64) -> u64 {
        match self.native_exit.clone() {
            Some(NativeExit::SuspendedApiCall(call)) => {
                let (entry_address, trap) = {
                    let entry = call.entry.borrow();
                    (entry.address, entry.trap)
                };
                if address != entry_address && Some(address) != trap {
                    // The debugger changed the pc, so the guest does not call the API.
                    self.native_exit = None;
                } else if self.get_suspended_api_call(&call.entry) != call {
                    // The debugger changed the stack or the code of the API. Run the code of the API again, so that the
                    // changes take effect.
                    self.native_exit = None;
                    self.set_pc(entry_address);
                    return entry_address;
                }
            }
            Some(NativeExit::RunReturn | NativeExit::CallbackReturn | NativeExit::RunEnd { .. })
                if ![GUEST_CALLBACK_RETURN_ADDR, self.return_hook, self.exit_hook].contains(&address) =>
            {
                self.native_exit = None;
            }
            _ => {}
        }
        address
    }

    /// Continue the current run at `address`, without the GDB server. A `count` of 0 sets no limit.
    ///
    /// The current run continues also if it ended before. With the GDB server, use `start`.
    pub fn resume(&mut self, address: u64, count: u64) -> Result<()> {
        self.curr_run.get_or_insert_with(|| Shared::new(Run::new()));
        self.is_emu_complete = false;
        self.run_completed = false;
        if self.is_end_requested() {
            self.native_exit = None;
        }
        let timeout = if self.gdb_port.is_some() { 0.0 } else { self.config.limits.per_run_time };
        self.execute_current_run(address, timeout, count, None)
    }

    /// Add the runs of the startup initializers, then run all runs in the queue.
    pub fn start(&mut self) -> Result<()> {
        self.with_execution_budget(Self::start_runs)
    }

    fn start_runs(&mut self) -> Result<()> {
        if self.is_execution_budget_exhausted() {
            self.cancel_execution_runs(None);
            return Ok(());
        }
        self.queue_startup_initializers();
        if self.run_queue.is_empty() {
            return Ok(());
        }
        let run = self.run_queue.remove(0);

        // An exit that a stop() before the emulation recorded does not end the first run.
        self.native_exit = None;
        self.is_emu_complete = false;
        self.log_trace_hooks();
        self.unmap_reserved_range()?;

        // Prepare the first run before the GDB server starts, so that the first stop shows the registers of the run.
        self.prepare_run_context(run)?;

        let is_completed = if let Some(port) = self.gdb_port {
            let Some(host) = self.gdb_host.clone() else {
                crate::bail!(Windows, "A GDB bind host is required when gdb_port is set");
            };
            let debugger = GdbServer::start(self, port, &host)?;
            self.should_stop_on_faults = true;
            let action = debugger.command_loop(self, None);
            let is_completed = if action.kill {
                Ok(true)
            } else if action.detach {
                debugger.close(self);
                self.execute_runs(None, action)
            } else {
                self.execute_runs(Some(&debugger), action)
            };
            debugger.close(self);
            is_completed?
        } else {
            self.execute_runs(None, ResumeAction::default())?
        };
        if is_completed { self.on_emu_complete() } else { Ok(()) }
    }

    /// Run the current run and the runs in the queue, with or without a GDB session.
    ///
    /// Return `false` if the exit event stopped the emulation.
    fn execute_runs(&mut self, debugger: Option<&GdbServer>, action: ResumeAction) -> Result<bool> {
        let mut debugger = debugger;
        let mut action = action;
        let mut detached_resume_addr = None;
        let mut terminal_signal = 0;
        self.should_stop_on_faults &= debugger.is_some();
        self.pending_fault_stop = None;
        self.profiler.start_clock();

        loop {
            let Some(run) = self.curr_run.clone() else { break };
            let step = self.execute_run_step(
                &run,
                &mut debugger,
                &mut action,
                &mut detached_resume_addr,
                &mut terminal_signal,
            );
            let error = match step {
                Ok(StepResult::Continue) => continue,
                Ok(StepResult::Break) => break,
                Ok(StepResult::Return) => return Ok(true),
                Err(error) => error,
            };

            if self.exit_event.is_set() {
                return Ok(false);
            }
            let pc = self.get_pc();
            log::debug!("{error:?}");
            let mut info = if matches!(error, EmuError::InvalidInstruction) {
                let kind = self.get_invalid_instruction_error(pc);
                self.get_error_info(kind, pc, None, None, None)
            } else {
                self.get_error_info(ErrorType::InternalError, pc, None, Some(&error.to_string()), None)
            };
            info.traceback = Some(format!("{error:?}"));
            self.set_run_error(info);
            terminal_signal = GDB_SIGSEGV;

            if let Some(server) = debugger {
                // finish_run keeps a pending Ctrl-C. Then report the fault while the registers of the fault are available.
                server.finish_run(action);
                let reason =
                    StopReason { signal: terminal_signal, ..StopReason::at("exception", self.get_pc()) };
                action = server.command_loop(self, Some(reason));
                if action.kill {
                    return Ok(true);
                }
                if action.detach {
                    self.detach_debugger(server);
                    debugger = None;
                }
            }

            if !self.run_completed {
                self.complete_run()?;
            }
            if !self.start_next_run()? {
                break;
            }
            terminal_signal = 0;
        }

        if let Some(debugger) = debugger {
            if terminal_signal != 0 {
                debugger.notify_signal(terminal_signal);
            } else {
                // Stop once more while the memory is mapped, so that the client can read the final state before the exit
                // reply.
                let mut reason = StopReason::new("exit");
                if self.has_unreported_fault {
                    reason.signal = GDB_SIGSEGV;
                }
                let action = debugger.command_loop(self, Some(reason));
                if action.kill {
                    return Ok(true);
                }
                if action.detach {
                    debugger.close(self);
                    return Ok(true);
                }
                if self.has_unreported_fault {
                    debugger.notify_signal(GDB_SIGSEGV);
                } else {
                    debugger.notify_exit(0);
                }
            }
        }
        Ok(true)
    }

    /// Run the current run until it stops, then prepare the next run or let the debugger decide.
    fn execute_run_step(
        &mut self,
        run: &Shared<Run>,
        debugger: &mut Option<&GdbServer>,
        action: &mut ResumeAction,
        detached_resume_addr: &mut Option<u64>,
        terminal_signal: &mut u8,
    ) -> Result<StepResult> {
        let resume_addr = if debugger.is_some() {
            self.get_pc()
        } else {
            let start =
                detached_resume_addr.take().filter(|address| *address != 0).or(run.borrow().start_addr);
            start.ok_or_else(|| EmuError::Windows("the run has no start address".to_owned()))?
        };
        let count = if debugger.is_some() && action.step { 1 } else { self.config.limits.instructions };
        if debugger.is_none_or(|debugger| debugger.begin_run(self, *action)) {
            let timeout = self.config.limits.per_run_time;
            self.execute_current_run(resume_addr, timeout, count, *debugger)?;
        }
        if debugger.is_none() && self.is_execution_budget_exhausted() {
            self.end_at_total_budget(None)?;
            return Ok(StepResult::Break);
        }
        if debugger.is_none() && self.exit_event.is_set() && !self.run_completed {
            self.complete_run()?;
        }
        let is_completed = self.run_completed;
        if is_completed && !self.is_execution_budget_exhausted() {
            self.start_next_run()?;
        }
        if let Some(server) = *debugger {
            // A step that ends emulation gets the final stop instead.
            let mut stop_reason =
                server.finish_run(*action).filter(|reason| !(reason.kind == "step" && self.is_emu_complete));
            let fault_stop = self.pending_fault_stop.take();
            if let Some(fault_stop) = &fault_stop {
                *terminal_signal = fault_stop.signal;
                stop_reason = Some(fault_stop.clone());
            }
            if let Some(reason) = stop_reason {
                *action = server.command_loop(self, Some(reason));
                let is_exhausted = self.is_execution_budget_exhausted();
                if action.kill && !is_exhausted {
                    return Ok(StepResult::Return);
                }
                if action.detach {
                    self.detach_debugger(server);
                    *debugger = None;
                }
                if is_exhausted {
                    self.end_at_total_budget(debugger.filter(|_| !action.kill))?;
                    return Ok(StepResult::Return);
                }
                if fault_stop.is_some() {
                    self.complete_run()?;
                    if !self.start_next_run()? {
                        return Ok(StepResult::Break);
                    }
                    *terminal_signal = 0;
                }
                if debugger.is_none() {
                    *detached_resume_addr = Some(self.get_pc());
                }
                return Ok(StepResult::Continue);
            }
        }
        Ok(if is_completed && !self.is_emu_complete { StepResult::Continue } else { StepResult::Break })
    }

    /// Cancel the runs that are left and end the emulation, because the total time limit is reached.
    ///
    /// `debugger` is the GDB session to send the exit reply to, if the client still waits for one.
    fn end_at_total_budget(&mut self, debugger: Option<&GdbServer>) -> Result<()> {
        self.cancel_execution_runs(None);
        if !self.run_completed {
            self.complete_run()?;
        }
        if let Some(debugger) = debugger {
            debugger.notify_exit(0);
        }
        self.on_emu_complete()
    }

    /// Close the GDB session, so that the runs continue without a debugger.
    fn detach_debugger(&mut self, debugger: &GdbServer) {
        debugger.close(self);
        self.should_stop_on_faults = false;
    }

    /// Call `function` with `args` as a guest callback of `frame`, on the stack of the frame or below `sp`.
    pub(crate) fn start_guest_callback(
        &mut self,
        frame: &Shared<crate::profiler::GuestCallbackFrame>,
        function: u64,
        args: &[u64],
        sp: Option<u64>,
    ) -> Result<()> {
        if frame.borrow().saved_registers.is_none() {
            let registers = if self.is_x64() { &NONVOLATILE_AMD64[..] } else { &NONVOLATILE_X86[..] };
            let saved = registers.iter().map(|register| (*register, self.reg_read(*register))).collect();
            frame.borrow_mut().saved_registers = Some(saved);
        }
        frame.borrow_mut().function = function;
        let mut sp = sp.unwrap_or(frame.borrow().stack_pointer);
        if self.ptr_size == 8 {
            // Win64 callees expect RSP + 8 to be 16-byte aligned at entry, and each argument after the fourth uses one
            // 8-byte stack slot.
            sp &= !0xF;
            if args.len().saturating_sub(4) % 2 == 1 {
                sp = sp.wrapping_sub(8);
            }
        }
        self.set_func_args(sp, GUEST_CALLBACK_RETURN_ADDR, args, CALL_CONV_STDCALL, true)?;
        self.set_pc(function);
        Ok(())
    }

    /// Restore the nonvolatile registers that the guest callbacks of `frame` can change. Windows keeps them.
    pub(crate) fn restore_caller_registers(&mut self, frame: &Shared<crate::profiler::GuestCallbackFrame>) {
        let registers = frame.borrow().saved_registers.clone();
        for (register, value) in registers.into_iter().flatten() {
            self.reg_write(register, value);
        }
    }

    /// Continue the API handler after one of its guest callbacks returned.
    ///
    /// Resume the coroutine handler, start the next pending callback of the frame, or return from the API.
    fn continue_guest_callback(&mut self) -> Result<()> {
        let run = self.get_running_run()?;
        let sp = self.get_stack_ptr();
        // Drop the frames of nested callbacks that the guest left without a return
        let mut dropped = Vec::new();
        let frame = loop {
            let mut run = run.borrow_mut();
            let Some(frame) = run.guest_callbacks.last().cloned() else {
                crate::bail!(Windows, "no guest callback runs");
            };
            if run.guest_callbacks.len() <= 1 || frame.borrow().stack_pointer >= sp {
                break frame;
            }
            dropped.extend(run.guest_callbacks.pop());
        };
        guest_callbacks::abandon(self, dropped);
        if frame.borrow().handler.is_some() {
            return guest_callbacks::resume(self, &frame);
        }
        let routine = {
            let frame = frame.borrow();
            frame.initializers.get(&frame.function).cloned()
        };
        if let Some(routine) = routine
            && !finish_initializer(&routine, self.get_return_val(), false)
        {
            self.fail_library_initializer(&frame, &routine)?;
        }
        let (stack_pointer, next) = {
            let mut frame = frame.borrow_mut();
            (frame.stack_pointer, frame.pending.pop_front())
        };
        self.set_stack_ptr(stack_pointer);
        if let Some((function, args)) = next {
            return self.start_guest_callback(&frame, function, &args, None);
        }
        run.borrow_mut().guest_callbacks.pop();
        let (argc, return_address, result, convention) = {
            let frame = frame.borrow();
            (frame.argc, frame.return_address, frame.result, frame.convention)
        };
        self.set_event_return_value(&frame, result);
        self.restore_caller_registers(&frame);
        self.do_call_return(argc, Some(return_address), result, convention);
        Ok(())
    }

    /// Make the load call of the frame fail, and undo the loads that it made.
    ///
    /// Windows does this when a DllMain returns FALSE.
    fn fail_library_initializer(
        &mut self,
        frame: &Shared<crate::profiler::GuestCallbackFrame>,
        routine: &crate::windows::loaders::InitRoutine,
    ) -> Result<()> {
        const ERROR_DLL_INIT_FAILED: u32 = 1114;
        let writes = {
            let mut frame = frame.borrow_mut();
            frame.result = Some(frame.failure_result);
            frame.failure_writes.clone()
        };
        for (address, data) in writes {
            self.mem_write(address, &data)?;
        }
        self.set_last_error(ERROR_DLL_INIT_FAILED)?;
        self.remove_failed_module_from_peb(&routine.module, routine.pid)?;
        self.rollback_guest_load(frame)
    }

    // Protections that only the run loop and the fault handlers change

    /// Remove all access from the pages. The first access restores `perms` and raises a guard page exception.
    pub fn set_guard_pages(&mut self, address: u64, size: u64, perms: u32) -> Result<()> {
        let base = address & !(PAGE_SIZE - 1);
        let end =
            address.saturating_add(size).checked_next_multiple_of(PAGE_SIZE).unwrap_or(!(PAGE_SIZE - 1));
        for page in (base..end).step_by(PAGE_SIZE as usize) {
            self.guard_pages.insert(page, perms);
        }
        self.mem_protect(base, end - base, PERM_MEM_NONE)
    }

    pub fn clear_guard_pages(&mut self, address: u64, size: u64) {
        let range = (address & !(PAGE_SIZE - 1))..address.saturating_add(size);
        self.guard_pages.retain(|page, _| !range.contains(page));
    }

    /// Change the protection of a page-aligned range, as `VirtualProtect` does. `guard` sets guard pages.
    ///
    /// A `MemMap` has one protection, so each allocation that the range touches gets `perms` in the memory layout, also
    /// when the range covers only part of it.
    pub fn protect_pages(&mut self, address: u64, size: u64, perms: u32, guard: bool) -> Result<()> {
        self.mem_protect(address, size, perms)?;
        self.clear_guard_pages(address, size);
        if guard {
            self.set_guard_pages(address, size, perms)?;
        }
        let end = address.saturating_add(size);
        for map in self.get_mem_maps().get_in_range(address, end) {
            map.borrow_mut().prot = Some(perms);
        }
        Ok(())
    }
}

/// What the run queue does after one step of a run.
enum StepResult {
    Continue,
    Break,
    Return,
}

impl GuestState for WindowsEmulator {
    fn read_register(&mut self, name: &str) -> Result<u64> {
        let Some(register) = arch::lookup_register(name) else {
            crate::bail!(Value, "unknown register: {name}");
        };
        Ok(self.reg_read(register))
    }

    fn read_memory(&mut self, address: u64, size: usize) -> Result<Vec<u8>> {
        self.mem_read(address, size)
    }
}
