//! The code of the APIs that the guest calls: handlers, user hooks, signatures and stubs.
use std::{
    cell::RefCell,
    panic::{AssertUnwindSafe, catch_unwind},
    rc::Rc,
};

use crate::{
    bail,
    common::{ApiHook, PERM_MEM_WRITE},
    errors::{EmuError, Result},
    profiler::{GuestCallbackFrame, Run},
    profiler_events::{ApiArg, ApiArgType, TracePosition},
    report::ErrorType,
    shared::Shared,
    windows::{
        api_resolution::{self, ApiImplementation},
        common::{THISCALL_MEMBER, get_dll_hosts, normalize_dll_name},
        export_manifest::get_export_names,
        guest_callbacks::{self, CallbackError, HandlerResult},
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{ApiContext, FunctionHook, HandlerArgs, HandlerFunction, ReturnValue},
            sigdb::{self, FuncSig, ParamSig},
            sigfmt::{self, ArgFormatter, RenderedArg},
            winapi,
        },
        arch::{self, ARCH_X86, CALL_CONV_CDECL, CALL_CONV_FLOAT, CALL_CONV_STDCALL},
    },
};

/// The maximum number of bytes that the emulator zeroes for one Out parameter.
const MAX_OUT_ZERO_FILL: u64 = 0x1000;

/// The state of the guest at an API call.
struct ApiCallState {
    dll: String,
    name: String,
    frame: Shared<GuestCallbackFrame>,
    run: Option<Shared<Run>>,
    pc: u64,
    sp: u64,
    return_address: u64,
    /// The address of the call, or `None` if the emulator does not know it.
    call_pc: Option<u64>,
}

impl ApiCallState {
    fn api_name(&self) -> String {
        format!("{}.{}", self.dll, self.name)
    }
}

/// A handler that did not finish in a hook of its API: a coroutine, or a context where the guest continues.
enum Deferred {
    Coroutine(guest_callbacks::HandlerFunctionCall),
    Resume(crate::windows::thread_context::Context),
}

/// Get the text of a panic.
fn get_panic_text(panic: &(dyn std::any::Any + Send)) -> String {
    let text = panic.downcast_ref::<String>().cloned();
    text.or_else(|| panic.downcast_ref::<&str>().map(|text| (*text).to_owned()))
        .unwrap_or_else(|| "panic".to_owned())
}

/// Render one API argument as the API trace shows it.
pub fn format_api_arg(arg: &ApiArg) -> String {
    let is_string = arg.r#type == ApiArgType::Str || (arg.name.is_none() && arg.r#type == ApiArgType::Text);
    let text = if is_string { sigfmt::quote_string(&arg.display) } else { arg.display.clone() };
    match &arg.name {
        Some(name) => format!("{name}: {text}"),
        None => text,
    }
}

impl WindowsEmulator {
    /// Get the handler for `dll!name`.
    ///
    /// If there is no handler for the name, try the names from `get_handler_candidates`.
    pub fn get_api_handler(&self, dll: &str, name: &str) -> Option<&'static FunctionHook> {
        winapi::get_export_func_handler(dll, name).or_else(|| {
            let candidates = api_resolution::get_handler_candidates(dll, name);
            candidates.iter().find_map(|(dll, name)| winapi::get_export_func_handler(dll, name))
        })
    }

    /// Get a value as the guest sees it: a negative value as an unsigned machine word.
    pub fn get_machine_word(&self, value: u64) -> u64 {
        if self.ptr_size == 4 && value >> 63 != 0 { value & 0xFFFF_FFFF } else { value }
    }

    /// Change the return value in the event of the API call of `frame`.
    pub(crate) fn set_event_return_value(&mut self, frame: &Shared<GuestCallbackFrame>, value: ReturnValue) {
        let Some(index) = frame.borrow().event else { return };
        let value = value.map(|value| self.get_machine_word(value));
        if let Some(run) = &self.curr_run {
            run.borrow_mut().set_api_return_value(index, value);
        }
    }

    /// Log an API call and record it in the report.
    pub fn log_api(
        &mut self,
        pc: Option<u64>,
        api_name: &str,
        value: ReturnValue,
        args: Vec<ApiArg>,
        run: Option<&Shared<Run>>,
        return_address: Option<u64>,
    ) {
        let value = value.map(|value| self.get_machine_word(value));
        if log::log_enabled!(log::Level::Info) {
            let text: Vec<String> = args.iter().map(format_api_arg).collect();
            log::info!(
                "{}: {} -> {}",
                pc.map_or_else(|| "?".to_owned(), |pc| format!("0x{pc:x}")),
                crate::pyutil::repr_str(&format!("{api_name}({})", text.join(", "))),
                value.map_or_else(|| "None".to_owned(), |value| format!("0x{value:x}")),
            );
        }
        let Some(run) = run.or(self.curr_run.as_ref()).cloned() else { return };
        let tick = self.get_tick(Some(&run));
        let (thread, context) = {
            let run = run.borrow();
            (run.thread.clone().or_else(|| self.curr_thread.clone()), run.process_context.clone())
        };
        let process = context
            .or_else(|| thread.as_ref()?.borrow().process.clone())
            .or_else(|| self.curr_process.clone());
        let pos = TracePosition {
            seq: None,
            tick,
            tid: thread.map_or(0, |thread| thread.borrow().tid),
            pid: process.map_or(0, |process| process.borrow().id),
            pc,
        };
        let frame =
            self.active_api_frame.clone().filter(|frame| run.borrow().guest_callbacks.contains(frame));
        let mut run = run.borrow_mut();
        let event = self.profiler.record_api_event(
            &mut run,
            &pos,
            api_name,
            value,
            args,
            frame.is_none(),
            return_address,
        );
        if let Some(frame) = frame {
            frame.borrow_mut().event = Some(event);
        }
    }

    // Signatures

    pub(crate) fn get_signature_arch(&self) -> &'static str {
        if self.arch == ARCH_X86 { sigdb::ARCH_X86 } else { sigdb::ARCH_X64 }
    }

    /// Get the declaration of `dll!name`, also a declaration that `lookup_api_signature` rejects.
    fn lookup_api_declaration(&self, dll: &str, name: &str) -> Option<&'static FuncSig> {
        let database = sigdb::get_default_database();
        let arch = self.get_signature_arch();
        std::iter::once(dll)
            .chain(get_dll_hosts(dll))
            .find_map(|module| database.get_functions(module, arch).get(name).copied())
            .or_else(|| self.lookup_api_set_declaration(dll, name))
    }

    /// Get a declaration that the signature database has under an API set of a host of `dll`.
    fn lookup_api_set_declaration(&self, dll: &str, name: &str) -> Option<&'static FuncSig> {
        let database = sigdb::get_default_database();
        let arch = self.get_signature_arch();
        let signature_dll = &database.lookup(dll, name, arch)?.dll;
        let lower = signature_dll.to_lowercase();
        if !lower.starts_with("api-ms-win-") && !lower.starts_with("ext-ms-win-") {
            return None;
        }
        let host = normalize_dll_name(signature_dll).to_lowercase();
        if !get_dll_hosts(dll).iter().any(|other| other.to_lowercase() == host) {
            return None;
        }
        database.get_functions(signature_dll, arch).get(name).copied()
    }

    /// Get the declaration of `dll!name` if the emulator can run the function from it.
    pub fn lookup_api_signature(&self, dll: &str, name: &str) -> Option<&'static FuncSig> {
        let signature = self.lookup_api_declaration(dll, name)?;
        if !signature.supports_emulation(self.ptr_size) {
            log::debug!("signature for {dll}.{name} cannot be emulated safely");
            return None;
        }
        Some(signature)
    }

    /// Get whether an unknown API can get a stub.
    ///
    /// A function with a declaration that the emulator cannot use is not unknown, so it does not get a stub.
    fn can_stub_unknown_api(&self, dll: &str, name: &str) -> bool {
        self.config.apis.stubs && self.lookup_api_declaration(dll, name).is_none()
    }

    pub fn has_api_signature(&self, dll: &str, name: &str) -> bool {
        self.lookup_api_signature(dll, name).is_some()
    }

    /// Get the signature that names the arguments of a call to a handler.
    ///
    /// The result is `None` if the function is unknown or variadic, or if its declaration does not use exactly the `argc`
    /// slots that the handler reads.
    pub fn get_handler_signature(&self, dll: &str, name: &str, argc: usize) -> Option<&'static FuncSig> {
        let signature = sigdb::get_default_database().lookup(dll, name, self.get_signature_arch())?;
        let is_usable =
            signature.skip.is_none() && !signature.variadic && signature.slot_count(self.ptr_size) == argc;
        is_usable.then_some(signature)
    }

    fn render_signature_arg(
        &mut self,
        param: &ParamSig,
        value: &crate::report_types::WideInt,
        index: usize,
    ) -> RenderedArg {
        const XMM: [arch::Register; 4] =
            [arch::X86_REG_XMM0, arch::X86_REG_XMM1, arch::X86_REG_XMM2, arch::X86_REG_XMM3];
        let ptr_size = self.ptr_size;
        let register = XMM.get(index).map(|register| self.emu_eng.reg_read_wide(*register));
        let mut read_xmm = |_| match &register {
            Some(Ok(value)) => Ok(*value as u64),
            _ => bail!(Cpu, "the register is not readable"),
        };
        let mut formatter = ArgFormatter {
            db: sigdb::get_default_database(),
            ptr_size,
            read_mem: &mut |address, size| self.mem_read(address, size),
            read_xmm: Some(&mut read_xmm),
        };
        formatter.render_param(param, value, index).unwrap_or_else(|error| {
            log::debug!("failed to render {} ({}): {error}", param.name, param.code);
            RenderedArg::new(format!("{value:#x}"), ApiArgType::Int)
        })
    }

    /// Render the arguments of a call as the report shows them.
    pub fn render_signature_args(&mut self, signature: &'static FuncSig, argv: &[u64]) -> Vec<RenderedArg> {
        let values = signature.values_from_slots(argv, self.ptr_size);
        let params = signature.params.iter().zip(&values).enumerate();
        params.map(|(index, (param, value))| self.render_signature_arg(param, value, index)).collect()
    }

    /// Get the number of bytes at `address`, up to `size`, that the guest can write without a fault.
    fn get_writable_size(&self, address: u64, size: u64) -> u64 {
        let limit = address.saturating_add(size);
        let mut end = address;
        while end < limit {
            match self.get_mem_region(end) {
                Some(region) if region.perms & PERM_MEM_WRITE != 0 => end = region.end.saturating_add(1),
                _ => break,
            }
        }
        end.min(limit) - address
    }

    /// Zero the buffers of the Out parameters that are not also In parameters.
    ///
    /// A call from a signature returns success but writes no data. So the caller reads zeros, such as empty strings, NULL
    /// handles and zero counts, and not old stack data. A string buffer gets only a terminator. The fill is at most
    /// `MAX_OUT_ZERO_FILL` bytes, and it stops at the first page that the guest cannot write, because the size can come
    /// from a count that the guest gives.
    fn zero_fill_out_params(
        &mut self,
        signature: &'static FuncSig,
        values: &[crate::report_types::WideInt],
    ) -> Result<()> {
        let ptr_size = self.ptr_size;
        for (index, (param, value)) in signature.params.iter().zip(values).enumerate() {
            let Some(address) = value.to_u64().filter(|address| *address != 0) else { continue };
            if !param.is_out() || param.is_in() {
                continue;
            }
            let mut read_uint = |address: u64, size: usize| {
                let data = self.mem_read(address, size).ok()?;
                Some(data.iter().rev().fold(0u64, |value, byte| value << 8 | *byte as u64))
            };
            let database = sigdb::get_default_database();
            let size = sigdb::out_buffer_size(signature, index, values, ptr_size, database, &mut read_uint);
            let Some(mut size) = size.filter(|size| *size > 0) else { continue };
            if has_string_buffer(param) {
                // An empty string needs only its terminator.
                size = size.min(param.elem_size(ptr_size).filter(|size| *size > 0).unwrap_or(1) as u128);
            }
            // mem_write ignores page protection, so stop before a page that the guest cannot write
            let size = self.get_writable_size(address, size.min(MAX_OUT_ZERO_FILL.into()) as u64);
            if size > 0 {
                self.mem_write(address, &vec![0; size as usize])?;
            }
        }
        Ok(())
    }

    /// Get a success value for the return type of a call from a signature.
    fn get_default_return(&mut self, signature: &FuncSig) -> ReturnValue {
        match signature.ret_kind() {
            "v" => None,
            kind if sigdb::BOOL_KINDS.contains(&kind) => Some(1),
            "h" => Some(self.handle_allocator.allocate_handle()),
            // For status codes (HRESULT, NTSTATUS, WIN32_ERROR), 0 is success. For counts and pointers, 0 means no data.
            _ => Some(0),
        }
    }

    /// Run an API that has no handler from its signature.
    ///
    /// Read the arguments, log the call, zero the Out buffers, and return a success value for the return type. Remove the
    /// arguments from the stack as the calling convention requires.
    fn handle_api_from_signature(&mut self, call: &ApiCallState, signature: &'static FuncSig) -> Result<()> {
        let api_name = call.api_name();
        let conv = if signature.conv == sigdb::CONV_CDECL { CALL_CONV_CDECL } else { CALL_CONV_STDCALL };
        let argc = signature.slot_count(self.ptr_size);

        let argv = self.get_func_argv(conv, argc)?;
        let values = signature.values_from_slots(&argv, self.ptr_size);
        let rendered = self.render_signature_args(signature, &argv);
        let args = sigfmt::get_call_args(signature, self.ptr_size, &rendered, &argv)?;

        let value = self.get_default_return(signature);
        log::debug!(
            "no handler for {api_name}; emulating from {} signature ({} params, {}, argc={argc})",
            signature.source,
            signature.params.len(),
            signature.conv,
        );

        self.zero_fill_out_params(signature, &values)?;
        if signature.set_last_error && !self.is_kernel_mode {
            self.set_last_error(0)?;
        }
        let return_address = self.get_ret_address()?;
        self.log_api(call.call_pc, &api_name, value, args, None, Some(return_address));
        self.do_call_return(argc, Some(return_address), value, Some(conv));
        Ok(())
    }

    /// Get the arguments of the hooked API call in progress, as the report shows them.
    ///
    /// An API hook calls this after it calls the original handler to see the values the handler decoded, such as the
    /// strings behind pointer arguments. Outside an API hook the list is empty.
    pub fn get_api_args(&self) -> Vec<ApiArg> {
        self.api_ctx.args.get_report_args()
    }

    // Dispatch

    /// Find the code to run for `dll!name`: a handler, user hooks, the signature database, or a stub, in this order.
    pub fn resolve_api_implementation(&self, dll: &str, name: &str) -> Result<ApiImplementation> {
        if let Some(hook) = self.get_api_handler(dll, name) {
            let name = if name.starts_with("ordinal_") { hook.name } else { name };
            return Ok(ApiImplementation::Handler { hook, name: name.to_owned() });
        }
        let hooks = self.get_api_hooks(dll, name);
        Ok(if !hooks.is_empty() {
            ApiImplementation::UserHook(hooks)
        } else if let Some(signature) = self.lookup_api_signature(dll, name) {
            ApiImplementation::Signature(signature)
        } else if self.can_stub_unknown_api(dll, name) {
            ApiImplementation::Stub
        } else {
            ApiImplementation::Unsupported
        })
    }

    /// Run the code for the API that the guest called.
    ///
    /// End the run if the code changed the stack pointer but did not return.
    pub(super) fn dispatch_api_call(&mut self, dll: &str, name: &str) -> Result<()> {
        let sp = self.get_stack_ptr();
        let call_pc = Some(self.prev_pc).filter(|pc| *pc != 0);
        let frame = Shared::new(GuestCallbackFrame::new(sp, self.get_ret_address()?, call_pc));
        let previous = self.active_api_frame.replace(frame.clone());
        let entry_pc = self.get_pc();
        let result = self.run_api_call(dll, name, &frame, entry_pc);
        let result = match result {
            // The API code accessed unmapped memory when it read the arguments or wrote the results
            Err(error) if error.is_memory_error() && !self.should_stop_on_faults => {
                let fault = guest_callbacks::get_handler_fault(self, &error, entry_pc);
                log::error!("0x{entry_pc:x}: {} in the call of {dll}.{name}", fault.kind.as_str());
                guest_callbacks::fail(self, CallbackError { message: None, ..fault })
            }
            result => result,
        };
        self.active_api_frame = previous;
        result
    }

    fn run_api_call(
        &mut self,
        dll: &str,
        name: &str,
        frame: &Shared<GuestCallbackFrame>,
        entry_pc: u64,
    ) -> Result<()> {
        let origin_run = self.curr_run.clone();
        self.call_api_implementation(dll, name, frame)?;
        if let Some(run) = origin_run
            && self.curr_run.as_ref() == Some(&run)
            && !self.is_run_complete()
            && !self.is_emu_complete
            && self.get_pc() == entry_pc
            && self.get_stack_ptr() != frame.borrow().stack_pointer
            && self.native_exit.is_none()
            && run.borrow().guest_callbacks.is_empty()
        {
            let mut error =
                self.get_error_info(ErrorType::ApiHandlerDidNotReturn, entry_pc, None, None, None);
            error.api_name = Some(format!("{dll}.{name}"));
            run.borrow_mut().error = Some(error);
            log::error!("API handler {dll}.{name} changed SP without returning");
            self.end_run_on_fault();
        }
        Ok(())
    }

    /// Find the code for the API and run it. Then check the API count limit.
    fn call_api_implementation(
        &mut self,
        dll: &str,
        name: &str,
        frame: &Shared<GuestCallbackFrame>,
    ) -> Result<()> {
        let call = ApiCallState {
            dll: dll.to_owned(),
            name: name.to_owned(),
            frame: frame.clone(),
            run: self.curr_run.clone(),
            pc: self.get_pc(),
            sp: self.get_stack_ptr(),
            return_address: self.get_ret_address()?,
            call_pc: frame.borrow().call_pc,
        };
        let mut api_name = call.api_name();
        match self.resolve_api_implementation(dll, name)? {
            ApiImplementation::Handler { hook, name } => {
                api_name = format!("{dll}.{name}");
                if !self.handle_api_with_handler(&call, hook, &name)? {
                    return Ok(());
                }
            }
            ApiImplementation::UserHook(hooks) => self.handle_api_hook(&call, &hooks)?,
            ApiImplementation::Signature(signature) => self.handle_api_from_signature(&call, signature)?,
            ApiImplementation::Stub => self.handle_api_stub(&call)?,
            ApiImplementation::Unsupported => self.handle_unsupported_api(&call),
        }
        self.check_api_limit(call.run.as_ref(), &api_name);
        Ok(())
    }

    /// Run a handler. A panic of the handler becomes an error, so that it ends only the run.
    fn call_api_func(
        &mut self,
        hook: &'static FunctionHook,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<ApiOutcome> {
        let result = catch_unwind(AssertUnwindSafe(|| match hook.function {
            HandlerFunction::Direct(function) => function(self, argv, ctx),
            HandlerFunction::Coroutine(_) => Ok(HandlerResult::Return(None)),
        }));
        let result = result.unwrap_or_else(|panic| Err(EmuError::Api(get_panic_text(&*panic))))?;
        Ok(match (&hook.function, result) {
            (HandlerFunction::Coroutine(function), _) => {
                ApiOutcome::Deferred(Deferred::Coroutine(guest_callbacks::HandlerFunctionCall {
                    function: *function,
                    argv: argv.to_vec(),
                    ctx: ctx.clone(),
                }))
            }
            (_, HandlerResult::Return(value)) => ApiOutcome::Return(value),
            (_, HandlerResult::Resume(context)) => ApiOutcome::Deferred(Deferred::Resume(context)),
        })
    }

    /// Run the handler of the API, or the user hooks for the API.
    ///
    /// Return `false` if the handler failed, and the run ended or a guest exception started.
    fn handle_api_with_handler(
        &mut self,
        call: &ApiCallState,
        hook: &'static FunctionHook,
        name: &str,
    ) -> Result<bool> {
        let api_name = format!("{}.{name}", call.dll);
        let (argc, conv) = (hook.argc, hook.conv);
        {
            let mut frame = call.frame.borrow_mut();
            frame.argc = argc;
            frame.convention = Some(conv);
        }
        let mut argv = self.get_func_argv(conv, argc)?;

        // Render the arguments before the handler runs, while the memory they point to still holds what the caller passed.
        let args = match self.get_handler_signature(&call.dll, name, argc) {
            Some(signature) => {
                let rendered = self.render_signature_args(signature, &argv);
                HandlerArgs::from_signature(signature, self.ptr_size, &rendered, &argv)?
            }
            None => HandlerArgs::from_slots(&argv),
        };
        let ctx = ApiContext::new(&api_name, args);

        let hooks = self.get_api_hooks(&call.dll, name);
        let outcome = if hooks.is_empty() {
            match self.call_api_func(hook, &argv, &ctx) {
                Ok(outcome) => outcome,
                Err(error) => return self.handle_api_error(call, &api_name, &ctx, error),
            }
        } else {
            self.call_api_hooks(&hooks, hook, &api_name, &mut argv, &ctx)?
        };
        let value = match outcome {
            ApiOutcome::Return(value) => value,
            ApiOutcome::Deferred(Deferred::Coroutine(function_call)) => {
                guest_callbacks::start_api_handler(self, &call.frame, |co| function_call.start(co))?
            }
            ApiOutcome::Deferred(Deferred::Resume(context)) => {
                guest_callbacks::transfer(self, &context)?;
                None
            }
        };

        let return_address = self.get_ret_address()?;
        let pc = self.get_pc();
        call.frame.borrow_mut().result = value;

        // The return address is in memory that VirtualAlloc or ZwAllocateVirtualMemory allocated.
        let is_dyn_code = self.get_address_map(return_address).is_some_and(|map| {
            let tag = map.borrow().get_tag().to_lowercase();
            tag.contains("virtualalloc") || tag.contains("allocatevirtualmemory")
        });
        if is_dyn_code {
            self.fire_dyn_code_hooks(return_address)?;
        }

        let args = ctx.args.get_report_args();
        self.log_api(call.call_pc, &api_name, value, args, call.run.as_ref(), Some(call.return_address));

        if self.curr_run == call.run
            && !self.is_run_complete()
            && return_address == call.return_address
            && pc == call.pc
            && self.get_stack_ptr() == call.sp
        {
            let value =
                if conv == CALL_CONV_FLOAT { value } else { value.map(|value| self.get_machine_word(value)) };
            self.do_call_return(argc, Some(return_address), value, Some(conv));
        }
        Ok(true)
    }

    /// Run all hooks of an API that has a handler, in the order of `get_api_hooks`.
    ///
    /// The return value of the last hook is the result. A handler that calls guest code or changes the context of the guest
    /// runs after the hooks, and its result replaces the result of the hooks.
    fn call_api_hooks(
        &mut self,
        hooks: &[ApiHook],
        handler: &'static FunctionHook,
        api_name: &str,
        argv: &mut Vec<u64>,
        ctx: &ApiContext,
    ) -> Result<ApiOutcome> {
        let deferred = Rc::new(RefCell::new(None));
        let previous = std::mem::replace(&mut self.api_ctx, ctx.clone());
        let mut value = None;
        let mut result = Ok(());
        for hook in hooks {
            let mut original = |emu: &mut WindowsEmulator, args: &[u64]| {
                Ok(match emu.call_api_func(handler, args, ctx)? {
                    ApiOutcome::Return(value) => value,
                    ApiOutcome::Deferred(call) => {
                        *deferred.borrow_mut() = Some(call);
                        None
                    }
                })
            };
            match (hook.callback.borrow_mut())(self, api_name, Some(&mut original), argv) {
                Ok(hook_value) => value = hook_value,
                Err(error) => {
                    result = Err(error);
                    break;
                }
            }
        }
        self.api_ctx = previous;
        result?;
        Ok(match deferred.take() {
            Some(call) if value.is_none() => ApiOutcome::Deferred(call),
            _ => ApiOutcome::Return(value),
        })
    }

    /// End the run after an error of a handler, or raise the access violation of a bad pointer in the guest.
    fn handle_api_error(
        &mut self,
        call: &ApiCallState,
        api_name: &str,
        ctx: &ApiContext,
        error: EmuError,
    ) -> Result<bool> {
        if self.should_stop_on_faults {
            // execute_runs reports the fault to the debugger before it ends the run.
            return Err(error);
        }
        let pc = self.get_pc();
        let fault = guest_callbacks::get_handler_fault(self, &error, pc);
        if let Some(access_type) = fault.access_type
            && self.can_raise_api_fault()
        {
            let args = ctx.args.get_report_args();
            self.log_api(call.call_pc, api_name, None, args, call.run.as_ref(), Some(call.return_address));
            if self.raise_api_fault(&call.frame, access_type, fault.address)? {
                return Ok(false);
            }
        }
        log::error!("0x{:x}: Error while calling API handler for {api_name}: {error:?}", call.return_address);
        let mut info =
            self.get_error_info(fault.kind, fault.address, fault.access_type, fault.message.as_deref(), None);
        info.traceback = Some(format!("{error:?}"));
        self.end_run(Some(info), false);
        Ok(false)
    }

    /// Run the user hook of an API that has no handler.
    ///
    /// The hook gives the argument count and the calling convention. The hooks can give different values, so only the last
    /// hook from `get_api_hooks` runs.
    fn handle_api_hook(&mut self, call: &ApiCallState, hooks: &[ApiHook]) -> Result<()> {
        let api_name = call.api_name();
        if hooks.len() > 1 {
            log::warn!(
                "{} hooks registered for unsupported API {api_name}; only the last registered hook will be called",
                hooks.len()
            );
        }
        let Some(hook) = hooks.last() else { return Ok(()) };
        let conv = hook.call_conv.unwrap_or(CALL_CONV_STDCALL);
        let mut argv = self.get_func_argv(conv, hook.argc)?;
        {
            let mut frame = call.frame.borrow_mut();
            frame.argc = hook.argc;
            frame.convention = Some(conv);
        }
        let value = (hook.callback.borrow_mut())(self, &api_name, None, &mut argv)?;
        call.frame.borrow_mut().result = value;
        let return_address = self.get_ret_address()?;
        let args = sigfmt::get_slot_args(&argv);
        self.log_api(call.call_pc, &api_name, value, args, call.run.as_ref(), Some(call.return_address));
        if self.curr_run == call.run
            && self.get_pc() == call.pc
            && return_address == call.return_address
            && self.get_stack_ptr() == call.sp
        {
            self.do_call_return(hook.argc, Some(return_address), value, Some(conv));
        }
        Ok(())
    }

    fn get_stub_call_conv(&self, dll: &str, name: &str) -> u32 {
        if self.arch != ARCH_X86 || THISCALL_MEMBER.is_match(name) {
            return CALL_CONV_STDCALL;
        }
        let is_c_runtime = normalize_dll_name(dll) == "msvcrt"
            || (dll.eq_ignore_ascii_case("ntdll")
                && get_export_names("msvcrt", sigdb::ARCH_X86).contains(name));
        if is_c_runtime { CALL_CONV_CDECL } else { CALL_CONV_STDCALL }
    }

    /// Return 1 from an unknown API so that execution can continue.
    ///
    /// The argument count and the calling convention are not known. The stub reads four arguments and guesses the convention
    /// from the DLL name and the function name. On x86, a C runtime function is cdecl, so the caller removes the arguments.
    /// A C runtime function is a function of msvcrt or of a DLL that msvcrt hosts, for example ucrtbase or an
    /// api-ms-win-crt API set. It can also be an ntdll function that the x86 msvcrt also exports, for example _memccpy.
    /// Other functions are stdcall, so the stub removes four arguments. A C++ member function with an MSVC-decorated name is
    /// also stdcall here. Its real convention is thiscall, and the callee removes the arguments, as for stdcall.
    fn handle_api_stub(&mut self, call: &ApiCallState) -> Result<()> {
        const ARGC: usize = 4;
        let api_name = call.api_name();
        log::warn!("Stubbed unknown API {api_name} with return 1");
        let conv = self.get_stub_call_conv(&call.dll, &call.name);
        let argv = self.get_func_argv(conv, ARGC)?;
        {
            let mut frame = call.frame.borrow_mut();
            frame.argc = ARGC;
            frame.convention = Some(conv);
            frame.result = Some(1);
        }
        let args = sigfmt::get_slot_args(&argv);
        self.log_api(call.call_pc, &api_name, Some(1), args, call.run.as_ref(), Some(call.return_address));
        self.do_call_return(ARGC, Some(call.return_address), Some(1), Some(conv));
        Ok(())
    }

    /// End the run with an `unsupported_api` error.
    fn handle_unsupported_api(&mut self, call: &ApiCallState) {
        let api_name = call.api_name();
        let error = self.get_api_error_info(ErrorType::UnsupportedApi, call.return_address, &api_name);
        log::error!("Unsupported API: {api_name} (ret: 0x{:x})", call.return_address);
        self.log_api(call.call_pc, &api_name, None, Vec::new(), call.run.as_ref(), Some(call.return_address));
        self.end_run(Some(error), false);
    }

    fn check_api_limit(&mut self, origin_run: Option<&Shared<Run>>, api_name: &str) {
        let Some(run) = self.curr_run.clone() else { return };
        if origin_run != Some(&run) || self.is_end_requested() {
            return;
        }
        let limit = self.config.limits.api_calls;
        if limit > 0 && run.borrow().get_api_count() > limit {
            log::info!("* Maximum number of API calls reached. Stopping current run.");
            let mut error = self.get_limit_error_info(ErrorType::ApiCallLimit);
            error.limit = Some(limit);
            error.last_api = Some(api_name.to_owned());
            self.end_run(Some(error), false);
            return;
        }
        let limit = self.config.limits.api_loop_calls;
        if limit > 0 && run.borrow().api_loop.calls >= limit {
            log::info!("* {limit} API calls with no new call site. Stopping current run.");
            let mut error = self.get_limit_error_info(ErrorType::ApiLoopLimit);
            error.limit = Some(limit);
            error.last_api = Some(api_name.to_owned());
            error.r#loop = run.borrow().api_loop.get_loop();
            self.end_run(Some(error), false);
        }
    }
}

/// The result of a call of a handler.
enum ApiOutcome {
    Return(ReturnValue),
    /// The handler did not finish. It continues after the hooks of the API.
    Deferred(Deferred),
}

/// Get whether the API writes a string to the buffer that the parameter points to.
fn has_string_buffer(param: &ParamSig) -> bool {
    let kind = param.kind();
    sigdb::STRING_KINDS.contains(&kind) || (kind == "a" && matches!(param.pointee(), Some("u8" | "u16")))
}
