//! Guest callbacks: code of the emulator that calls guest functions and uses their results.
//!
//! A guest callback is a call from the emulator into guest code. An API handler can give a fixed list of calls
//! (`GuestCallbackFrame::pending`), for example to run a DllMain. A coroutine handler selects the next call from the
//! result of the previous call, as the x64 exception dispatcher does when it runs filters and handlers. A coroutine
//! handler runs for an API handler, or for a CPU exception without an API call.
//!
//! A coroutine handler is an `async` function. It gets a `Coroutine`, which gives the emulator and calls guest
//! functions:
//!
//! ```ignore
//! async fn handler(co: &mut Coroutine, argv: Vec<u64>, ctx: ApiContext) -> Result<u64> {
//!     let result = co.guest_call(argv[0], &[1, 2]).await;
//!     Ok(result + 1)
//! }
//! ```
//!
//! At the end, it returns the return value of the API that started it, or a `HandlerResult::Resume` that continues the
//! guest at a different context.
//!
//! Emulation is never nested. Each guest call runs in the normal run loop, on the stack of the handler frame, and
//! returns to `GUEST_CALLBACK_RETURN_ADDR`. Then the handler continues.
use std::{
    cell::{Cell, RefCell},
    future::Future,
    pin::Pin,
    ptr::NonNull,
    rc::Rc,
    task::{Context as TaskContext, Poll, Waker},
};

use crate::{
    common::InvalidAccess,
    errors::{EmuError, Result},
    profiler::GuestCallbackFrame,
    report::ErrorType,
    shared::Shared,
    windows::{thread_context::Context, winemu::WindowsEmulator},
    winenv::{
        api::api::ApiContext,
        arch::{CALL_CONV_STDCALL, Register},
        defs::windows::windows::CONTEXT64,
    },
};

/// A call of a guest function.
#[derive(Clone, Debug)]
pub struct GuestCall {
    pub function: u64,
    pub args: Vec<u64>,
    /// Registers to set for the call, such as the frame pointer of x86 SEH filters.
    pub registers: Vec<(Register, u64)>,
}

/// How an API handler ends.
#[derive(Clone, Debug)]
pub enum HandlerResult {
    /// Return to the caller of the API. `None` leaves the return register as it is.
    Return(Option<u64>),
    /// Continue the guest at a CONTEXT, and drop the guest callback frames at or below its stack pointer.
    Resume(Context),
    /// Continue with a coroutine handler. An invalid guest pointer that the first handler reads raises an exception in the
    /// guest, and one that the coroutine reads ends the run.
    Call(HandlerFunctionCall),
}

/// A coroutine handler that runs.
pub type HandlerFuture = Pin<Box<dyn Future<Output = Result<HandlerResult>>>>;

#[derive(Default)]
struct Exchange {
    /// The emulator, while the handler runs.
    emu: Cell<Option<NonNull<WindowsEmulator>>>,
    call: RefCell<Option<GuestCall>>,
    value: Cell<Option<u64>>,
}

/// The connection of a coroutine handler to the emulator.
pub struct Coroutine(Rc<Exchange>);

impl Coroutine {
    /// Get the emulator. The reference must end before the next guest call.
    pub fn emu(&mut self) -> &mut WindowsEmulator {
        let mut emu = self.0.emu.get().expect("a handler runs only in `step`");
        // SAFETY: `step` gives its exclusive reference to the handler while it polls the future, and does not use it
        // itself. `&mut self` allows only one reference at a time, and none across an `await` of `call`.
        unsafe { emu.as_mut() }
    }

    /// Call a guest function, and get its return value.
    pub async fn guest_call(&mut self, function: u64, args: &[u64]) -> u64 {
        self.call(GuestCall { function, args: args.to_vec(), registers: Vec::new() }).await
    }

    /// Call a guest function with registers, and get its return value.
    pub async fn call(&mut self, call: GuestCall) -> u64 {
        *self.0.call.borrow_mut() = Some(call);
        std::future::poll_fn(|_| self.0.value.take().map_or(Poll::Pending, Poll::Ready)).await
    }
}

/// Guest memory that a coroutine handler uses for its guest calls.
///
/// A drop of the value frees the memory. This happens at the end of the handler, and also when the guest leaves the guest
/// call without a return.
pub struct CallbackMemory {
    exchange: Rc<Exchange>,
    addresses: Vec<u64>,
}

impl Coroutine {
    pub fn free_on_exit(&self, addresses: &[u64]) -> CallbackMemory {
        CallbackMemory { exchange: self.0.clone(), addresses: addresses.to_vec() }
    }
}

impl Drop for CallbackMemory {
    fn drop(&mut self) {
        let Some(mut emu) = self.exchange.emu.get() else { return };
        for address in &self.addresses {
            // SAFETY: `step` and `abandon` give their exclusive reference to the handler while they poll or drop the
            // future. The handler holds no reference from `Coroutine::emu` when it drops this value.
            if let Err(error) = unsafe { emu.as_mut() }.mem_free(*address) {
                log::debug!("failed to free the memory of a guest call: {error}");
            }
        }
    }
}

/// The error of a coroutine handler that failed. The run ends with an error of type `kind` at `address`.
#[derive(Clone, Debug, thiserror::Error)]
#[error("{} at 0x{address:x}", kind.as_str())]
pub struct CallbackError {
    pub kind: ErrorType,
    pub address: u64,
    pub access_type: Option<&'static str>,
    /// Where the error happened, when that is not the current pc.
    pub pc: Option<u64>,
    pub message: Option<String>,
    pub interrupt_num: Option<u32>,
    /// Whether the error is an exception that no guest handler takes.
    pub is_unhandled_exception: bool,
}

impl CallbackError {
    pub fn new(kind: ErrorType, address: u64) -> Self {
        Self {
            kind,
            address,
            access_type: None,
            pc: None,
            message: None,
            interrupt_num: None,
            is_unhandled_exception: false,
        }
    }
}

/// Get the first address of a range that no memory region holds, or the start of the range if all are mapped.
pub(crate) fn get_first_unmapped(emu: &WindowsEmulator, address: u64, size: u64) -> u64 {
    let mut current = address;
    let end = address.saturating_add(size);
    while current < end {
        match emu.get_mem_region(current) {
            Some(region) => current = region.end.saturating_add(1),
            None => return current,
        }
    }
    address
}

/// Get the error of the run for an error of an API handler.
///
/// If a handler reads or writes an invalid guest pointer, the error address is the first byte that the handler cannot
/// access, as for guest code. Any other error is an `internal_error`, with the error text as the message.
pub fn get_handler_fault(emu: &WindowsEmulator, error: &EmuError, pc: u64) -> CallbackError {
    let (kind, access_type) = match error {
        EmuError::Memory { access: InvalidAccess::Read | InvalidAccess::PermRead, .. } => {
            (ErrorType::InvalidRead, "read")
        }
        EmuError::Memory { access: InvalidAccess::Write | InvalidAccess::PermWrite, .. } => {
            (ErrorType::InvalidWrite, "write")
        }
        _ => {
            return CallbackError {
                message: Some(error.to_string()),
                ..CallbackError::new(ErrorType::InternalError, pc)
            };
        }
    };
    let EmuError::Memory { address, size, .. } = error else {
        unreachable!("only a memory error has an access")
    };
    let address = get_first_unmapped(emu, *address, *size);
    CallbackError { access_type: Some(access_type), ..CallbackError::new(kind, address) }
}

/// A coroutine handler with its arguments, before it runs.
#[derive(Clone, Debug)]
pub struct HandlerFunctionCall {
    pub function: fn(Coroutine, Vec<u64>, ApiContext) -> HandlerFuture,
    pub argv: Vec<u64>,
    pub ctx: ApiContext,
}

impl HandlerFunctionCall {
    pub fn new(
        function: fn(Coroutine, Vec<u64>, ApiContext) -> HandlerFuture,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Self {
        Self { function, argv: argv.to_vec(), ctx: ctx.clone() }
    }

    pub fn start(self, coroutine: Coroutine) -> HandlerFuture {
        (self.function)(coroutine, self.argv, self.ctx)
    }
}

/// The state of a coroutine handler on a frame.
pub struct HandlerState {
    exchange: Rc<Exchange>,
    /// The handler, except while it runs.
    future: Option<HandlerFuture>,
    /// Size of the guest stack below the frame that holds data for the guest calls.
    pub scratch: u64,
    /// Address of the CONTEXT of the guest state that the handler interrupted, if the handler has no caller.
    pub context: u64,
    /// Address of the DISPATCHER_CONTEXT of the unwind that the handler does, or 0.
    pub dispatcher: u64,
}

impl std::fmt::Debug for HandlerState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "HandlerState {{ scratch: 0x{:x}, context: 0x{:x} }}", self.scratch, self.context)
    }
}

/// Run a coroutine handler on `frame` up to its first guest call.
pub fn start(
    emu: &mut WindowsEmulator,
    frame: &Shared<GuestCallbackFrame>,
    handler: impl FnOnce(Coroutine) -> HandlerFuture,
) -> Result<()> {
    let exchange = Rc::new(Exchange::default());
    let future = handler(Coroutine(exchange.clone()));
    frame.borrow_mut().handler =
        Some(HandlerState { exchange, future: Some(future), scratch: 0, context: 0, dispatcher: 0 });
    emu.get_running_run()?.borrow_mut().guest_callbacks.push(frame.clone());
    step(emu, frame, None)
}

/// Run the coroutine of an API handler. Return the API result if the coroutine finished.
pub fn start_api_handler(
    emu: &mut WindowsEmulator,
    frame: &Shared<GuestCallbackFrame>,
    handler: impl FnOnce(Coroutine) -> HandlerFuture,
) -> Result<Option<u64>> {
    match start(emu, frame, handler) {
        Err(EmuError::Callback(error)) => fail(emu, *error)?,
        result => result?,
    }
    Ok(frame.borrow().result)
}

/// Continue the handler of `frame` with the return value of its guest call.
pub fn resume(emu: &mut WindowsEmulator, frame: &Shared<GuestCallbackFrame>) -> Result<()> {
    let value = emu.get_return_val();
    match step(emu, frame, Some(value)) {
        Err(EmuError::Callback(error)) => fail(emu, *error),
        result => result,
    }
}

/// End the run with an error.
pub fn fail(emu: &mut WindowsEmulator, error: CallbackError) -> Result<()> {
    if let Some(pc) = error.pc {
        emu.set_pc(pc);
    }
    let mut info =
        emu.get_error_info(error.kind, error.address, error.access_type, error.message.as_deref(), error.pc);
    if error.interrupt_num.is_some() {
        info.interrupt_num = error.interrupt_num.map(u64::from);
    }
    emu.get_running_run()?.borrow_mut().error = Some(info);
    emu.end_run_on_fault();
    Ok(())
}

fn step(emu: &mut WindowsEmulator, frame: &Shared<GuestCallbackFrame>, value: Option<u64>) -> Result<()> {
    let (exchange, mut future) = {
        let mut frame = frame.borrow_mut();
        let state = frame.handler.as_mut().expect("the frame has a coroutine handler");
        (state.exchange.clone(), state.future.take().expect("a handler does not run inside itself"))
    };
    exchange.value.set(value);
    exchange.emu.set(Some(NonNull::from(&mut *emu)));
    let poll = future.as_mut().poll(&mut TaskContext::from_waker(Waker::noop()));
    exchange.emu.set(None);

    let result = match poll {
        Poll::Ready(result) => result,
        Poll::Pending => {
            let call = exchange.call.borrow_mut().take().expect("a handler waits only for a guest call");
            let sp = {
                let mut frame = frame.borrow_mut();
                let stack_pointer = frame.stack_pointer;
                let state = frame.handler.as_mut().expect("the frame has a coroutine handler");
                state.future = Some(future);
                stack_pointer.wrapping_sub(state.scratch)
            };
            match emu.start_guest_callback(frame, call.function, &call.args, Some(sp)) {
                Ok(()) => {
                    for (register, contents) in call.registers {
                        emu.reg_write(register, contents);
                    }
                    return Ok(());
                }
                Err(error) => Err(error),
            }
        }
    };
    let result = match result {
        Err(error) if error.is_memory_error() => {
            let pc = emu.get_pc();
            return Err(EmuError::Callback(Box::new(get_handler_fault(emu, &error, pc))));
        }
        result => result?,
    };

    emu.get_running_run()?.borrow_mut().guest_callbacks.retain(|other| other != frame);
    let value = match result {
        HandlerResult::Resume(context) => return transfer(emu, &context),
        HandlerResult::Return(value) => value,
        HandlerResult::Call(_) => {
            crate::bail!(Api, "a coroutine handler cannot continue with a second coroutine")
        }
    };
    let (stack_pointer, argc, return_address, convention) = {
        let mut frame = frame.borrow_mut();
        frame.result = value;
        (frame.stack_pointer, frame.argc, frame.return_address, frame.convention)
    };
    emu.set_event_return_value(frame, value);
    emu.set_stack_ptr(stack_pointer);
    emu.restore_caller_registers(frame);
    emu.do_call_return(argc, Some(return_address), value, convention);
    Ok(())
}

/// Continue the guest at a CONTEXT.
pub fn transfer(emu: &mut WindowsEmulator, context: &Context) -> Result<()> {
    drop_abandoned(emu, context.stack_pointer())?;
    emu.load_thread_context(context);
    Ok(())
}

/// Drop the guest callback frames at or below `sp`, where the guest continues.
///
/// The guest left the guest calls of these frames without a return, for example when a handler continues in an
/// `__except` block and leaves the dispatch of its exception.
pub fn drop_abandoned(emu: &mut WindowsEmulator, sp: u64) -> Result<()> {
    let run = emu.get_running_run()?;
    let mut dropped = Vec::new();
    while let Some(frame) =
        run.borrow_mut().guest_callbacks.pop_if(|frame| frame.borrow().stack_pointer <= sp)
    {
        dropped.push(frame);
    }
    abandon(emu, dropped);
    Ok(())
}

/// End the coroutine handlers of frames that are no longer in the run.
pub fn abandon(emu: &mut WindowsEmulator, frames: Vec<Shared<GuestCallbackFrame>>) {
    for frame in frames {
        let handler = {
            let mut frame = frame.borrow_mut();
            frame.handler.as_mut().and_then(|state| Some((state.exchange.clone(), state.future.take()?)))
        };
        if let Some((exchange, future)) = handler {
            exchange.emu.set(Some(NonNull::from(&mut *emu)));
            drop(future);
            exchange.emu.set(None);
        }
    }
}

/// Get the frame of the running coroutine handler.
fn get_current_frame(emu: &WindowsEmulator) -> Result<Shared<GuestCallbackFrame>> {
    let run = emu.get_running_run()?;
    let frame = run.borrow().guest_callbacks.last().cloned();
    frame.ok_or_else(|| EmuError::Value("no handler runs".to_owned()))
}

/// Set the address of the CONTEXT that the running coroutine handler interrupted.
pub fn set_interrupted_context(emu: &WindowsEmulator, context: u64) -> Result<()> {
    if let Some(state) = &mut get_current_frame(emu)?.borrow_mut().handler {
        state.context = context;
    }
    Ok(())
}

/// Set the address of the DISPATCHER_CONTEXT of the unwind that the running coroutine handler does.
pub fn set_unwind_dispatcher(emu: &WindowsEmulator, dispatcher: u64) -> Result<()> {
    if let Some(state) = &mut get_current_frame(emu)?.borrow_mut().handler {
        state.dispatcher = dispatcher;
    }
    Ok(())
}

/// Copy data to the guest stack below the frame of the running handler, 16-byte aligned.
pub fn alloca(emu: &mut WindowsEmulator, data: &[u8]) -> Result<u64> {
    let frame = get_current_frame(emu)?;
    let address = {
        let mut frame = frame.borrow_mut();
        let stack_pointer = frame.stack_pointer;
        let Some(state) = &mut frame.handler else {
            crate::bail!(Value, "the frame has no coroutine handler")
        };
        let address = stack_pointer.wrapping_sub(state.scratch).wrapping_sub(data.len() as u64) & !0xF;
        state.scratch = stack_pointer.wrapping_sub(address);
        address
    };
    emu.mem_write(address, data)?;
    Ok(address)
}

/// Get the context of the caller of the current API call.
///
/// The context is valid in a coroutine handler before its first guest call, while the registers are still the caller's.
pub fn caller_context(emu: &mut WindowsEmulator) -> Result<Context> {
    let mut context = emu.get_thread_context(None)?;
    // A stdcall API on x86 pops its arguments
    let args = match &emu.active_api_frame {
        Some(frame) if !emu.is_x64() => {
            let frame = frame.borrow();
            if frame.convention == Some(CALL_CONV_STDCALL) { frame.argc as u64 * 4 } else { 0 }
        }
        _ => 0,
    };
    let sp = emu.get_stack_ptr().wrapping_add(emu.ptr_size as u64 + args);
    context.set_control(emu.get_ret_address()?, sp);
    Ok(context)
}

/// Unwind `context` at `GUEST_CALLBACK_RETURN_ADDR` to the guest state that its frame interrupted.
///
/// If the handler of the frame does an unwind, keep `context` and return the address of the DISPATCHER_CONTEXT.
pub fn unwind_frame(emu: &mut WindowsEmulator, context: &mut CONTEXT64) -> Result<Option<u64>> {
    let run = emu.get_running_run()?;
    let frame = {
        let run = run.borrow();
        let frames = run.guest_callbacks.iter().filter(|frame| frame.borrow().stack_pointer >= context.Rsp);
        frames.min_by_key(|frame| frame.borrow().stack_pointer).cloned()
    };
    // No frame has this return address, for example a guest copy on a corrupt stack. End the walk.
    let Some(frame) = frame else {
        context.Rip = 0;
        return Ok(None);
    };
    let frame = frame.borrow();
    match &frame.handler {
        Some(state) if state.dispatcher != 0 => return Ok(Some(state.dispatcher)),
        Some(state) if state.context != 0 => emu.mem_cast(context, state.context)?,
        _ => {
            context.Rip = frame.return_address;
            context.Rsp = frame.stack_pointer.wrapping_add(emu.ptr_size as u64);
        }
    }
    Ok(None)
}
