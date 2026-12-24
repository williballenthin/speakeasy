//! Exception dispatch code that x64 (`seh64`) and x86 (`seh32`) share.
//!
//! This module has the exception records, the vectored handlers that run before frame-based handlers, the report of each
//! exception, and the entry points for CPU exceptions and RaiseException.
//!
//! The dispatch functions are coroutine handlers (see `guest_callbacks`).
use crate::{
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    profiler::GuestCallbackFrame,
    report::ErrorType,
    shared::Shared,
    windows::{
        cpu_exceptions::{ACCESS_CODES, CpuException, INT_DIVIDE_ERROR, STATUS_GUARD_PAGE_VIOLATION},
        guest_callbacks::{self, CallbackError, Coroutine, HandlerResult},
        seh32, seh64,
        thread_context::{self, Context},
        winemu::WindowsEmulator,
    },
    winenv::{
        arch::X86_REG_EFLAGS,
        defs::{
            nt::ddk,
            windows::windows::{
                EXCEPTION_CONTINUE_EXECUTION, EXCEPTION_MAXIMUM_PARAMETERS, EXCEPTION_RECORD,
            },
        },
    },
};

pub const EXCEPTION_NONCONTINUABLE: u32 = 0x01;
pub const EXCEPTION_UNWINDING: u32 = 0x02;
pub const EXCEPTION_EXIT_UNWIND: u32 = 0x04;
pub const EXCEPTION_TARGET_UNWIND: u32 = 0x20;
pub const UNWINDING: u32 = EXCEPTION_UNWINDING | EXCEPTION_EXIT_UNWIND;

pub const STATUS_UNWIND: u32 = 0xC0000027;
const STATUS_NONCONTINUABLE_EXCEPTION: u32 = 0xC0000025;

const TRAP_FLAG: u64 = 0x100;

/// Exceptions whose parameters are the access type and the address.
const MEMORY_FAULTS: [u32; 2] = [ddk::STATUS_ACCESS_VIOLATION, STATUS_GUARD_PAGE_VIOLATION];

/// Maximum steps of a walk over frames, registrations or scopes, because a corrupt chain can loop.
pub const MAX_FRAMES: usize = 4096;

/// Create the error of an exception that no guest handler takes.
pub fn unhandled_exception(code: u32, address: u64, information: &[u64], pc: Option<u64>) -> EmuError {
    let pc = Some(pc.unwrap_or(address));
    let access = ACCESS_CODES.iter().find(|(_, access)| information.len() >= 2 && information[0] == *access);
    let error = match access {
        // Use the error of the fault, the same as when no handler gets the exception
        Some((access_type, _)) if code == ddk::STATUS_ACCESS_VIOLATION => {
            let kind = match *access_type {
                "read" => ErrorType::InvalidRead,
                "write" => ErrorType::InvalidWrite,
                _ => ErrorType::InvalidFetch,
            };
            CallbackError { access_type: Some(access_type), ..CallbackError::new(kind, information[1]) }
        }
        _ if code == ddk::STATUS_INTEGER_DIVIDE_BY_ZERO => CallbackError {
            interrupt_num: Some(INT_DIVIDE_ERROR),
            ..CallbackError::new(ErrorType::UnhandledInterrupt, address)
        },
        _ => CallbackError::new(ErrorType::UnhandledException, address),
    };
    EmuError::Callback(Box::new(CallbackError { pc, is_unhandled_exception: true, ..error }))
}

fn is_unhandled_exception(error: &EmuError) -> bool {
    matches!(error, EmuError::Callback(error) if error.is_unhandled_exception)
}

/// Get a guest return value as a 32-bit LONG, e.g. the verdict of an exception filter.
pub fn as_long(value: u64) -> i32 {
    value as u32 as i32
}

pub fn exception_record(
    emu: &WindowsEmulator,
    code: u32,
    flags: u32,
    address: u64,
    params: &[u64],
) -> EXCEPTION_RECORD {
    let mask = if emu.is_x64() { u64::MAX } else { 0xFFFF_FFFF };
    let count = params.len().min(EXCEPTION_MAXIMUM_PARAMETERS);
    let mut record = EXCEPTION_RECORD::new(emu.ptr_size);
    record.ExceptionCode = code;
    record.ExceptionFlags = flags;
    record.ExceptionAddress = address;
    record.NumberParameters = count as u32;
    for (field, param) in record.ExceptionInformation.iter_mut().zip(params) {
        *field = param & mask;
    }
    record
}

pub fn read_record(emu: &mut WindowsEmulator, address: u64) -> Result<EXCEPTION_RECORD> {
    let mut record = EXCEPTION_RECORD::new(emu.ptr_size);
    emu.mem_cast(&mut record, address)?;
    Ok(record)
}

pub fn read_context(emu: &mut WindowsEmulator, address: u64) -> Result<Context> {
    let mut context = Context::new(emu.is_x64());
    let data = emu.mem_read(address, context.sizeof())?;
    context.cast(&data);
    Ok(context)
}

/// Continue the guest at `context` once the exception is handled.
pub fn resume_at(emu: &mut WindowsEmulator, context: Context) -> Result<HandlerResult> {
    emu.note_seh_resume(context.instruction_pointer());
    Ok(HandlerResult::Resume(context))
}

/// An exception that the emulator dispatches: its record and context, in guest memory.
pub struct Dispatch {
    pub context: u64,
    code: u32,
    flags: u32,
    address: u64,
    information: Vec<u64>,
    pc: Option<u64>,
    pointers: u64,
    is_reported: bool,
}

impl Dispatch {
    pub fn new(emu: &mut WindowsEmulator, record: u64, context: u64) -> Result<Self> {
        let fields = read_record(emu, record)?;
        // An exception that the code of an API raises has the pc of the API call, the same as the api event.
        let pc = match &emu.active_api_frame {
            Some(frame) => frame.borrow().call_pc,
            None => Some(fields.ExceptionAddress),
        };
        let mut pointers = emu.pack_ptr(record)?;
        pointers.extend(emu.pack_ptr(context)?);
        Ok(Self {
            context,
            code: fields.ExceptionCode,
            flags: fields.ExceptionFlags,
            address: fields.ExceptionAddress,
            information: fields.ExceptionInformation,
            pc,
            pointers: guest_callbacks::alloca(emu, &pointers)?,
            is_reported: false,
        })
    }

    /// Report the exception once, when the first handler receives it.
    pub fn offer(&mut self, emu: &mut WindowsEmulator, handler: u64) -> Result<()> {
        if self.is_reported {
            return Ok(());
        }
        let faulting_address = MEMORY_FAULTS.contains(&self.code).then(|| self.information[1]);
        let registers = read_context(emu, self.context)?.register_state();
        emu.record_exception(self.code, self.pc, handler, registers, faulting_address)?;
        self.is_reported = true;
        Ok(())
    }

    /// Offer the exception to the vectored handlers; return whether one continues execution.
    pub async fn vectored(&mut self, co: &mut Coroutine) -> Result<bool> {
        for handler in co.emu().get_veh_handlers() {
            self.offer(co.emu(), handler)?;
            let verdict = as_long(co.guest_call(handler, &[self.pointers]).await);
            if verdict == EXCEPTION_CONTINUE_EXECUTION {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Continue at the context, which handlers can change. An exception that is not continuable gives an error.
    pub fn resume(&self, emu: &mut WindowsEmulator) -> Result<HandlerResult> {
        if self.flags & EXCEPTION_NONCONTINUABLE != 0 {
            return Err(unhandled_exception(STATUS_NONCONTINUABLE_EXCEPTION, self.address, &[], self.pc));
        }
        let context = read_context(emu, self.context)?;
        resume_at(emu, context)
    }

    /// Offer an exception that no frame takes to the top-level filter.
    ///
    /// The sample sets the filter with SetUnhandledExceptionFilter. Windows calls the filter from the outermost frame of
    /// the thread. If the filter returns EXCEPTION_CONTINUE_EXECUTION, execution continues at the context. Otherwise the
    /// result is an unhandled exception.
    pub async fn unhandled(&mut self, co: &mut Coroutine) -> Result<HandlerResult> {
        let filter = co.emu().get_unhandled_exception_handler();
        if filter != 0 {
            self.offer(co.emu(), filter)?;
            let verdict = as_long(co.guest_call(filter, &[self.pointers]).await);
            if verdict == EXCEPTION_CONTINUE_EXECUTION {
                return self.resume(co.emu());
            }
        }
        Err(unhandled_exception(self.code, self.address, &self.information, self.pc))
    }
}

/// Dispatch an exception with the dispatcher of the architecture.
async fn dispatch_exception(co: &mut Coroutine, record: u64, context: u64) -> Result<HandlerResult> {
    if co.emu().is_x64() {
        seh64::dispatch_exception(co, record, context).await
    } else {
        seh32::dispatch_exception(co, record, context).await
    }
}

/// Dispatch a CPU exception as KiUserExceptionDispatcher does, on the stack of the faulting thread.
///
/// Return `false` if the dispatch fails before it calls a guest handler, for example when the thread has no handlers. If
/// the dispatch calls a handler and then no handler takes the exception, the run ends later with `error`, or with the
/// error of an unhandled exception when `error` is `None`.
pub fn dispatch_fault(
    emu: &mut WindowsEmulator,
    exception: CpuException,
    error: Option<CallbackError>,
) -> Result<bool> {
    let mut interrupted = emu.get_thread_context(None)?;
    let sp = interrupted.stack_pointer();
    interrupted.set_control(exception.pc, sp);
    if exception.code == ddk::STATUS_SINGLE_STEP {
        interrupted.set_eflags(interrupted.eflags() & !(TRAP_FLAG as u32));
    }
    // Handlers run with the trap flag clear
    let flags = emu.reg_read(X86_REG_EFLAGS);
    emu.reg_write(X86_REG_EFLAGS, flags & !TRAP_FLAG);

    guest_callbacks::drop_abandoned(emu, sp)?;
    let frame = Shared::new(GuestCallbackFrame { stack_pointer: sp, ..Default::default() });
    let result = guest_callbacks::start(emu, &frame, |mut co| {
        Box::pin(async move {
            let emu = co.emu();
            let context = guest_callbacks::alloca(emu, &interrupted.get_bytes())?;
            // An unwind through this frame continues at the fault
            guest_callbacks::set_interrupted_context(emu, context)?;
            let record = exception_record(emu, exception.code, 0, exception.address, &exception.params);
            let record = guest_callbacks::alloca(emu, &record.get_bytes())?;
            match dispatch_exception(&mut co, record, context).await {
                Err(unhandled) if is_unhandled_exception(&unhandled) => {
                    Err(error.map_or(unhandled, |error| EmuError::Callback(Box::new(error))))
                }
                result => result,
            }
        })
    });
    match result {
        Err(EmuError::Callback(_)) => {
            emu.get_running_run()?.borrow_mut().guest_callbacks.retain(|other| *other != frame);
            Ok(false)
        }
        result => result.map(|()| true),
    }
}

/// RaiseException: dispatch an exception at the caller of the API.
///
/// Windows ends the process when no handler takes the exception. The emulator returns 0 from RaiseException instead, so
/// emulation continues. A non-continuable exception still ends the run.
pub async fn raise_exception(
    co: &mut Coroutine,
    code: u32,
    flags: u32,
    params: &[u64],
) -> Result<HandlerResult> {
    match raise_in_caller(co, code, flags, params).await {
        Err(error) if is_unhandled_exception(&error) && flags & EXCEPTION_NONCONTINUABLE == 0 => {
            Ok(HandlerResult::Return(Some(0)))
        }
        result => result,
    }
}

/// Dispatch an exception at the caller of the API.
pub async fn raise_in_caller(
    co: &mut Coroutine,
    code: u32,
    flags: u32,
    params: &[u64],
) -> Result<HandlerResult> {
    let emu = co.emu();
    let context = guest_callbacks::caller_context(emu)?;
    let record = exception_record(emu, code, flags, context.instruction_pointer(), params);
    let record = guest_callbacks::alloca(emu, &record.get_bytes())?;
    let context = guest_callbacks::alloca(emu, &context.get_bytes())?;
    dispatch_exception(co, record, context).await
}

/// RtlRaiseException: set the address in the record of the caller to the caller, then dispatch the record.
pub async fn rtl_raise_exception(co: &mut Coroutine, record: u64) -> Result<HandlerResult> {
    let emu = co.emu();
    let context = guest_callbacks::caller_context(emu)?;
    let offset = EXCEPTION_RECORD::new(emu.ptr_size).offset_of("ExceptionAddress") as u64;
    emu.write_ptr(record.wrapping_add(offset), context.instruction_pointer())?;
    let context = guest_callbacks::alloca(emu, &context.get_bytes())?;
    dispatch_exception(co, record, context).await
}

/// RtlCaptureContext: write the context of the caller to `address`, with CONTEXT_FULL, and CONTEXT_SEGMENTS on x64.
pub fn capture_context(emu: &mut WindowsEmulator, address: u64) -> Result<()> {
    let mut context = guest_callbacks::caller_context(emu)?;
    context.set_flags(if context.is_amd64() {
        thread_context::CONTEXT_FULL_AMD64 | thread_context::CONTEXT_SEGMENTS
    } else {
        thread_context::CONTEXT_FULL_I386
    });
    emu.mem_write(address, &context.get_bytes())
}

/// RtlRestoreContext and NtContinue: continue at a context.
pub fn restore_context(emu: &mut WindowsEmulator, address: u64) -> Result<HandlerResult> {
    let context = read_context(emu, address)?;
    resume_at(emu, context)
}
