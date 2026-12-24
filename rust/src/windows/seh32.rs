//! x86 exception dispatch, modeled on RtlDispatchException and RtlUnwind of ntdll.
//!
//! The emulator gets the handlers from the chain of EXCEPTION_REGISTRATION_RECORDs at fs:[0].
//!
//! The API handlers, such as `rtl_unwind` and the MSVC language handlers, are coroutine handlers (see
//! `guest_callbacks`). `seh` has the code that x86 and x64 share.
//!
//! MSVC frames (_except_handler3, and the SEH4 frames of _except_handler4_common) add a scope table and a try level to
//! the registration record. The saved esp and the exception pointers of the frame are just below the record. Filters and
//! __finally blocks run with the ebp of the frame. An __except block runs with the ebp and esp of the frame.
//!
//! See http://www.openrce.org/articles/full_view/21
use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    windows::{
        guest_callbacks::{self, Coroutine, GuestCall, HandlerResult},
        seh::{self, STATUS_UNWIND, UNWINDING, as_long, read_context, resume_at},
        thread_context::Context,
        winemu::WindowsEmulator,
    },
    winenv::{
        arch::X86_REG_EBP,
        defs::windows::windows::{ExceptionContinueExecution, ExceptionContinueSearch},
    },
};

const END_OF_CHAIN: u64 = 0xFFFF_FFFF;

// An MSVC frame. The offsets are from the registration record, which is at ebp - 0x10.
//
//   struct CPPEH_RECORD {
//       DWORD SavedEsp;                         // -0x08
//       PEXCEPTION_POINTERS ExceptionPointers;  // -0x04
//       PVOID Next;                             // 0x00
//       PVOID ExceptionHandler;                 // 0x04
//       PVOID ScopeTable;                       // 0x08
//       DWORD TryLevel;                         // 0x0c
//   };
const SAVED_ESP: u64 = 0x08;
const EXCEPTION_POINTERS: u64 = 0x04;
const SCOPE_TABLE: u64 = 0x08;
const TRY_LEVEL: u64 = 0x0C;
const FRAME_POINTER: u64 = 0x10;

// Try levels outside of all scopes: -1 and -2
const TRYLEVEL_NONE_SEH3: u32 = 0xFFFF_FFFF;
const TRYLEVEL_NONE_SEH4: u32 = 0xFFFF_FFFE;
/// SEH4 scope tables start with GS and EH cookie offsets.
const SEH4_SCOPE_TABLE_HEADER: u64 = 0x10;

// The registration that the local unwind adds while a __finally block runs, as _local_unwind2 of the CRT.
//
//   struct {
//       PVOID Next;              // 0x00
//       PVOID ExceptionHandler;  // 0x04, _unwind_handler
//       DWORD TryLevel;          // 0x08, the enclosing level of the scope
//       PVOID Registration;      // 0x0c, the registration of the frame
//   };
const UNWIND_HANDLER: &str = "_unwind_handler";
const UNWIND_LEVEL: u64 = 0x08;
const UNWIND_REGISTRATION: u64 = 0x0C;

// The registration that ExecuteHandler2 of ntdll links at fs:[0] while it calls a handler.
//
//   struct {
//       PVOID Next;              // 0x00
//       PVOID ExceptionHandler;  // 0x04, the protector
//       PVOID EstablisherFrame;  // 0x08, the registration of the handler
//   };
const EXCEPTION_PROTECTOR: &str = "RtlpExceptionProtector";
const UNWIND_PROTECTOR: &str = "RtlpUnwindProtector";

fn pack_dwords(values: &[u64]) -> Vec<u8> {
    values.iter().flat_map(|value| (*value as u32).to_le_bytes()).collect()
}

/// Get the head of the registration chain of the thread, at fs:[0]. The chain is empty in kernel mode, where the
/// emulated thread has no TEB.
fn exception_list(emu: &mut WindowsEmulator) -> Result<u64> {
    if emu.is_kernel_mode {
        return Ok(0);
    }
    let Some(thread) = emu.get_current_thread() else { return Ok(0) };
    let mut thread = thread.borrow_mut();
    Ok(thread.get_teb(emu)?.object.NtTib.ExceptionList)
}

fn set_exception_list(emu: &mut WindowsEmulator, registration: u64) -> Result<()> {
    if emu.is_kernel_mode {
        return Ok(());
    }
    let Some(thread) = emu.get_current_thread() else { crate::bail!(Value, "no thread runs") };
    let mut thread = thread.borrow_mut();
    let teb = thread.get_teb(emu)?;
    teb.object.NtTib.ExceptionList = registration;
    teb.write_back(emu)
}

/// A walk over the records on the chain at fs:[0].
///
/// The walk ends at a record that the emulator cannot read, as Windows ends it at a record outside the stack.
struct Registrations {
    registration: u64,
    count: usize,
}

impl Registrations {
    fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        Ok(Self { registration: exception_list(emu)?, count: 0 })
    }

    /// Get the registration, next registration and handler of the next record.
    fn next(&mut self, emu: &mut WindowsEmulator) -> Option<(u64, u64, u64)> {
        let registration = self.registration;
        if self.count == seh::MAX_FRAMES || registration == 0 || registration == END_OF_CHAIN {
            return None;
        }
        self.count += 1;
        let next = emu.read_u64(registration).ok()?;
        self.registration = next & 0xFFFF_FFFF;
        Some((registration, self.registration, next >> 32))
    }
}

/// Build a call of an exception handler in a frame like the one that ExecuteHandler2 leaves.
///
/// The frame has a registration with the protector as its handler, the saved EBP, a return address, then the arguments.
/// The registration is at fs:[0], and EBP points to the saved EBP. Some handlers, such as the Borland C++ handlers, read
/// the arguments through EBP. Some packers read the Next field of the registration at fs:[0] to find their own
/// registration.
fn call_handler(
    emu: &mut WindowsEmulator,
    handler: u64,
    args: [u64; 4],
    protector: &str,
) -> Result<GuestCall> {
    let [record, registration, context, dispatcher_context] = args;
    let protector_handler = emu.add_callback("ntdll", protector)?;
    let ebp = emu.reg_read(X86_REG_EBP);
    let next = exception_list(emu)?;
    let frame =
        [next, protector_handler, registration, ebp, 0, record, registration, context, dispatcher_context];
    let node = guest_callbacks::alloca(emu, &pack_dwords(&frame))?;
    set_exception_list(emu, node)?;
    Ok(GuestCall { function: handler, args: args.to_vec(), registers: vec![(X86_REG_EBP, node + 12)] })
}

/// Unlink the registration of `call_handler` when the handler returns, as ExecuteHandler2 does.
fn unlink_protector(emu: &mut WindowsEmulator) -> Result<()> {
    let node = exception_list(emu)?;
    let next = emu.read_u32(node)?;
    set_exception_list(emu, next as u64)
}

/// RtlDispatchException: offer the exception to vectored handlers, then along the registration chain.
pub async fn dispatch_exception(co: &mut Coroutine, record: u64, context: u64) -> Result<HandlerResult> {
    let mut exception = seh::Dispatch::new(co.emu(), record, context)?;
    if exception.vectored(co).await? {
        return exception.resume(co.emu());
    }

    let dispatcher_context = guest_callbacks::alloca(co.emu(), &[0; 4])?;
    let mut registrations = Registrations::new(co.emu())?;
    while let Some((registration, _, handler)) = registrations.next(co.emu()) {
        exception.offer(co.emu(), handler)?;
        let args = [record, registration, context, dispatcher_context];
        let call = call_handler(co.emu(), handler, args, EXCEPTION_PROTECTOR)?;
        let disposition = co.call(call).await;
        unlink_protector(co.emu())?;
        if disposition == ExceptionContinueExecution as u64 {
            return exception.resume(co.emu());
        }
    }
    exception.unhandled(co).await
}

/// Call the handlers of the registrations above `target_frame` to unwind, and unlink them.
///
/// A `target_frame` of 0 unwinds them all.
async fn unwind_registrations(co: &mut Coroutine, target_frame: u64, record: u64) -> Result<()> {
    let emu = co.emu();
    let mut fields = if record != 0 {
        seh::read_record(emu, record)?
    } else {
        seh::exception_record(emu, STATUS_UNWIND, 0, 0, &[])
    };
    fields.ExceptionFlags |= if target_frame != 0 { seh::EXCEPTION_UNWINDING } else { UNWINDING };
    let record = guest_callbacks::alloca(emu, &fields.get_bytes())?;
    let context = emu.get_thread_context(None)?;
    let context = guest_callbacks::alloca(emu, &context.get_bytes())?;
    let dispatcher_context = guest_callbacks::alloca(emu, &[0; 4])?;

    let mut registrations = Registrations::new(emu)?;
    while let Some((registration, next_registration, handler)) = registrations.next(co.emu()) {
        // Registrations are in stack order, so a registration above the target shows that the target is not on the chain
        if target_frame != 0 && registration >= target_frame {
            break;
        }
        let args = [record, registration, context, dispatcher_context];
        let call = call_handler(co.emu(), handler, args, UNWIND_PROTECTOR)?;
        co.call(call).await;
        set_exception_list(co.emu(), next_registration)?;
    }
    Ok(())
}

/// Unwind the registrations above `target_frame`, then return to the caller.
///
/// The caller is a handler that takes the exception and continues in its frame.
pub async fn rtl_unwind(
    co: &mut Coroutine,
    target_frame: u64,
    record: u64,
    return_value: u64,
) -> Result<HandlerResult> {
    // Read the caller before the first guest call
    let mut caller = guest_callbacks::caller_context(co.emu())?;
    unwind_registrations(co, target_frame, record).await?;
    caller.set_return_value(return_value);
    resume_at(co.emu(), caller)
}

/// The scopes of an MSVC frame, from its registration record.
struct MsvcFrame {
    registration: u64,
    ebp: u64,
    scope_table: u64,
    none: u32,
}

impl MsvcFrame {
    fn new(registration: u64, scope_table: u64, none: u32) -> Self {
        Self { registration, ebp: registration.wrapping_add(FRAME_POINTER), scope_table, none }
    }

    fn try_level(&self, emu: &mut WindowsEmulator) -> Result<u32> {
        emu.read_u32(self.registration.wrapping_add(TRY_LEVEL))
    }

    fn set_try_level(&self, emu: &mut WindowsEmulator, level: u32) -> Result<()> {
        emu.write_u32(self.registration.wrapping_add(TRY_LEVEL), level)
    }

    /// Get the enclosing level, filter (0 for a __finally) and handler of a scope.
    fn scope(&self, emu: &mut WindowsEmulator, level: u32) -> Result<(u32, u64, u64)> {
        let address = self.scope_table.wrapping_add(12 * level as u64);
        let [enclosing, filter, handler] =
            [emu.read_u32(address)?, emu.read_u32(address + 4)?, emu.read_u32(address + 8)?];
        Ok((enclosing, filter as u64, handler as u64))
    }

    /// Get the call of a filter or __finally block, which runs with the ebp of the frame.
    fn call(&self, function: u64) -> GuestCall {
        GuestCall { function, args: Vec::new(), registers: vec![(X86_REG_EBP, self.ebp)] }
    }

    /// Leave the scopes inside the stop level, running their __finally blocks.
    async fn local_unwind(&self, co: &mut Coroutine, stop: u32) -> Result<()> {
        let mut node = 0;
        // A scope table can be corrupt
        for _ in 0..seh::MAX_FRAMES {
            let emu = co.emu();
            let level = self.try_level(emu)?;
            if level == self.none || level == stop {
                break;
            }
            let (enclosing, filter, handler) = self.scope(emu, level)?;
            self.set_try_level(emu, enclosing)?;
            if filter == 0 {
                if node == 0 {
                    let unwind_handler = emu.add_callback("msvcrt", UNWIND_HANDLER)?;
                    let next = exception_list(emu)?;
                    let data = pack_dwords(&[next, unwind_handler, 0, self.registration]);
                    node = guest_callbacks::alloca(emu, &data)?;
                    set_exception_list(emu, node)?;
                }
                emu.write_u32(node + UNWIND_LEVEL, enclosing)?;
                co.call(self.call(handler)).await;
            }
        }
        if node != 0 {
            let next = co.emu().read_u32(node)?;
            set_exception_list(co.emu(), next as u64)?;
        }
        Ok(())
    }
}

/// Get the result of _abnormal_termination: whether the caller is a __finally block that `local_unwind` runs.
///
/// As in the CRT, the newest registration at fs:[0] must be the one that `local_unwind` adds, and the try level of the
/// frame must be the level in that registration. A function that the block calls adds a registration, and a __try in the
/// block changes the try level.
pub fn is_abnormal_termination(emu: &mut WindowsEmulator) -> Result<bool> {
    let Some((node, _, handler)) = Registrations::new(emu)?.next(emu) else { return Ok(false) };
    if emu.api_registry.get_entry(handler).is_none_or(|entry| &*entry.borrow().name() != UNWIND_HANDLER) {
        return Ok(false);
    }
    let registration = emu.read_u32(node + UNWIND_REGISTRATION)? as u64;
    Ok(emu.read_u32(registration + TRY_LEVEL)? == emu.read_u32(node + UNWIND_LEVEL)?)
}

/// The language handler of MSVC frames: run filters, or __finally blocks when unwinding.
async fn msvc_handler(
    co: &mut Coroutine,
    frame: MsvcFrame,
    record: u64,
    context: u64,
) -> Result<HandlerResult> {
    let disposition = |disposition: u32| Ok(HandlerResult::Return(Some(disposition as u64)));
    let emu = co.emu();
    let flags = emu.read_u32(record.wrapping_add(4))?;
    if flags & UNWINDING != 0 {
        frame.local_unwind(co, frame.none).await?;
        return disposition(ExceptionContinueSearch);
    }

    let pointers = guest_callbacks::alloca(emu, &pack_dwords(&[record, context]))?;
    emu.write_u32(frame.registration.wrapping_sub(EXCEPTION_POINTERS), pointers as u32)?;
    let mut level = frame.try_level(emu)?;
    // A scope table can be corrupt
    for _ in 0..seh::MAX_FRAMES {
        if level == frame.none {
            break;
        }
        let (enclosing, filter, handler) = frame.scope(co.emu(), level)?;
        if filter != 0 {
            let verdict = as_long(co.call(frame.call(filter)).await);
            if verdict < 0 {
                return disposition(ExceptionContinueExecution);
            }
            if verdict > 0 {
                unwind_registrations(co, frame.registration, record).await?;
                frame.local_unwind(co, level).await?;
                let emu = co.emu();
                frame.set_try_level(emu, enclosing)?;
                let mut context = read_context(emu, context)?;
                let esp = emu.read_u32(frame.registration.wrapping_sub(SAVED_ESP))?;
                if let Context::I386(context) = &mut context {
                    context.Ebp = frame.ebp as u32;
                    context.Esp = esp;
                    context.Eip = handler as u32;
                }
                return resume_at(emu, context);
            }
        }
        level = enclosing;
    }
    disposition(ExceptionContinueSearch)
}

/// _except_handler3.
pub async fn except_handler3(
    co: &mut Coroutine,
    record: u64,
    registration: u64,
    context: u64,
) -> Result<HandlerResult> {
    let scope_table = co.emu().read_u32(registration.wrapping_add(SCOPE_TABLE))? as u64;
    msvc_handler(co, MsvcFrame::new(registration, scope_table, TRYLEVEL_NONE_SEH3), record, context).await
}

/// _except_handler4_common: SEH4 XORs the scope table pointer with the security cookie.
///
/// The emulator does not check the cookies.
pub async fn except_handler4_common(
    co: &mut Coroutine,
    cookie: u64,
    record: u64,
    registration: u64,
    context: u64,
) -> Result<HandlerResult> {
    let emu = co.emu();
    let scope_table = emu.read_u32(registration.wrapping_add(SCOPE_TABLE))? ^ emu.read_u32(cookie)?;
    let scope_table = scope_table as u64 + SEH4_SCOPE_TABLE_HEADER;
    msvc_handler(co, MsvcFrame::new(registration, scope_table, TRYLEVEL_NONE_SEH4), record, context).await
}
