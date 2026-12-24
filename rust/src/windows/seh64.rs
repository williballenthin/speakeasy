//! x64 exception dispatch, modeled on RtlDispatchException and RtlUnwindEx of ntdll.
//!
//! The emulator gets the handlers from the unwind data of the frames on the stack.
//!
//! The API handlers, such as `rtl_unwind_ex` and `c_specific_handler`, are coroutine handlers (see `guest_callbacks`). A
//! coroutine handler calls each vectored handler, language handler, filter and __finally block, and gets the return value
//! of the call. `seh` has the code that x86 and x64 share.
//!
//! The emulator puts the data that guest handlers see (EXCEPTION_RECORD, CONTEXT, DISPATCHER_CONTEXT) on the guest stack
//! below the frame of the handler, as Windows does.
//!
//! See https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64
use crate::{
    emu_struct,
    emu_struct::EmuStruct,
    errors::Result,
    windows::{
        common as winemu,
        guest_callbacks::{self, Coroutine, HandlerResult},
        seh::{
            self, EXCEPTION_TARGET_UNWIND, EXCEPTION_UNWINDING, STATUS_UNWIND, UNWINDING, as_long,
            read_context, resume_at,
        },
        thread_context::Context,
        unwind::{self, FrameInfo, FunctionTable, RuntimeFunction},
        winemu::WindowsEmulator,
    },
    winenv::defs::windows::windows::{
        CONTEXT64, EXCEPTION_EXECUTE_HANDLER, ExceptionContinueExecution, ExceptionContinueSearch,
    },
};

const STATUS_INVALID_UNWIND_TARGET: u32 = 0xC0000029;

emu_struct! {
    pub struct DISPATCHER_CONTEXT {
        ControlPc: u64,
        ImageBase: u64,
        FunctionEntry: u64,
        EstablisherFrame: u64,
        TargetIp: u64,
        ContextRecord: u64,
        LanguageHandler: u64,
        HandlerData: u64,
        HistoryTable: u64,
        ScopeIndex: u32,
        Fill0: u32,
    }
}

const SCOPE_INDEX_OFFSET: u64 = 9 * 8;

/// Get the unwind data of the function at `pc`, like RtlLookupFunctionEntry.
///
/// The function gets the data from a loaded image, or else from a table that the sample added at runtime. The emulator
/// does not call the callbacks of callback tables, so their functions unwind as leaf functions.
pub fn find_function(emu: &mut WindowsEmulator, pc: u64) -> Result<Option<RuntimeFunction>> {
    if let Some(module) = emu.get_module_from_addr(pc) {
        let base = module.borrow().base;
        let function =
            unwind::lookup_function_entry(&mut |address, size| emu.mem_read(address, size), base, pc)?;
        if function.is_some() {
            return Ok(function);
        }
    }
    for table in emu.get_function_tables() {
        if table.begin <= pc && pc < table.end && table.callback == 0 {
            return unwind::search_function_table(
                &mut |address, size| emu.mem_read(address, size),
                &table,
                pc,
            );
        }
    }
    Ok(None)
}

/// A walk over the frames of a context.
///
/// At the return address of a guest callback, the walk restores the guest state that the guest callback interrupted. So a
/// walk from a handler continues into the frames that raised the exception, as a walk through KiUserExceptionDispatcher
/// does on Windows.
///
/// If the guest callback belongs to an unwind, the walk continues at the frame that the unwind was at, after the scopes
/// that the unwind already left. This is a collided unwind.
struct Frames {
    /// The context of the caller of the frame that `next` gave last.
    context: CONTEXT64,
    /// The first scope to examine in the frame that `next` gave last.
    scope_index: u32,
    handler_type: u32,
    count: usize,
}

impl Frames {
    fn new(context: CONTEXT64, handler_type: u32) -> Self {
        Self { context, scope_index: 0, handler_type, count: 0 }
    }

    /// Get the context, function and frame info of the next frame with unwind data.
    fn next(&mut self, emu: &mut WindowsEmulator) -> Result<Option<(CONTEXT64, RuntimeFunction, FrameInfo)>> {
        self.scope_index = 0;
        while self.count < seh::MAX_FRAMES {
            self.count += 1;
            let context = &mut self.context;
            let pc = context.Rip;
            if pc == winemu::GUEST_CALLBACK_RETURN_ADDR {
                if let Some(dispatcher) = guest_callbacks::unwind_frame(emu, context)? {
                    let mut fields = DISPATCHER_CONTEXT::new(8);
                    emu.mem_cast(&mut fields, dispatcher)?;
                    emu.mem_cast(context, fields.ContextRecord)?;
                    self.scope_index = fields.ScopeIndex;
                }
                continue;
            }
            if pc == 0
                || (winemu::EMU_RESERVED..winemu::EMU_RESERVED_END).contains(&pc)
                || Some(pc) == emu.thread_return_addr
            {
                return Ok(None);
            }
            let frame_context = context.clone();
            // A corrupt stack or unwind data ends the walk
            let Ok(function) = find_function(emu, pc) else { return Ok(None) };
            let mut read = |address, size| emu.mem_read(address, size);
            let Some(function) = function else {
                if unwind::unwind_leaf(&mut read, context).is_err() {
                    return Ok(None);
                }
                continue;
            };
            let info = unwind::virtual_unwind(&mut read, &function, pc, context, self.handler_type);
            return Ok(info.ok().map(|info| (frame_context, function, info)));
        }
        Ok(None)
    }
}

fn dispatcher_context(
    function: &RuntimeFunction,
    frame_context: &CONTEXT64,
    info: &FrameInfo,
    context: u64,
    target_ip: u64,
    scope_index: u32,
) -> Vec<u8> {
    let mut fields = DISPATCHER_CONTEXT::new(8);
    fields.ControlPc = frame_context.Rip;
    fields.ImageBase = function.image_base;
    fields.FunctionEntry = function.address;
    fields.EstablisherFrame = info.establisher_frame;
    fields.TargetIp = target_ip;
    fields.ContextRecord = context;
    fields.LanguageHandler = info.handler;
    fields.HandlerData = info.handler_data;
    fields.ScopeIndex = scope_index;
    fields.get_bytes()
}

/// Get the x64 CONTEXT of a context.
fn into_amd64(context: Context) -> Result<CONTEXT64> {
    match context {
        Context::Amd64(context) => Ok(*context),
        Context::I386(_) => crate::bail!(Value, "the context is not an x64 context"),
    }
}

/// RtlUnwindEx: unwind from the caller of the API.
pub async fn rtl_unwind_ex(
    co: &mut Coroutine,
    target_frame: u64,
    target_ip: u64,
    record: u64,
    return_value: u64,
) -> Result<HandlerResult> {
    let caller = into_amd64(guest_callbacks::caller_context(co.emu())?)?;
    unwind_to(co, caller, target_frame, target_ip, record, return_value).await
}

/// RtlDispatchException: offer the exception to vectored, then frame-based handlers.
pub async fn dispatch_exception(co: &mut Coroutine, record: u64, context: u64) -> Result<HandlerResult> {
    let mut exception = seh::Dispatch::new(co.emu(), record, context)?;
    if exception.vectored(co).await? {
        return exception.resume(co.emu());
    }

    let emu = co.emu();
    let start = into_amd64(read_context(emu, context)?)?;
    let unwound = guest_callbacks::alloca(emu, &start.get_bytes())?;
    let dispatcher = guest_callbacks::alloca(emu, &DISPATCHER_CONTEXT::new(8).get_bytes())?;
    let mut frames = Frames::new(start, unwind::UNW_FLAG_EHANDLER);
    while let Some((frame_context, function, info)) = frames.next(co.emu())? {
        if info.handler == 0 {
            continue;
        }
        let emu = co.emu();
        emu.mem_write(unwound, &frames.context.get_bytes())?;
        let data = dispatcher_context(&function, &frame_context, &info, unwound, 0, frames.scope_index);
        emu.mem_write(dispatcher, &data)?;
        exception.offer(emu, info.handler)?;
        let args = [record, info.establisher_frame, context, dispatcher];
        let disposition = co.guest_call(info.handler, &args).await;
        if disposition == ExceptionContinueExecution as u64 {
            return exception.resume(co.emu());
        }
        // Other dispositions, also ExceptionNestedException, continue the search
    }
    exception.unhandled(co).await
}

/// Walk up from `context` and call the termination handlers, as RtlUnwindEx does.
///
/// Then resume the target frame at `target_ip` with `return_value` in rax. A walk that does not find `target_frame` gives
/// an unhandled exception.
async fn unwind_to(
    co: &mut Coroutine,
    context: CONTEXT64,
    target_frame: u64,
    target_ip: u64,
    record: u64,
    return_value: u64,
) -> Result<HandlerResult> {
    let emu = co.emu();
    let mut fields = if record != 0 {
        seh::read_record(emu, record)?
    } else {
        seh::exception_record(emu, STATUS_UNWIND, 0, context.Rip, &[])
    };
    fields.ExceptionFlags |= if target_frame != 0 { EXCEPTION_UNWINDING } else { UNWINDING };
    let record = guest_callbacks::alloca(emu, &fields.get_bytes())?;
    let unwound = guest_callbacks::alloca(emu, &context.get_bytes())?;
    let dispatcher = guest_callbacks::alloca(emu, &DISPATCHER_CONTEXT::new(8).get_bytes())?;
    guest_callbacks::set_unwind_dispatcher(emu, dispatcher)?;

    let mut frames = Frames::new(context, unwind::UNW_FLAG_UHANDLER);
    while let Some((mut frame_context, function, info)) = frames.next(co.emu())? {
        let is_target = info.establisher_frame == target_frame;
        if info.handler != 0 {
            let emu = co.emu();
            if is_target {
                fields.ExceptionFlags |= EXCEPTION_TARGET_UNWIND;
                emu.mem_write(record, &fields.get_bytes())?;
            }
            emu.mem_write(unwound, &frame_context.get_bytes())?;
            let data =
                dispatcher_context(&function, &frame_context, &info, unwound, target_ip, frames.scope_index);
            emu.mem_write(dispatcher, &data)?;
            co.guest_call(info.handler, &[record, info.establisher_frame, unwound, dispatcher]).await;
        }
        if is_target {
            frame_context.Rip = target_ip;
            frame_context.Rax = return_value;
            return resume_at(co.emu(), Context::Amd64(Box::new(frame_context)));
        }
    }
    Err(seh::unhandled_exception(STATUS_INVALID_UNWIND_TARGET, target_ip, &[], None))
}

/// A SCOPE_TABLE record.
#[derive(Clone, Copy)]
struct Scope {
    begin: u64,
    end: u64,
    /// The filter or the __finally block.
    handler: u64,
    /// The __except block, or 0 for a __finally.
    target: u64,
}

/// __C_specific_handler: the language handler for MSVC __try/__except/__finally.
pub async fn c_specific_handler(
    co: &mut Coroutine,
    record: u64,
    establisher_frame: u64,
    context: u64,
    dispatcher: u64,
) -> Result<HandlerResult> {
    let emu = co.emu();
    // Where an unwind starts; read before the first guest call
    let caller = into_amd64(guest_callbacks::caller_context(emu)?)?;
    let header = emu.read_u64(record)?;
    let (code, flags) = (header as u32, (header >> 32) as u32);
    let mut dc = DISPATCHER_CONTEXT::new(8);
    emu.mem_cast(&mut dc, dispatcher)?;
    let image_base = dc.ImageBase;
    let count = emu.read_u32(dc.HandlerData)? as usize;
    let data = emu.mem_read(dc.HandlerData.wrapping_add(4), 16 * count)?;
    let scopes: Vec<Scope> = data
        .as_chunks::<16>()
        .0
        .iter()
        .map(|record| {
            let field = |i: usize| {
                u32::from_le_bytes([record[i], record[i + 1], record[i + 2], record[i + 3]]) as u64
            };
            Scope { begin: field(0), end: field(4), handler: field(8), target: field(12) }
        })
        .collect();
    let first = dc.ScopeIndex as usize;
    // A pc below the image is in no scope
    let get_rva = |address: u64| address.checked_sub(image_base).unwrap_or(u64::MAX);
    let pc = get_rva(dc.ControlPc);
    let disposition = |disposition: u32| Ok(HandlerResult::Return(Some(disposition as u64)));

    if flags & UNWINDING == 0 {
        let pointers = [record.to_le_bytes(), context.to_le_bytes()].concat();
        let pointers = guest_callbacks::alloca(emu, &pointers)?;
        for scope in scopes.iter().skip(first) {
            if !(scope.begin <= pc && pc < scope.end && scope.target != 0) {
                continue;
            }
            let verdict = if scope.handler == EXCEPTION_EXECUTE_HANDLER as u64 {
                EXCEPTION_EXECUTE_HANDLER
            } else {
                as_long(
                    co.guest_call(image_base.wrapping_add(scope.handler), &[pointers, establisher_frame])
                        .await,
                )
            };
            if verdict < 0 {
                return disposition(ExceptionContinueExecution);
            }
            if verdict > 0 {
                let target_ip = image_base.wrapping_add(scope.target);
                return unwind_to(co, caller, establisher_frame, target_ip, record, code as u64).await;
            }
        }
        return disposition(ExceptionContinueSearch);
    }

    let target_pc = get_rva(dc.TargetIp);
    for (index, scope) in scopes.iter().enumerate().skip(first) {
        if !(scope.begin <= pc && pc < scope.end) {
            continue;
        }
        let contains_target = |other: &Scope| {
            other.begin <= target_pc
                && target_pc < other.end
                && other.handler == scope.handler
                && other.target == scope.target
        };
        if flags & EXCEPTION_TARGET_UNWIND != 0 && scopes.iter().any(contains_target) {
            // The scope also contains the target, so the unwind does not leave the scope
            break;
        }
        // A __finally
        if scope.target == 0 {
            co.emu().write_u32(dispatcher.wrapping_add(SCOPE_INDEX_OFFSET), index as u32 + 1)?;
            // AbnormalTermination() is TRUE
            co.guest_call(image_base.wrapping_add(scope.handler), &[1, establisher_frame]).await;
        }
    }
    disposition(ExceptionContinueSearch)
}

// API implementations that kernel32 and ntdll share

/// RtlLookupFunctionEntry.
pub fn lookup_function_entry(emu: &mut WindowsEmulator, pc: u64, image_base_out: u64) -> Result<u64> {
    let Some(function) = find_function(emu, pc)? else { return Ok(0) };
    if image_base_out != 0 {
        emu.write_ptr(image_base_out, function.image_base)?;
    }
    Ok(function.address)
}

/// RtlVirtualUnwind: unwind the CONTEXT at `context` by one frame, and return the handler of the frame.
#[allow(clippy::too_many_arguments)]
pub fn virtual_unwind(
    emu: &mut WindowsEmulator,
    handler_type: u32,
    image_base: u64,
    pc: u64,
    entry: u64,
    context: u64,
    handler_data_out: u64,
    frame_out: u64,
) -> Result<u64> {
    let function =
        unwind::read_runtime_function(&mut |address, size| emu.mem_read(address, size), image_base, entry)?;
    let mut fields = into_amd64(read_context(emu, context)?)?;
    let mut read = |address, size| emu.mem_read(address, size);
    let info = unwind::virtual_unwind(&mut read, &function, pc, &mut fields, handler_type)?;
    emu.mem_write(context, &fields.get_bytes())?;
    emu.write_ptr(handler_data_out, info.handler_data)?;
    emu.write_ptr(frame_out, info.establisher_frame)?;
    Ok(info.handler)
}

/// RtlAddFunctionTable.
pub fn add_function_table(emu: &mut WindowsEmulator, table: u64, count: u64, base: u64) -> Result<bool> {
    let entries =
        unwind::read_function_table(&mut |address, size| emu.mem_read(address, size), table, count)?;
    let begin = entries.iter().map(|entry| entry.0 as u64).min();
    let end = entries.iter().map(|entry| entry.1 as u64).max();
    let (Some(begin), Some(end)) = (begin, end) else { return Ok(false) };
    emu.add_function_table(FunctionTable {
        identifier: table,
        base,
        begin: base.wrapping_add(begin),
        end: base.wrapping_add(end),
        count,
        callback: 0,
    });
    Ok(true)
}

/// RtlInstallFunctionTableCallback.
pub fn install_function_table_callback(
    emu: &mut WindowsEmulator,
    identifier: u64,
    base: u64,
    length: u64,
    callback: u64,
) -> bool {
    // The low bits mark a callback table
    if identifier & 3 != 3 {
        return false;
    }
    emu.add_function_table(FunctionTable {
        identifier,
        base,
        begin: base,
        end: base.wrapping_add(length),
        count: 0,
        callback,
    });
    true
}

/// RtlDeleteFunctionTable.
pub fn delete_function_table(emu: &mut WindowsEmulator, identifier: u64) -> bool {
    emu.remove_function_table(identifier)
}
