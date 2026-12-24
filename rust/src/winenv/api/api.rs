//! The API handler interface, and the functions that the handlers of all modules share.
//!
//! A handler module has one type for each emulated DLL. The handlers are associated functions of the type, and
//! `#[api_handler]` collects them into the tables of `ApiHandler`. The functions here take the emulator as the first
//! parameter, and they have the names of the methods of the Python class `ApiHandler`.
use std::{cell::RefCell, rc::Rc, sync::LazyLock};

use regex::{Captures, Regex};

use crate::{
    bail,
    common::{PERM_MEM_EXEC, PERM_MEM_NONE, PERM_MEM_READ, PERM_MEM_RWX, PERM_MEM_WRITE},
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::{ALLOCATION_GRANULARITY, MapOptions, PAGE_SIZE},
    profiler::{GuestCallbackFrame, ProcessEventDetails, Run},
    profiler_events::{ApiArg, ApiArgType, EventType},
    pyutil::{
        format::{Conversion, float_hex},
        number::parse_int,
    },
    report::RunType,
    report_types::WideInt,
    shared::Shared,
    windows::{
        fileman::{File, FileManager},
        guest_callbacks::{Coroutine, HandlerFuture, HandlerResult},
        loaders::get_prot_string,
        objman::Process,
        regman::RegistryManager,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{sigdb, sigfmt},
        codepage::{decode_ansi, decode_utf16, encode_ansi, encode_utf16},
        defs::{
            enums::{PAGE_PROTECTION_FLAGS as PAGE, REG_CREATE_KEY_DISPOSITION, REG_SAM_FLAGS},
            lookup::decode_flags,
            nt::{ddk, ntoskrnl as ntos},
            windows::windows as windefs,
        },
    },
};

static FORMAT_SPEC: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(concat!(
        r"%(?P<flags>[-+ #0]*)(?P<width>\*|\d+)?(?:\.(?P<precision>\*|\d*))?",
        r"(?P<length>hh|h|ll|l|L|I64|I32|I|q|z|j|t|w)?(?P<conv>[diouxXeEfFgGaAcCsSpPnZ%])",
    ))
    .expect("the pattern is valid")
});
const MAX_FORMAT_FIELD: usize = 0x10000;
const VIRTUAL_ALLOC_TAGS: [&str; 2] = ["api.VirtualAlloc", "api.ZwAllocateVirtualMemory"];

/// The return value of an API. `None` leaves the return register as it is.
pub type ReturnValue = Option<u64>;

/// A type that an API handler can return.
pub trait IntoHandlerResult {
    fn into_handler_result(self) -> HandlerResult;
}

impl IntoHandlerResult for HandlerResult {
    fn into_handler_result(self) -> HandlerResult {
        self
    }
}

impl IntoHandlerResult for ReturnValue {
    fn into_handler_result(self) -> HandlerResult {
        HandlerResult::Return(self)
    }
}

impl IntoHandlerResult for () {
    fn into_handler_result(self) -> HandlerResult {
        HandlerResult::Return(None)
    }
}

macro_rules! into_handler_result {
    ($($type:ty as $wide:ty),*) => {$(
        impl IntoHandlerResult for $type {
            fn into_handler_result(self) -> HandlerResult {
                HandlerResult::Return(Some(self as $wide as u64))
            }
        }
    )*};
}

into_handler_result!(
    bool as u64,
    u8 as u64,
    u16 as u64,
    u32 as u64,
    u64 as u64,
    usize as u64,
    i32 as i64,
    i64 as i64
);

/// The code of a handler.
#[derive(Clone, Copy)]
pub enum HandlerFunction {
    Direct(fn(&mut WindowsEmulator, &[u64], &ApiContext) -> Result<HandlerResult>),
    /// A handler that calls guest functions (see `guest_callbacks`).
    Coroutine(fn(Coroutine, Vec<u64>, ApiContext) -> HandlerFuture),
}

/// The handler of an exported function.
pub struct FunctionHook {
    pub name: &'static str,
    pub function: HandlerFunction,
    pub argc: usize,
    pub conv: u32,
    pub ordinal: Option<u32>,
}

/// The handler of an exported variable. It writes the initial value at an address, and returns the address.
pub struct DataHook {
    pub name: &'static str,
    pub function: fn(&mut WindowsEmulator, u64) -> Result<u64>,
}

/// The API handlers of one emulated DLL, or a set of handlers that DLLs share.
pub trait ApiHandler {
    const NAME: &'static str;

    fn functions() -> &'static [FunctionHook];
    fn data() -> &'static [DataHook];
}

#[derive(Debug)]
struct Arguments {
    args: Vec<ApiArg>,
    signature: Option<&'static sigdb::FuncSig>,
    discard: bool,
}

/// The arguments of an API call.
///
/// If the emulator can use the signature of the API, there is one entry for each parameter, and a handler gets an entry
/// by parameter name or index. Else there is one entry for each argument slot, and a handler gets an entry by slot
/// index. A name or index without an entry gives a detached argument. The report does not record changes to a detached
/// argument, so a missing signature does not stop emulation.
#[derive(Clone, Debug)]
pub struct HandlerArgs(Rc<RefCell<Arguments>>);

impl HandlerArgs {
    fn new(args: Vec<ApiArg>, signature: Option<&'static sigdb::FuncSig>, discard: bool) -> Self {
        Self(Rc::new(RefCell::new(Arguments { args, signature, discard })))
    }

    /// Make the arguments from the rendered values of the signature parameters.
    ///
    /// # Errors
    /// `Value`: if the slots do not match the slots that the signature uses.
    pub fn from_signature(
        signature: &'static sigdb::FuncSig,
        ptr_size: usize,
        rendered: &[sigfmt::RenderedArg],
        slots: &[u64],
    ) -> Result<Self> {
        let args = sigfmt::get_call_args(signature, ptr_size, rendered, slots)?;
        Ok(Self::new(args, Some(signature), false))
    }

    pub fn from_slots(slots: &[u64]) -> Self {
        Self::new(sigfmt::get_slot_args(slots), None, false)
    }

    pub fn len(&self) -> usize {
        self.0.borrow().args.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Get the argument at an index.
    pub fn at(&self, index: usize) -> HandlerArg<'_> {
        let index = Some(index).filter(|index| *index < self.len());
        if index.is_none() {
            log::debug!("no argument at the index");
        }
        HandlerArg { args: self, index }
    }

    /// Get the argument of a parameter name.
    pub fn get(&self, name: &str) -> HandlerArg<'_> {
        let index = self
            .0
            .borrow()
            .signature
            .and_then(|signature| signature.params.iter().position(|param| &*param.name == name));
        if index.is_none() {
            log::debug!("no argument named {name}");
        }
        HandlerArg { args: self, index }
    }

    /// Add an argument without a raw value, such as the output of a printf call.
    pub fn append(&self, display: &str) {
        self.append_typed(display, ApiArgType::Text);
    }

    pub fn append_typed(&self, display: &str, r#type: ApiArgType) {
        let mut arguments = self.0.borrow_mut();
        if !arguments.discard {
            arguments.args.push(ApiArg { name: None, r#type, value: None, display: display.to_owned() });
        }
    }

    pub fn clear(&self) {
        let mut arguments = self.0.borrow_mut();
        arguments.args.clear();
        arguments.signature = None;
    }

    pub fn get_report_args(&self) -> Vec<ApiArg> {
        self.0.borrow().args.clone()
    }
}

/// A text for `HandlerArg::set_display`, or no text, for example from a lookup that failed.
pub trait DisplayText {
    fn display_text(&self) -> Option<&str>;
}

impl DisplayText for str {
    fn display_text(&self) -> Option<&str> {
        Some(self)
    }
}

impl DisplayText for String {
    fn display_text(&self) -> Option<&str> {
        Some(self)
    }
}

impl<T: DisplayText + ?Sized> DisplayText for &T {
    fn display_text(&self) -> Option<&str> {
        (**self).display_text()
    }
}

impl<T: DisplayText> DisplayText for Option<T> {
    fn display_text(&self) -> Option<&str> {
        self.as_ref().and_then(DisplayText::display_text)
    }
}

/// One argument of an API call, as the report shows it.
pub struct HandlerArg<'a> {
    args: &'a HandlerArgs,
    /// `None` for a detached argument.
    index: Option<usize>,
}

impl HandlerArg<'_> {
    fn read<T>(&self, get: impl FnOnce(&ApiArg) -> T) -> Option<T> {
        self.index.and_then(|index| self.args.0.borrow().args.get(index).map(get))
    }

    pub fn name(&self) -> Option<String> {
        self.read(|arg| arg.name.clone()).flatten()
    }

    pub fn value(&self) -> Option<WideInt> {
        self.read(|arg| arg.value.clone()).flatten()
    }

    pub fn r#type(&self) -> ApiArgType {
        self.read(|arg| arg.r#type).unwrap_or(ApiArgType::Int)
    }

    pub fn display(&self) -> String {
        self.read(|arg| arg.display.clone()).unwrap_or_default()
    }

    /// Show `text` for this argument, for example a value that the handler decoded, such as the path of a handle.
    ///
    /// The type changes to `str` for a parameter that the signature declares as a string, else to `text`. A parameter
    /// that the signature shows as an enum or flags keeps that display, so that all these values have one format. If
    /// there is no text, for example for a NULL pointer that the handler did not decode, the display does not change.
    pub fn set_display(&self, text: impl DisplayText) {
        let (Some(text), Some(index)) = (text.display_text(), self.index) else { return };
        let mut arguments = self.args.0.borrow_mut();
        let param = arguments.signature.and_then(|signature| signature.params.get(index));
        let Some(arg) = arguments.args.get_mut(index) else { return };
        if param.is_some() && matches!(arg.r#type, ApiArgType::Enum | ApiArgType::Flags) {
            return;
        }
        arg.display = text.to_owned();
        arg.r#type = match param {
            Some(param) if sigdb::STRING_KINDS.contains(&param.kind()) => ApiArgType::Str,
            _ => ApiArgType::Text,
        };
    }
}

/// Call context that the emulator passes to an API handler.
#[derive(Clone, Debug)]
pub struct ApiContext {
    pub func_name: Rc<str>,
    pub args: HandlerArgs,
}

impl ApiContext {
    pub fn new(func_name: &str, args: HandlerArgs) -> Self {
        Self { func_name: func_name.into(), args }
    }

    /// Get the context of a call that is not in the report, for a handler that calls another handler.
    pub fn none() -> Self {
        Self::new("", HandlerArgs::new(Vec::new(), None, true))
    }

    /// Get the argument of a parameter name.
    pub fn arg(&self, name: &str) -> HandlerArg<'_> {
        self.args.get(name)
    }

    /// Get the character width of the API from its name: 2 for a W suffix, else 1.
    ///
    /// An export without the A or W suffix, such as lstrcpy, is ANSI.
    pub fn get_char_width(&self) -> usize {
        if self.func_name.ends_with('W') { 2 } else { 1 }
    }
}

/// Map the header of a new heap and return its address, which is the heap handle.
pub fn create_heap(emu: &mut WindowsEmulator) -> Result<u64> {
    emu.mem_alloc(20, "emu.process_heap")
}

/// Get the requested size of a block that `heap_alloc` returned, or `None` for any other address.
pub fn heap_size(emu: &WindowsEmulator, address: u64) -> Option<u64> {
    let map = emu.get_address_map(address)?;
    let map = map.borrow();
    if map.free || map.base != address || !map.get_tag().starts_with("api.heap") {
        return None;
    }
    let size =
        emu.get_heap_allocs().iter().rev().find(|(base, _, _)| *base == address).map(|(_, size, _)| *size);
    Some(size.unwrap_or(map.size))
}

/// Free a block that `heap_alloc` returned. Return `false`, and free nothing, for any other address.
pub fn heap_free(emu: &mut WindowsEmulator, address: u64) -> Result<bool> {
    if heap_size(emu, address).is_none() {
        return Ok(false);
    }
    emu.mem_free(address)?;
    Ok(true)
}

/// Allocate memory as `NtAllocateVirtualMemory` does, and return the status, the base and the size.
///
/// Without an address, the range starts at a 64 KiB boundary, as on Windows. With an address, the range starts at the
/// page below the address. Windows starts a reservation at the 64 KiB boundary below the address, but the emulator maps
/// its own memory, such as the PEB and the images, at page boundaries. A commit at a free address also reserves the
/// range, which Windows does not do.
pub fn allocate_virtual_memory(
    emu: &mut WindowsEmulator,
    process: Option<&Shared<Process>>,
    address: u64,
    size: u64,
    alloc_type: u64,
    protect: u64,
    tag: &str,
) -> Result<(u32, u64, u64)> {
    let alloc_type = alloc_type as u32;
    let protect = protect as u32;
    let page_mask = PAGE_SIZE - 1;
    let types = windefs::MEM_COMMIT | windefs::MEM_RESERVE | windefs::MEM_RESET | windefs::MEM_RESET_UNDO;
    if size == 0 || alloc_type & types == 0 {
        return Ok((ddk::STATUS_INVALID_PARAMETER, 0, 0));
    }

    let perms = win_perms_to_emu_perms(protect);
    let guard = protect & PAGE::PAGE_GUARD != 0;
    // A commit in an allocation of the process changes its pages in place. A reservation needs free memory, but
    // VirtualFree leaves a freed allocation mapped, so a reservation can use it again.
    let map = if address != 0 { emu.get_address_map(address) } else { None };
    let map = map.filter(|map| {
        let map = map.borrow();
        VIRTUAL_ALLOC_TAGS.iter().any(|tag| map.get_tag().starts_with(tag))
            && map.process.as_ref() == process
            && (map.free || alloc_type & windefs::MEM_RESERVE == 0)
    });
    if let Some(map) = map {
        let map_end = {
            let mut map = map.borrow_mut();
            map.free = false;
            map.base + map.size
        };
        let base = address & !page_mask;
        let end = address
            .saturating_add(size)
            .checked_next_multiple_of(PAGE_SIZE)
            .map_or(map_end, |end| end.min(map_end));
        if alloc_type & windefs::MEM_COMMIT != 0 {
            emu.protect_pages(base, end - base, perms, guard)?;
        }
        return Ok((ddk::STATUS_SUCCESS, base, end - base));
    }

    // MEM_RESET and MEM_RESET_UNDO change only memory that the process already allocated.
    if alloc_type & (windefs::MEM_COMMIT | windefs::MEM_RESERVE) == 0 {
        return Ok((ddk::STATUS_CONFLICTING_ADDRESSES, 0, 0));
    }

    let (start, region_size, alignment) = if address != 0 {
        let start = address & !page_mask;
        let Some(end) = address.checked_add(size).and_then(|end| end.checked_add(page_mask)) else {
            return Ok((ddk::STATUS_NO_MEMORY, 0, 0));
        };
        (start, (end & !page_mask) - start, PAGE_SIZE)
    } else {
        (emu.virtual_mem_base, size, ALLOCATION_GRANULARITY)
    };
    let (base, region_size) = match emu.get_valid_ranges(region_size, Some(start), Some(alignment)) {
        Err(EmuError::OutOfMemory(_)) => return Ok((ddk::STATUS_NO_MEMORY, 0, 0)),
        range => range?,
    };
    let is_current = process == emu.get_current_process().as_ref();
    if address != 0 && base != start {
        // All processes share one address space, so memory of the caller can take the range in another process. The
        // allocation then moves, so that a process hollowing sample still writes its payload and resumes the target.
        let end = start.saturating_add(region_size);
        let is_taken_by_process = emu.get_mem_maps().iter().any(|map| {
            let map = map.borrow();
            map.base < end && start < map.base + map.size && map.process.as_ref() == process
        });
        if is_current || is_taken_by_process {
            return Ok((ddk::STATUS_CONFLICTING_ADDRESSES, 0, 0));
        }
    }

    let base = emu.mem_map(
        region_size,
        MapOptions {
            base: Some(base),
            tag: Some(tag),
            flags: protect,
            perms,
            process: process.cloned(),
            ..Default::default()
        },
    )?;
    if guard && is_current {
        emu.set_guard_pages(base, region_size, perms)?;
    }
    if let Some(process) = process {
        let details = ProcessEventDetails {
            base: Some(base),
            size: Some(size),
            permissions: Some(get_prot_string(perms).to_owned()),
            ..Default::default()
        };
        record_process_event(emu, process, EventType::MemAlloc, details)?;
    }
    emu.set_dyn_code_hook(base, region_size);
    Ok((ddk::STATUS_SUCCESS, base, region_size))
}

/// Get the emulator permissions for a Windows page protection.
pub fn win_perms_to_emu_perms(win_perms: u32) -> u32 {
    let has = |flags: u32| win_perms & flags != 0;
    if has(PAGE::PAGE_EXECUTE_READWRITE | PAGE::PAGE_EXECUTE_WRITECOPY) {
        return PERM_MEM_RWX;
    }
    if has(PAGE::PAGE_NOACCESS) {
        return PERM_MEM_NONE;
    }
    let mut perms = PERM_MEM_NONE;
    if has(PAGE::PAGE_EXECUTE | PAGE::PAGE_EXECUTE_READ) {
        perms |= PERM_MEM_EXEC;
    }
    if has(PAGE::PAGE_EXECUTE_READ | PAGE::PAGE_READONLY | PAGE::PAGE_READWRITE | PAGE::PAGE_WRITECOPY) {
        perms |= PERM_MEM_READ;
    }
    if has(PAGE::PAGE_READWRITE | PAGE::PAGE_WRITECOPY) {
        perms |= PERM_MEM_WRITE;
    }
    perms
}

/// Get the Windows page protection for emulator permissions.
pub fn emu_perms_to_win_perms(emu_perms: u32) -> u32 {
    let has = |perm: u32| emu_perms & perm != 0;
    match (has(PERM_MEM_WRITE), has(PERM_MEM_EXEC), has(PERM_MEM_READ)) {
        (true, true, _) => PAGE::PAGE_EXECUTE_READWRITE,
        (true, false, _) => PAGE::PAGE_READWRITE,
        (false, true, true) => PAGE::PAGE_EXECUTE_READ,
        (false, true, false) => PAGE::PAGE_EXECUTE,
        (false, false, true) => PAGE::PAGE_READONLY,
        (false, false, false) => PAGE::PAGE_NOACCESS,
    }
}

/// Get the Windows page protection of the page at `address`, with `PAGE_GUARD` for a guard page.
pub fn get_page_protection(emu: &WindowsEmulator, address: u64) -> u32 {
    let page = address & !(PAGE_SIZE - 1);
    // A guard page has no access in the engine until the first access restores its perms.
    if let Some(perms) = emu.guard_pages.get(&page) {
        return emu_perms_to_win_perms(*perms) | PAGE::PAGE_GUARD;
    }
    emu_perms_to_win_perms(emu.get_mem_region(address).map_or(PERM_MEM_NONE, |region| region.perms))
}

/// The name or the integer ID of a resource.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum ResourceIdentifier {
    Id(i128),
    Name(String),
}

pub fn normalize_res_identifier(
    emu: &mut WindowsEmulator,
    char_width: usize,
    value: u64,
) -> Result<ResourceIdentifier> {
    if value >> 16 == 0 {
        return Ok(ResourceIdentifier::Id(value.into()));
    }
    let name = emu.read_mem_string(value, char_width, 0)?;
    let id = name.strip_prefix('#').and_then(|digits| i128::try_from(parse_int(digits, 10).ok()?).ok());
    Ok(id.map_or(ResourceIdentifier::Name(name), ResourceIdentifier::Id))
}

/// Read a resource name or integer ID (MAKEINTRESOURCE) and show it as the display of the argument `arg`.
pub fn read_res_identifier(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    arg: &str,
    char_width: usize,
    value: u64,
) -> Result<ResourceIdentifier> {
    let identifier = normalize_res_identifier(emu, char_width, value)?;
    ctx.arg(arg).set_display(match &identifier {
        ResourceIdentifier::Id(id) if *id < 0 => format!("-{:#x}", id.unsigned_abs()),
        ResourceIdentifier::Id(id) => format!("{id:#x}"),
        ResourceIdentifier::Name(name) => name.clone(),
    });
    Ok(identifier)
}

pub fn read_ansi_string(emu: &mut WindowsEmulator, address: u64) -> Result<String> {
    let mut string = ntos::STRING::new(emu.ptr_size);
    emu.mem_cast(&mut string, address)?;
    emu.read_mem_string(string.Buffer, 1, string.Length as usize)
}

pub fn read_unicode_string(emu: &mut WindowsEmulator, address: u64) -> Result<String> {
    let mut string = ntos::UNICODE_STRING::new(emu.ptr_size);
    emu.mem_cast(&mut string, address)?;
    emu.read_mem_string(string.Buffer, 2, string.Length as usize / 2)
}

pub fn read_wide_string(emu: &mut WindowsEmulator, address: u64) -> Result<String> {
    emu.read_mem_string(address, 2, 0)
}

pub fn read_string(emu: &mut WindowsEmulator, address: u64) -> Result<String> {
    emu.read_mem_string(address, 1, 0)
}

pub fn write_wide_string(emu: &mut WindowsEmulator, string: &str, address: u64) -> Result<()> {
    emu.write_mem_string(string, address, 2)
}

pub fn write_string(emu: &mut WindowsEmulator, string: &str, address: u64) -> Result<()> {
    emu.write_mem_string(string, address, 1)
}

pub fn queue_run(
    emu: &mut WindowsEmulator,
    run_type: RunType,
    entry_point: u64,
    args: &[u64],
    name: Option<&str>,
) -> Result<()> {
    let run = Run {
        r#type: Some(run_type),
        name: name.map(str::to_owned),
        start_addr: Some(entry_point),
        args: args.to_vec(),
        ..Run::new()
    };
    emu.add_run(Shared::new(run));
    Ok(())
}

pub fn record_process_event(
    emu: &mut WindowsEmulator,
    process: &Shared<Process>,
    event_type: EventType,
    details: ProcessEventDetails,
) -> Result<()> {
    log::debug!("{}: pid={}", event_type.as_str(), process.borrow().id);
    let run = emu.get_current_run();
    let position = emu.get_trace_position();
    let Some(run) = run else { bail!(Value, "no run is active") };
    emu.profiler.record_process_event(&mut run.borrow_mut(), &position, process, event_type, details)
}

/// Get the file of an open handle, or `None` if the handle is not open or does not refer to a file.
pub fn get_file(emu: &WindowsEmulator, handle: u64) -> Option<Shared<File>> {
    FileManager::get_file(emu, handle)
}

/// Open or optionally create a registry key, and return a new handle or `None`.
///
/// `disposition` is a REG_CREATE_KEY_DISPOSITION value and `access` a REGSAM or ACCESS_MASK value of the call. The event
/// gets their names.
pub fn reg_open_key(
    emu: &mut WindowsEmulator,
    path: &str,
    create: bool,
    disposition: u64,
    access: u64,
) -> Result<Option<u64>> {
    let disposition = if disposition != 0 {
        decode_flags(&REG_CREATE_KEY_DISPOSITION::TABLE, disposition)
    } else {
        Vec::new()
    };
    let access = if access != 0 { decode_flags(&REG_SAM_FLAGS::TABLE, access) } else { Vec::new() };
    RegistryManager::open_key(emu, path, create, disposition, access)
}

/// Encode `string` as guest characters of `width` bytes: ANSI for 1, UTF-16LE for 2.
///
/// # Errors
/// `Api`: if `width` is not 1 or 2.
pub fn encode_string(string: &str, width: usize) -> Result<Vec<u8>> {
    match width {
        1 => Ok(encode_ansi(string)),
        2 => Ok(encode_utf16(string)),
        _ => bail!(Api, "No encoding found for char width: {width}"),
    }
}

/// Decode guest characters of `width` bytes: ANSI for 1, UTF-16LE for 2.
///
/// # Errors
/// `Api`: if `width` is not 1 or 2.
pub fn decode_string(data: &[u8], width: usize) -> Result<String> {
    match width {
        1 => Ok(decode_ansi(data)),
        2 => Ok(decode_utf16(data)),
        _ => bail!(Api, "No encoding found for char width: {width}"),
    }
}

/// Write guest memory for an API.
///
/// A write to a view of a shared file mapping also goes to each other shared view that shows the same bytes of the
/// section. Only the part of the write that a view covers goes to it.
pub fn mem_write(emu: &mut WindowsEmulator, address: u64, data: &[u8]) -> Result<()> {
    let shared_base = emu.get_address_map(address).and_then(|map| {
        let map = map.borrow();
        map.shared.then_some(map.base)
    });
    let views = shared_base.and_then(|base| {
        let mapping = emu.fileman.get_mapping_from_addr(base)?;
        let mapping = mapping.borrow();
        let source = mapping.views.get(&base)?.clone();
        Some((source, mapping.views.values().cloned().collect::<Vec<_>>()))
    });
    if let Some((source, views)) = views {
        let start = source.offset.saturating_add(address - source.base);
        let end = start.saturating_add(data.len() as u64);
        for view in views {
            if view.base == source.base
                || !emu.get_address_map(view.base).is_some_and(|map| map.borrow().shared)
            {
                continue;
            }
            let low = start.max(view.offset);
            let high = end.min(view.offset.saturating_add(view.size));
            if low < high {
                emu.mem_write(
                    view.base + (low - view.offset),
                    &data[(low - start) as usize..(high - start) as usize],
                )?;
            }
        }
    }
    emu.mem_write(address, data)
}

pub fn write_back(emu: &mut WindowsEmulator, address: u64, object: &impl EmuStruct) -> Result<()> {
    emu.mem_write(address, &object.get_bytes())
}

/// Write a structure that a handler read from `address` back to it. The padding bytes keep their guest data.
pub fn write_cast(emu: &mut WindowsEmulator, address: u64, object: &impl EmuStruct) -> Result<()> {
    let mut data = object.get_bytes();
    let mut fields = object.clone();
    fields.cast(&vec![0xff; data.len()]);
    let guest = emu.mem_read(address, data.len())?;
    for ((byte, mask), old) in data.iter_mut().zip(fields.get_bytes()).zip(guest) {
        *byte |= old & !mask;
    }
    mem_write(emu, address, &data)
}

pub fn write_dword(emu: &mut WindowsEmulator, address: u64, value: u32) -> Result<()> {
    mem_write(emu, address, &value.to_le_bytes())
}

pub fn write_qword(emu: &mut WindowsEmulator, address: u64, value: u64) -> Result<()> {
    mem_write(emu, address, &value.to_le_bytes())
}

/// Write a pointer.
///
/// # Errors
/// `Value`: if `value` does not fit in a pointer.
pub fn write_ptr(emu: &mut WindowsEmulator, address: u64, value: u64) -> Result<()> {
    if emu.ptr_size == 4 && value > u32::MAX.into() {
        bail!(Value, "int too big to convert");
    }
    mem_write(emu, address, &value.to_le_bytes()[..emu.ptr_size])
}

fn get_int_bits(length: &str, ptr_size: usize) -> Option<usize> {
    match length {
        "hh" => Some(8),
        "h" => Some(16),
        "ll" | "I64" | "q" | "j" => Some(64),
        "I" | "z" | "t" => Some(ptr_size * 8),
        _ => None,
    }
}

fn get_group<'a>(spec: &Captures<'a>, name: &str) -> &'a str {
    spec.name(name).map_or("", |group| group.as_str())
}

/// Get the size in bytes of each argument that one printf conversion reads.
///
/// The order is the width, the precision, then the value.
fn get_format_slot_sizes(spec: &Captures, ptr_size: usize) -> Vec<usize> {
    let mut sizes = Vec::new();
    for field in ["width", "precision"] {
        if get_group(spec, field) == "*" {
            sizes.push(ptr_size);
        }
    }
    match &spec["conv"] {
        "d" | "i" | "o" | "u" | "x" | "X" => {
            let bits = get_int_bits(get_group(spec, "length"), ptr_size).unwrap_or(32);
            sizes.push(ptr_size.max(bits / 8));
        }
        "e" | "E" | "f" | "F" | "g" | "G" | "a" | "A" => sizes.push(8),
        "%" => {}
        _ => sizes.push(ptr_size),
    }
    sizes
}

/// Get the number of pointer-sized argument slots that a printf format reads.
pub fn get_va_arg_count(emu: &WindowsEmulator, format: &str) -> usize {
    FORMAT_SPEC
        .captures_iter(format)
        .flat_map(|spec| get_format_slot_sizes(&spec, emu.ptr_size))
        .map(|size| size / emu.ptr_size)
        .sum()
}

/// Read `count` pointer-sized values from `va_list`.
pub fn va_args(emu: &mut WindowsEmulator, va_list: u64, count: usize) -> Result<Vec<u64>> {
    let ptr_size = emu.ptr_size as u64;
    (0..count as u64).map(|index| emu.read_ptr(va_list.wrapping_add(index * ptr_size))).collect()
}

/// Call the guest function `function` with `args` from the current API handler.
///
/// If the API frame already has a guest call, add the call to the pending calls of the frame. The API returns to its
/// caller after the last call.
///
/// # Errors
/// `Api`: if no API call is active.
pub fn setup_callback(emu: &mut WindowsEmulator, function: u64, args: &[u64]) -> Result<()> {
    let Some(frame): Option<Shared<GuestCallbackFrame>> = emu.active_api_frame.clone() else {
        bail!(Api, "No API call is active");
    };
    let run = emu.get_running_run()?;
    if run.borrow().guest_callbacks.contains(&frame) {
        frame.borrow_mut().pending.push_back((function, args.to_vec()));
        return Ok(());
    }
    emu.start_guest_callback(&frame, function, args, None)?;
    run.borrow_mut().guest_callbacks.push(frame);
    Ok(())
}

/// The argument slots of a printf call.
struct Slots<'a> {
    slots: std::slice::Iter<'a, u64>,
    ptr_size: usize,
}

impl Slots<'_> {
    /// Get the next value. Missing arguments read as 0.
    fn next(&mut self, size: usize) -> u64 {
        (0..size / self.ptr_size).fold(0, |value, index| {
            let slot = self.slots.next().copied().unwrap_or(0) as u128;
            (value as u128 | slot << (index * self.ptr_size * 8)) as u64
        })
    }

    fn next_field(&mut self) -> i32 {
        self.next(self.ptr_size) as i32
    }
}

fn to_signed(value: u64, bits: usize) -> i64 {
    (value << (64 - bits)) as i64 >> (64 - bits)
}

/// Parse the digits of a width or a precision.
fn parse_field(digits: &str) -> usize {
    let value = digits.chars().filter_map(crate::pyutil::number::to_decimal);
    value
        .fold(0, |value: usize, digit| value.saturating_mul(10).saturating_add(digit as usize))
        .min(MAX_FORMAT_FIELD)
}

/// Format a string as msvcrt printf does.
///
/// With `wide`, %s and %S follow the wide-character functions: %s is a wide string and %S is an ANSI string, unless an h
/// or l prefix gives the width. Missing arguments read as 0.
pub fn do_str_format(emu: &mut WindowsEmulator, string: &str, argv: &[u64], wide: bool) -> Result<String> {
    let ptr_size = emu.ptr_size;
    let mut slots = Slots { slots: argv.iter(), ptr_size };
    let mut out = String::new();
    let mut position = 0;
    for spec in FORMAT_SPEC.captures_iter(string) {
        let matched = spec.get(0).expect("a match has a group 0");
        out += &string[position..matched.start()];
        position = matched.end();
        let conv = spec["conv"].chars().next().expect("the conversion is one character");
        let length = get_group(&spec, "length");
        if conv == '%' {
            out.push('%');
            continue;
        }

        let mut flags = spec["flags"].to_owned();
        let width = match get_group(&spec, "width") {
            "*" => {
                let value = slots.next_field();
                if value < 0 {
                    flags.push('-');
                }
                (value.unsigned_abs() as usize).min(MAX_FORMAT_FIELD)
            }
            digits => parse_field(digits),
        };
        let precision = match spec.name("precision").map(|group| group.as_str()) {
            Some("*") => usize::try_from(slots.next_field()).ok().map(|value| value.min(MAX_FORMAT_FIELD)),
            digits => digits.map(parse_field),
        };
        let size = *get_format_slot_sizes(&spec, ptr_size).last().expect("the conversion reads a value");
        let value = slots.next(size);
        let bits = get_int_bits(length, ptr_size).unwrap_or(32);
        let format = Conversion { flags: &flags, width, precision };
        out += &match conv {
            'd' | 'i' => format.format_int(to_signed(value, bits).into()),
            'u' => format.format_int((value & (u64::MAX >> (64 - bits))).into()),
            'o' | 'x' | 'X' => format.format_unsigned(value & (u64::MAX >> (64 - bits)), conv),
            'e' | 'E' | 'f' | 'F' | 'g' | 'G' => format.format_float(f64::from_bits(value), conv),
            'a' => float_hex(f64::from_bits(value)),
            'A' => float_hex(f64::from_bits(value)).to_uppercase(),
            'p' | 'P' => {
                // The CRT prints every hex digit of a pointer in uppercase and ignores the 0 flag
                let flags = flags.replace('0', "");
                Conversion { flags: &flags, width, precision: Some(2 * ptr_size) }.format_unsigned(value, 'X')
            }
            'c' | 'C' | 's' | 'S' | 'Z' => {
                let is_wide =
                    matches!(length, "l" | "w") || (length != "h" && matches!(conv, 'C' | 'S') != wide);
                if matches!(conv, 'c' | 'C') {
                    let text = if is_wide {
                        char::from_u32(value as u32 & 0xFFFF)
                            .unwrap_or(char::REPLACEMENT_CHARACTER)
                            .to_string()
                    } else {
                        decode_ansi(&[value as u8])
                    };
                    Conversion { precision: None, ..format }.format_str(&text)
                } else if value == 0 {
                    format.format_str("(null)")
                } else if conv == 'Z' {
                    let count = u16::from_le_bytes(emu.mem_read_array(value)?);
                    let buffer = emu.read_ptr(value.wrapping_add(ptr_size as u64))?;
                    let data = emu.mem_read(buffer, count.into())?;
                    format.format_str(&decode_string(&data, if is_wide { 2 } else { 1 })?)
                } else {
                    format.format_str(&emu.read_mem_string(value, if is_wide { 2 } else { 1 }, 0)?)
                }
            }
            // %n
            _ => String::new(),
        };
    }
    out += &string[position..];
    Ok(out)
}
