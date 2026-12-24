//! The API handlers of ntoskrnl.exe.
//!
//! A Zw function and its Nt function have the same handler, because the emulator does not model `PreviousMode`.
use speakeasy_macros::api_handler;

use super::lznt1;
use crate::{
    bail,
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::{ALLOCATION_GRANULARITY, MapOptions, PAGE_SIZE},
    pe::{Pe, PeError},
    profiler::ProcessEventDetails,
    profiler_events::EventType,
    pyutil::{datetime::DateTime, ntpath},
    report::{ErrorType, RunType},
    shared::Shared,
    windows::{
        fileman::{File, FileManager, OpenOptions},
        guest_callbacks::{Coroutine, HandlerFunctionCall, HandlerFuture, HandlerResult, get_first_unmapped},
        kernel::DeviceOptions,
        loaders::get_prot_string,
        objman::{Driver, Irp, Object, Process, Thread, Token},
        regman::{RegData, RegistryManager},
        seh,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext},
            compare::{ANSI_UPPER_TABLE, Fold, fold_upper, get_string_order},
            token::query_token_information,
            usermode::kernel32,
        },
        arch,
        codepage::{decode_ansi, decode_utf16, encode_ansi, encode_utf16},
        defs::{
            enums::{FILE_ACCESS_FLAGS, NT_CREATE_FILE_DISPOSITION, PAGE_PROTECTION_FLAGS, REG_VALUE_TYPE},
            lookup::{decode, decode_flags},
            nt::{ddk, ntoskrnl as ntos},
            registry::reg as regdefs,
            windows::{com::convert_guid_bytes_to_str, windows as windefs},
        },
    },
};

pub fn get_edx_eax(emu: &mut WindowsEmulator) -> u64 {
    (emu.reg_read(arch::X86_REG_EDX) << 32) | emu.reg_read(arch::X86_REG_EAX)
}

/// Write the high half of the value to EDX, and return the low half for EAX.
pub fn return_edx_eax(emu: &mut WindowsEmulator, value: u64) -> u32 {
    emu.reg_write(arch::X86_REG_EDX, value >> 32);
    value as u32
}

/// Write the high half of the value to EBX and the low half to ECX.
pub fn write_u64_to_ebx_ecx(emu: &mut WindowsEmulator, value: u64) {
    emu.reg_write(arch::X86_REG_EBX, value >> 32);
    emu.reg_write(arch::X86_REG_ECX, value & 0xFFFF_FFFF);
}

fn get_signed64(value: u128) -> i128 {
    if value >> 63 != 0 { value as i128 - (1 << 64) } else { value as i128 }
}

/// Get the two 64-bit values that an x86 caller passes as four 32-bit stack slots.
fn get_int64_args(argv: &[u64]) -> (u128, u128) {
    let get = |low: usize| (u128::from(argv[low + 1]) << 32) | u128::from(argv[low]);
    (get(0), get(2))
}

/// Move ESP down by the size in EAX, round it down to a multiple of `alignment`, and return to the caller.
pub fn allocate_eax_bytes_on_stack(emu: &mut WindowsEmulator, alignment: u64) -> Result<()> {
    let ret = emu.pop_stack()?;
    let size = emu.reg_read(arch::X86_REG_EAX);
    let sp = emu.get_stack_ptr().wrapping_sub(size) & alignment.wrapping_neg() & 0xFFFF_FFFF;
    emu.set_stack_ptr(sp);
    emu.set_pc(ret);
    Ok(())
}

/// Raise STATUS_INTEGER_DIVIDE_BY_ZERO in the caller, as the DIV instruction in a division helper does.
///
/// # Errors
/// `Callback`: if exception dispatch is off, the emulator is in kernel mode, or no guest handler takes the exception.
pub fn raise_divide_by_zero(mut co: Coroutine, _argv: Vec<u64>, _ctx: ApiContext) -> HandlerFuture {
    Box::pin(async move {
        let emu = co.emu();
        if emu.is_kernel_mode || !emu.config.exceptions.dispatch {
            // The error has the pc of the API call, the same as when no guest handler takes the exception
            let pc = emu.active_api_frame.as_ref().and_then(|frame| frame.borrow().call_pc);
            let address = emu.get_ret_address()?;
            return Err(seh::unhandled_exception(ddk::STATUS_INTEGER_DIVIDE_BY_ZERO, address, &[], pc));
        }
        seh::raise_in_caller(&mut co, ddk::STATUS_INTEGER_DIVIDE_BY_ZERO, 0, &[]).await
    })
}

/// Divide two values of a division helper. The result is the quotient, rounded toward zero as in C, and the remainder.
fn divide(argv: &[u64], signed: bool) -> Option<(u64, u64)> {
    let (a, b) = get_int64_args(argv);
    if signed {
        let (a, b) = (get_signed64(a), get_signed64(b));
        (b != 0).then(|| ((a / b) as u64, (a % b) as u64))
    } else {
        (b != 0).then(|| ((a / b) as u64, (a % b) as u64))
    }
}

pub fn read_struct<T: EmuStruct>(emu: &mut WindowsEmulator, mut object: T, address: u64) -> Result<T> {
    emu.mem_cast(&mut object, address)?;
    Ok(object)
}

pub fn write_struct(emu: &mut WindowsEmulator, address: u64, object: &impl EmuStruct) -> Result<()> {
    api::mem_write(emu, address, &object.get_bytes())
}

/// Write a struct that was read from `address`, and keep the padding between its fields.
fn update_struct<T: EmuStruct>(emu: &mut WindowsEmulator, address: u64, object: &T) -> Result<()> {
    let mut data = object.get_bytes();
    let mut mask = object.clone();
    mask.cast(&vec![0xFF; data.len()]);
    let old = emu.mem_read(address, data.len())?;
    for ((byte, mask), old) in data.iter_mut().zip(mask.get_bytes()).zip(old) {
        *byte |= old & !mask;
    }
    api::mem_write(emu, address, &data)
}

/// Get a value for a comparison with 32-bit constants. A larger value is equal to none of them.
fn to_u32(value: u64) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

fn count_chars(string: &str) -> u64 {
    string.chars().count() as u64
}

/// Read the ObjectName of an OBJECT_ATTRIBUTES.
///
/// Both the attributes and the name are optional, so return `None` when either is NULL.
pub fn read_object_name(emu: &mut WindowsEmulator, objattr: u64) -> Result<Option<String>> {
    if objattr == 0 {
        return Ok(None);
    }
    let oa = read_struct(emu, ntos::OBJECT_ATTRIBUTES::new(emu.ptr_size), objattr)?;
    if oa.ObjectName == 0 {
        return Ok(None);
    }
    api::read_unicode_string(emu, oa.ObjectName).map(Some)
}

/// Allocate an MDL that describes `length` bytes at `va`.
fn new_mdl(emu: &mut WindowsEmulator, va: u64, length: u64) -> Result<u64> {
    let start = va & !0xFFF;
    let mut mdl = ntos::MDL::new(emu.ptr_size);
    mdl.Size = 0x56;
    mdl.MdlFlags = 0x8;
    mdl.StartVa = start;
    mdl.ByteCount = length as u32;
    mdl.ByteOffset = (va - start) as u32;

    let ptr = emu.mem_alloc(mdl.sizeof() as u64, &format!("api.MDL.0x{va:x}"))?;
    write_struct(emu, ptr, &mdl)?;
    Ok(ptr)
}

/// Append `data` to the UNICODE_STRING at `dest_addr`, and end the buffer with a NUL when there is room.
fn append_to_unicode_string(emu: &mut WindowsEmulator, dest_addr: u64, data: &[u8]) -> Result<u32> {
    let mut dest = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), dest_addr)?;
    if data.is_empty() {
        return Ok(ddk::STATUS_SUCCESS);
    }
    let length = usize::from(dest.Length) + data.len();
    if length > dest.MaximumLength.into() {
        return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
    }
    api::mem_write(emu, dest.Buffer.wrapping_add(dest.Length.into()), data)?;
    dest.Length = length as u16;
    if length + 2 <= dest.MaximumLength.into() {
        api::mem_write(emu, dest.Buffer.wrapping_add(length as u64), &[0, 0])?;
    }
    update_struct(emu, dest_addr, &dest)?;
    Ok(ddk::STATUS_SUCCESS)
}

/// Write `string` the way _snprintf_s does.
///
/// The buffer always ends with a NUL, a `count` of _TRUNCATE truncates to the buffer size, and a string that does not
/// fit in the buffer leaves it empty.
fn write_secure_counted_string(
    emu: &mut WindowsEmulator,
    string: &str,
    buf: u64,
    size: u64,
    count: u64,
) -> Result<i64> {
    if buf == 0 || size == 0 {
        return Ok(-1);
    }
    let truncate = count == u64::MAX >> (64 - emu.ptr_size * 8);
    let limit = if truncate { size - 1 } else { count.min(size - 1) };
    let length = count_chars(string);
    if length <= limit {
        api::write_string(emu, string, buf)?;
        return Ok(length as i64);
    }
    if truncate || count < size {
        let string: String = string.chars().take(limit as usize).collect();
        api::write_string(emu, &string, buf)?;
    } else {
        api::mem_write(emu, buf, &[0])?;
    }
    Ok(-1)
}

/// Get the text of a pool tag, or `None` if its four bytes are not a text.
fn get_tag_text(tag: u64) -> Option<String> {
    let bytes = u32::try_from(tag).ok()?.to_le_bytes();
    String::from_utf8(bytes.to_vec()).ok()
}

/// Allocate pool memory with a tag, and show the text of the tag in the argument `slot`.
fn pool_alloc_with_tag(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    pool_type: u64,
    size: u64,
    tag: u64,
    slot: usize,
) -> Result<u64> {
    let text = show_tag(ctx, tag, slot).unwrap_or_else(|| tag.to_string());
    emu.pool_alloc(to_u32(pool_type), size, &text)
}

fn show_tag(ctx: &ApiContext, tag: u64, slot: usize) -> Option<String> {
    if tag == 0 {
        return None;
    }
    let text = get_tag_text(tag);
    if text.is_none() {
        log::error!("the pool tag 0x{tag:x} is not a text");
    }
    ctx.args.at(slot).set_display(&text);
    text
}

fn get_driver(emu: &WindowsEmulator, address: u64) -> Result<Option<Shared<Driver>>> {
    match emu.get_object_from_addr(address) {
        None => Ok(None),
        Some(Object::Driver(driver)) => Ok(Some(driver)),
        Some(object) => bail!(Value, "the object at 0x{address:x} is not a driver: {}", object.name()),
    }
}

/// Create a device object for IoCreateDevice and IoCreateDeviceSecure.
fn create_device(
    emu: &mut WindowsEmulator,
    argv: &[u64],
    ctx: &ApiContext,
    device_object: u64,
) -> Result<u32> {
    let &[DriverObject, DeviceExtensionSize, DeviceName, DeviceType, DeviceCharacteristics, ..] = argv else {
        unreachable!()
    };
    let mut name = String::new();
    if DeviceName != 0 {
        name = api::read_unicode_string(emu, DeviceName)?.replace('\0', "");
        ctx.args.at(2).set_display(&name);
    }

    let Some(driver) = get_driver(emu, DriverObject)? else {
        return Ok(ddk::STATUS_INVALID_PARAMETER);
    };

    let device = emu.create_device_object(DeviceOptions {
        name: &name,
        driver: Some(driver),
        extension_size: DeviceExtensionSize,
        device_type: DeviceType as u32,
        characteristics: DeviceCharacteristics as u32,
        tag: "api.object",
    })?;

    let address = device.borrow().address;
    api::write_ptr(emu, device_object, address)?;
    Ok(ddk::STATUS_SUCCESS)
}

fn validate_kernel_mode(emu: &WindowsEmulator, attribute: &str) -> Result<()> {
    if !emu.is_kernel_mode {
        bail!(Value, "'Win32Emulator' object has no attribute '{attribute}'");
    }
    Ok(())
}

/// Get the IRQL.
///
/// # Errors
/// `Value`: if the emulator runs in user mode.
pub fn get_current_irql(emu: &WindowsEmulator) -> Result<u32> {
    validate_kernel_mode(emu, "get_current_irql")?;
    Ok(emu.kernel.irql)
}

fn set_current_irql(emu: &mut WindowsEmulator, irql: u32) -> Result<()> {
    validate_kernel_mode(emu, "set_current_irql")?;
    emu.kernel.irql = irql;
    Ok(())
}

fn missing_attribute(attribute: &str) -> EmuError {
    EmuError::Value(format!("'NoneType' object has no attribute '{attribute}'"))
}

fn write_handle(emu: &mut WindowsEmulator, address: u64, handle: Option<u64>) -> Result<()> {
    api::write_ptr(emu, address, handle.ok_or_else(|| missing_attribute("to_bytes"))?)
}

/// Write the address of a kernel object. A token has no address.
fn write_object_address(emu: &mut WindowsEmulator, address: u64, object: &Object) -> Result<()> {
    write_handle(emu, address, Some(object.address()).filter(|address| *address != 0))
}

fn write_new_handle(emu: &mut WindowsEmulator, address: u64) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let handle = emu.handle_allocator.allocate_handle();
    api::write_ptr(emu, address, handle)
}

fn get_type_name(object: &Object) -> &'static str {
    match object {
        Object::Driver(_) => "Driver",
        Object::Device(_) => "Device",
        Object::FileObject(_) => "FileObject",
        Object::Irp(_) => "Irp",
        Object::Thread(_) => "Thread",
        Object::Token(_) => "Token",
        Object::Process(_) => "Process",
        Object::Event(_) => "Event",
        Object::Mutant(_) => "Mutant",
        Object::Semaphore(_) => "Semaphore",
        Object::File(_) => "File",
        Object::FileMap(_) => "FileMap",
        Object::RegKey(_) => "RegKey",
        Object::Snapshot(_) => "Snapshot",
        Object::IoCompletionPort(_) => "IoCompletionPort",
    }
}

/// Get the major version, the minor version and the build number of the configured system.
pub fn get_os_version(emu: &WindowsEmulator) -> [u32; 3] {
    let version = &emu.config.system.os_ver;
    [version.major, version.minor, version.build].map(|value| value.unwrap_or(0) as u32)
}

/// Get the SYSTEM_PROCESS_INFORMATION of each process for a buffer at `address`, with the threads and the image name.
fn get_process_information(processes: &[Shared<Process>], ptr_size: usize, mut address: u64) -> Vec<Vec<u8>> {
    let mut entries = Vec::new();
    for (index, process) in processes.iter().enumerate() {
        let process = process.borrow();
        let mut spi = ntos::SYSTEM_PROCESS_INFORMATION::new(ptr_size);
        spi.NumberOfThreads = process.threads.len() as u32;
        spi.UniqueProcessId = process.id.into();

        let mut threads = Vec::new();
        for thread in &process.threads {
            let mut sti = ntos::SYSTEM_THREAD_INFORMATION::new(ptr_size);
            sti.ClientId.UniqueProcess = process.id.into();
            sti.ClientId.UniqueThread = thread.borrow().id.into();
            threads.extend(sti.get_bytes());
        }

        // The string data is after the structs
        let image_name = encode_utf16(&format!("{}\0", process.image));
        let name_offset = spi.sizeof() + threads.len();
        spi.ImageName.Length = image_name.len() as u16;
        spi.ImageName.MaximumLength = image_name.len() as u16;
        spi.ImageName.Buffer = address.wrapping_add(name_offset as u64);
        if index + 1 != processes.len() {
            spi.NextEntryOffset = (name_offset + image_name.len()) as u32;
        }

        let entry = [spi.get_bytes(), threads, image_name].concat();
        address = address.wrapping_add(entry.len() as u64);
        entries.push(entry);
    }
    entries
}

/// Get the address of the NT headers of the image at `base`.
///
/// The result is 0 if `base` is not mapped, or if the memory at `base` has no MZ or PE signature.
fn get_nt_headers(emu: &mut WindowsEmulator, base: u64) -> Result<u64> {
    let end = emu.get_address_map(base).map(|map| map.borrow().base + map.borrow().size);
    let Some(end) = end else { return Ok(0) };
    if end - base < 0x40 || emu.mem_read(base, 2)? != b"MZ" {
        return Ok(0);
    }
    let nt = base.saturating_add(emu.read_u32(base + 0x3C)?.into());
    if nt.saturating_add(4) > end || emu.mem_read(nt, 4)? != b"PE\0\0" {
        return Ok(0);
    }
    Ok(nt)
}

/// Write a fixed-size ZwQueryInformationProcess result. Windows requires the exact length for these classes.
fn write_process_info(
    emu: &mut WindowsEmulator,
    address: u64,
    length: u64,
    return_length: u64,
    value: u64,
    size: usize,
) -> Result<u32> {
    if length != size as u64 {
        return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
    }
    api::mem_write(emu, address, &value.to_le_bytes()[..size])?;
    if return_length != 0 {
        api::write_dword(emu, return_length, size as u32)?;
    }
    Ok(ddk::STATUS_SUCCESS)
}

fn decode_file_access(access: u64) -> Vec<String> {
    if access != 0 { decode_flags(&FILE_ACCESS_FLAGS::TABLE, access) } else { Vec::new() }
}

/// Get the path of a file from the name of its NT object.
fn get_nt_file_path(name: &str) -> &str {
    name.strip_prefix("\\??\\").unwrap_or(name).trim_end_matches('\\')
}

/// Move the file pointer to the LARGE_INTEGER at `offset`. A NULL pointer or a negative value keeps the current file
/// pointer.
fn seek_to_byte_offset(emu: &mut WindowsEmulator, file: &Shared<File>, offset: u64) -> Result<()> {
    if offset == 0 {
        return Ok(());
    }
    let position = emu.read_u64(offset)? as i64;
    if position >= 0 { file.borrow_mut().seek(position, 0) } else { Ok(()) }
}

fn write_io_status(emu: &mut WindowsEmulator, address: u64, status: u32, information: u64) -> Result<()> {
    if address == 0 {
        return Ok(());
    }
    let data = [emu.pack_ptr(status.into())?, emu.pack_ptr(information)?].concat();
    api::mem_write(emu, address, &data)
}

pub struct Ntoskrnl;

#[api_handler("ntoskrnl")]
impl Ntoskrnl {
    // POBJECT_TYPE *IoDriverObjectType;
    #[impdata("IoDriverObjectType")]
    fn IoDriverObjectType(_emu: &mut WindowsEmulator, address: u64) -> Result<u64> {
        Ok(address)
    }

    // volatile KSYSTEM_TIME KeTickCount;
    #[impdata("KeTickCount")]
    fn KeTickCount(_emu: &mut WindowsEmulator, address: u64) -> Result<u64> {
        Ok(address)
    }

    // KSERVICE_TABLE_DESCRIPTOR KeServiceDescriptorTable[4];
    #[impdata("KeServiceDescriptorTable")]
    fn KeServiceDescriptorTable(_emu: &mut WindowsEmulator, address: u64) -> Result<u64> {
        Ok(address)
    }

    // BOOLEAN *KdDebuggerEnabled;
    #[impdata("KdDebuggerEnabled")]
    fn KdDebuggerEnabled(_emu: &mut WindowsEmulator, address: u64) -> Result<u64> {
        Ok(address)
    }

    // LONG_PTR ObfDereferenceObject(PVOID Object);
    /// Speakeasy counts only the references of the object manager and of handles, so the count does not change.
    #[apihook("ObfDereferenceObject", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ObfDereferenceObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    // NTSTATUS ZwClose(HANDLE Handle);
    #[apihook("ZwClose", argc = 1)]
    pub fn ZwClose(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Handle] = argv else { unreachable!() };
        Ok(if emu.close_handle(Handle) { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_HANDLE })
    }

    // ULONG DbgPrint(PCSTR Format, ...);
    #[apihook("DbgPrint", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    pub fn DbgPrint(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let fmt = emu.get_func_argv(arch::CALL_CONV_CDECL, 1)?[0];
        let fmt_str = api::read_string(emu, fmt)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);

        let argv = emu.get_func_argv(arch::CALL_CONV_CDECL, 1 + fmt_cnt)?;
        let fin = api::do_str_format(emu, &fmt_str, &argv[1..], false)?;
        ctx.args.clear();
        ctx.args.append(&fin);
        Ok(count_chars(&fin))
    }

    // ULONG DbgPrintEx(ULONG ComponentId, ULONG Level, PCSTR Format, ...);
    #[apihook("DbgPrintEx", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    pub fn DbgPrintEx(emu: &mut WindowsEmulator, _argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let argv = emu.get_func_argv(arch::CALL_CONV_CDECL, 3)?;
        let &[cid, level, fmt] = &argv[..] else { unreachable!() };
        let fmt_str = api::read_string(emu, fmt)?;
        let fmt_cnt = api::get_va_arg_count(emu, &fmt_str);

        let argv = emu.get_func_argv(arch::CALL_CONV_CDECL, 3 + fmt_cnt)?;
        let fin = api::do_str_format(emu, &fmt_str, &argv[3..], false)?;
        ctx.args.clear();
        ctx.args.append(&format!("{cid:#x}"));
        ctx.args.append(&format!("{level:#x}"));
        ctx.args.append(&fin);
        Ok(count_chars(&fin))
    }

    // ULONG vDbgPrintEx(ULONG ComponentId, ULONG Level, PCCH Format, va_list arglist);
    #[apihook("vDbgPrintEx", argc = 4, conv = arch::CALL_CONV_CDECL)]
    fn vDbgPrintEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_ComponentId, _Level, Format, arglist] = argv else { unreachable!() };
        let fmt_str = api::read_string(emu, Format)?;
        let count = api::get_va_arg_count(emu, &fmt_str);
        let vargs = api::va_args(emu, arglist, count)?;
        ctx.args.at(2).set_display(api::do_str_format(emu, &fmt_str, &vargs, false)?);
        Ok(ddk::STATUS_SUCCESS)
    }

    // ULONG vDbgPrintExWithPrefix(PCCH Prefix, ULONG ComponentId, ULONG Level, PCCH Format, va_list arglist);
    #[apihook("vDbgPrintExWithPrefix", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn vDbgPrintExWithPrefix(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[Prefix, _ComponentId, _Level, Format, arglist] = argv else { unreachable!() };
        let fmt_str = api::read_string(emu, Format)?;
        let count = api::get_va_arg_count(emu, &fmt_str);
        let vargs = api::va_args(emu, arglist, count)?;
        let prefix = api::read_string(emu, Prefix)?;
        ctx.args.at(3).set_display(prefix + &api::do_str_format(emu, &fmt_str, &vargs, false)?);
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlAnsiStringToUnicodeString(
    //     PUNICODE_STRING DestinationString, PCANSI_STRING SourceString, BOOLEAN AllocateDestinationString);
    #[apihook("RtlAnsiStringToUnicodeString", argc = 3)]
    pub fn RtlAnsiStringToUnicodeString(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        let &[DestinationString, SourceString, AllocateDestinationString] = argv else { unreachable!() };
        let mut nts = ddk::STATUS_SUCCESS;

        let ansi_str = api::read_ansi_string(emu, SourceString)?;
        let mut us = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), DestinationString)?;
        let size = count_chars(&ansi_str) * 2;

        if AllocateDestinationString != 0 {
            us.MaximumLength = size as u16;
            us.Buffer = emu.mem_alloc(size, &format!("api.struct.STRING.{ansi_str}"))?;
        } else if u64::from(us.MaximumLength) < size {
            nts = ddk::STATUS_UNSUCCESSFUL;
        }

        if nts == ddk::STATUS_SUCCESS {
            us.Length = size as u16;
            api::mem_write(emu, us.Buffer, &encode_utf16(&ansi_str))?;
            update_struct(emu, DestinationString, &us)?;
        }

        ctx.arg("SourceString").set_display(ansi_str);
        Ok(nts)
    }

    // VOID RtlInitAnsiString(PANSI_STRING DestinationString, PCSZ SourceString);
    #[apihook("RtlInitAnsiString", argc = 2)]
    pub fn RtlInitAnsiString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[DestinationString, SourceString] = argv else { unreachable!() };
        let mut ansi = ntos::STRING::new(emu.ptr_size);
        let mut ansi_str = String::new();
        if SourceString != 0 {
            ansi_str = api::read_string(emu, SourceString)?;
            let size = count_chars(&ansi_str) as u16;
            ansi.Length = size;
            ansi.MaximumLength = size;
            ansi.Buffer = SourceString;
        }
        write_struct(emu, DestinationString, &ansi)?;
        ctx.arg("SourceString").set_display(ansi_str);
        Ok(())
    }

    // VOID RtlInitUnicodeString(PUNICODE_STRING DestinationString, PCWSTR SourceString);
    #[apihook("RtlInitUnicodeString", argc = 2)]
    pub fn RtlInitUnicodeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[DestinationString, SourceString] = argv else { unreachable!() };
        let mut us = ntos::UNICODE_STRING::new(emu.ptr_size);
        let mut uni_str = String::new();
        if SourceString != 0 {
            uni_str = api::read_wide_string(emu, SourceString)?;
            let size = (count_chars(&uni_str) * 2) as u16;
            us.Length = size;
            us.MaximumLength = size;
            us.Buffer = SourceString;
        }
        write_struct(emu, DestinationString, &us)?;
        ctx.arg("SourceString").set_display(uni_str);
        Ok(())
    }

    // NTSTATUS RtlDuplicateUnicodeString(ULONG Flags, PCUNICODE_STRING StringIn, PUNICODE_STRING StringOut);
    #[apihook("RtlDuplicateUnicodeString", argc = 3)]
    pub fn RtlDuplicateUnicodeString(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        const NULL_TERMINATE: u64 = 1;
        const ALLOCATE_NULL_STRING: u64 = 2;
        let &[Flags, StringIn, StringOut] = argv else { unreachable!() };
        if StringIn == 0 || StringOut == 0 || Flags == ALLOCATE_NULL_STRING || Flags > 3 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let src = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), StringIn)?;
        if src.Length > src.MaximumLength || (src.Length != 0 && src.Buffer == 0) {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let mut data =
            if src.Length != 0 { emu.mem_read(src.Buffer, src.Length.into())? } else { Vec::new() };
        ctx.arg("StringIn").set_display(decode_utf16(&data));

        let mut dest = ntos::UNICODE_STRING::new(emu.ptr_size);
        if !data.is_empty() || Flags == NULL_TERMINATE | ALLOCATE_NULL_STRING {
            if Flags & NULL_TERMINATE != 0 {
                data.extend([0, 0]);
            }
            dest.Buffer = emu.mem_alloc(data.len() as u64, "api.struct.UNICODE_STRING")?;
            api::mem_write(emu, dest.Buffer, &data)?;
            dest.Length = src.Length;
            dest.MaximumLength = data.len() as u16;
        }
        write_struct(emu, StringOut, &dest)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID RtlFreeUnicodeString(PUNICODE_STRING UnicodeString);
    #[apihook("RtlFreeUnicodeString", argc = 1)]
    pub fn RtlFreeUnicodeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[UnicodeString] = argv else { unreachable!() };
        ctx.arg("UnicodeString").set_display(api::read_unicode_string(emu, UnicodeString)?);
        let us = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), UnicodeString)?;
        emu.mem_free(us.Buffer)
    }

    // PVOID ExAllocatePoolWithTag(POOL_TYPE PoolType, SIZE_T NumberOfBytes, ULONG Tag);
    #[apihook("ExAllocatePoolWithTag", argc = 3, conv = arch::CALL_CONV_STDCALL)]
    fn ExAllocatePoolWithTag(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[PoolType, NumberOfBytes, Tag] = argv else { unreachable!() };
        pool_alloc_with_tag(emu, ctx, PoolType, NumberOfBytes, Tag, 2)
    }

    // VOID ExFreePoolWithTag(PVOID P, ULONG Tag);
    #[apihook("ExFreePoolWithTag", argc = 2)]
    fn ExFreePoolWithTag(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[P, Tag] = argv else { unreachable!() };
        show_tag(ctx, Tag, 1);
        emu.mem_free(P)
    }

    // PIO_WORKITEM IoAllocateWorkItem(PDEVICE_OBJECT DeviceObject);
    #[apihook("IoAllocateWorkItem", argc = 1)]
    fn IoAllocateWorkItem(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[DeviceObject] = argv else { unreachable!() };
        let item = emu.pool_alloc(0, emu.ptr_size as u64 * 8, "IoWk")?;
        api::write_ptr(emu, item, DeviceObject)?;
        Ok(item)
    }

    // VOID IoQueueWorkItem(
    //     PIO_WORKITEM IoWorkItem, PIO_WORKITEM_ROUTINE WorkerRoutine, WORK_QUEUE_TYPE QueueType, PVOID Context);
    #[apihook("IoQueueWorkItem", argc = 4)]
    fn IoQueueWorkItem(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[IoWorkItem, WorkerRoutine, _QueueType, Context] = argv else { unreachable!() };
        let device = emu.read_ptr(IoWorkItem)?;
        api::setup_callback(emu, WorkerRoutine, &[device, Context])
    }

    // VOID IoFreeWorkItem(PIO_WORKITEM IoWorkItem);
    #[apihook("IoFreeWorkItem", argc = 1)]
    fn IoFreeWorkItem(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.mem_free(argv[0])
    }

    // PVOID ExAllocatePool(POOL_TYPE PoolType, SIZE_T NumberOfBytes);
    #[apihook("ExAllocatePool", argc = 2)]
    fn ExAllocatePool(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[PoolType, NumberOfBytes] = argv else { unreachable!() };
        emu.pool_alloc(to_u32(PoolType), NumberOfBytes, "None")
    }

    // PVOID ExAllocatePool2(POOL_FLAGS Flags, SIZE_T NumberOfBytes, ULONG Tag);
    /// POOL_FLAGS is a ULONG64 passed by value: two stack slots on x86, one register on x64. Four arguments cover the x86
    /// layout. On x64 the fourth slot is not used.
    #[apihook("ExAllocatePool2", argc = 4)]
    fn ExAllocatePool2(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        const POOL_FLAG_PAGED: u64 = 0x100;
        let &[first, second, third, fourth] = argv else { unreachable!() };
        let (Flags, Size, Tag, tag_slot) = if emu.ptr_size == 4 {
            ((second << 32) | first, third, fourth, 3)
        } else {
            (first, second, third, 2)
        };

        if Size == 0 {
            show_tag(ctx, Tag, tag_slot);
            return Ok(0);
        }
        let pool_type = if Flags & POOL_FLAG_PAGED != 0 {
            ddk::POOL_TYPE::PagedPool
        } else {
            ddk::POOL_TYPE::NonPagedPool
        };
        pool_alloc_with_tag(emu, ctx, pool_type.into(), Size, Tag, tag_slot)
    }

    // VOID ExFreePool(PVOID P);
    #[apihook("ExFreePool", argc = 1)]
    fn ExFreePool(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[P] = argv else { unreachable!() };
        emu.mem_free(P)
    }

    // VOID IoDeleteDriver(PDRIVER_OBJECT DriverObject);
    #[apihook("IoDeleteDriver", argc = 1)]
    fn IoDeleteDriver(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS IoCreateDevice(
    //     PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DEVICE_TYPE DeviceType,
    //     ULONG DeviceCharacteristics, BOOLEAN Exclusive, PDEVICE_OBJECT *DeviceObject);
    #[apihook("IoCreateDevice", argc = 7)]
    fn IoCreateDevice(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        create_device(emu, argv, ctx, argv[6])
    }

    // NTSTATUS IoCreateDeviceSecure(
    //     PDRIVER_OBJECT DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DEVICE_TYPE DeviceType,
    //     ULONG DeviceCharacteristics, BOOLEAN Exclusive, PCUNICODE_STRING DefaultSDDLString, LPCGUID DeviceClassGuid,
    //     PDEVICE_OBJECT *DeviceObject);
    #[apihook("IoCreateDeviceSecure", argc = 9)]
    fn IoCreateDeviceSecure(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        create_device(emu, argv, ctx, argv[8])
    }

    // NTSTATUS IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName);
    #[apihook("IoCreateSymbolicLink", argc = 2)]
    fn IoCreateSymbolicLink(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[SymbolicLinkName, DeviceName] = argv else { unreachable!() };
        let link_name = api::read_unicode_string(emu, SymbolicLinkName)?.replace('\0', "");
        let dev_name = api::read_unicode_string(emu, DeviceName)?.replace('\0', "");
        validate_kernel_mode(emu, "add_symlink")?;
        emu.om.add_symlink(&link_name, &dev_name);

        ctx.args.at(0).set_display(link_name);
        ctx.args.at(1).set_display(dev_name);
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID IofCompleteRequest(PIRP Irp, CCHAR PriorityBoost);
    #[apihook("IofCompleteRequest", argc = 2, conv = arch::CALL_CONV_FASTCALL)]
    fn IofCompleteRequest(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[_Irp, PriorityBoost] = argv else { unreachable!() };
        ctx.args.at(1).set_display(format!("{:#x}", 0xFF & PriorityBoost));
        Ok(())
    }

    // NTSTATUS IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName);
    #[apihook("IoDeleteSymbolicLink", argc = 1)]
    fn IoDeleteSymbolicLink(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[SymbolicLinkName] = argv else { unreachable!() };
        let link_name = api::read_unicode_string(emu, SymbolicLinkName)?.replace('\0', "");
        ctx.args.at(0).set_display(link_name);
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID KeInitializeMutex(PRKMUTEX Mutex, ULONG Level);
    #[apihook("KeInitializeMutex", argc = 2)]
    fn KeInitializeMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID IoDeleteDevice(PDEVICE_OBJECT DeviceObject);
    #[apihook("IoDeleteDevice", argc = 1)]
    fn IoDeleteDevice(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // BOOLEAN MmIsAddressValid(PVOID VirtualAddress);
    #[apihook("MmIsAddressValid", argc = 1)]
    fn MmIsAddressValid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[VirtualAddress] = argv else { unreachable!() };
        Ok(emu.is_address_valid(VirtualAddress))
    }

    // NTSTATUS ZwQuerySystemInformation(
    //     SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID SystemInformation, ULONG SystemInformationLength,
    //     PULONG ReturnLength);
    #[apihook("ZwQuerySystemInformation", argc = 4)]
    pub fn ZwQuerySystemInformation(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        use ddk::SYSTEM_INFORMATION_CLASS as class;

        let &[SystemInformationClass, SystemInformation, SystemInformationLength, ReturnLength] = argv else {
            unreachable!()
        };
        let mut size: u64 = 0;
        let mut nts = ddk::STATUS_INFO_LENGTH_MISMATCH;

        match to_u32(SystemInformationClass) {
            class::SystemModuleInformation => {
                let mods = emu.get_kernel_modules();
                let ptr_size = emu.ptr_size as u64;
                size = (mods.len() * ntos::SYSTEM_MODULE::new(emu.ptr_size).sizeof()) as u64 + ptr_size;

                if size <= SystemInformationLength && SystemInformationLength != 0 {
                    let mut buf_ptr = SystemInformation;
                    api::write_ptr(emu, buf_ptr, mods.len() as u64)?;
                    buf_ptr = buf_ptr.wrapping_add(ptr_size);

                    for (index, module) in mods.iter().enumerate() {
                        let mut sm = ntos::SYSTEM_MODULE::new(emu.ptr_size);
                        let image_name = {
                            let module = module.borrow();
                            sm.Base = module.base;
                            sm.Size = module.image_size as u32;
                            encode_ansi(&format!("\\??\\{}", module.emu_path))
                        };
                        let Some(field) = sm.ImageName.get_mut(..image_name.len()) else {
                            bail!(Value, "bytes too long ({}, maximum length 256)", image_name.len())
                        };
                        field.copy_from_slice(&image_name);
                        sm.LoadCount = 1;
                        sm.Index = index as u16;
                        let separator = image_name.iter().rposition(|byte| *byte == b'\\');
                        sm.ModuleNameOffset = separator.map_or(0, |position| position as u16 + 1);
                        write_struct(emu, buf_ptr, &sm)?;
                        buf_ptr = buf_ptr.wrapping_add(sm.sizeof() as u64);
                    }
                    nts = ddk::STATUS_SUCCESS;
                }
            }
            class::SystemBasicInformation => {
                let mut sbi = ntos::SYSTEM_BASIC_INFORMATION::new(emu.ptr_size);
                // The default clock interval of 15.625 ms, in 100 ns units
                sbi.TimerResolution = 156_250;
                sbi.PageSize = 0x1000;
                // 8 GB of 4 KB pages, the physical memory that GlobalMemoryStatus reports
                sbi.NumberOfPhysicalPages = 0x20_0000;
                sbi.LowestPhysicalPageNumber = 1;
                sbi.HighestPhysicalPageNumber = 0x20_0000;
                sbi.AllocationGranularity = 0x10000;
                sbi.MinimumUserModeAddress = 0x10000;
                sbi.MaximumUserModeAddress = kernel32::get_max_application_address(emu);
                sbi.ActiveProcessorsAffinityMask = (1 << kernel32::PROCESSOR_COUNT) - 1;
                sbi.NumberOfProcessors = kernel32::PROCESSOR_COUNT as u8;

                size = sbi.sizeof() as u64;
                // Windows accepts only the exact size for this class
                if SystemInformationLength == size {
                    write_struct(emu, SystemInformation, &sbi)?;
                    nts = ddk::STATUS_SUCCESS;
                }
            }
            class::SystemTimeOfDayInformation => {
                let mut tod = ntos::SYSTEM_TIMEOFDAY_INFORMATION::new(emu.ptr_size);
                tod.BootTime = kernel32::get_boot_time(emu);
                tod.CurrentTime = kernel32::get_system_time(emu)? as u64;

                if SystemInformationLength > tod.sizeof() as u64 {
                    return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
                }
                size = SystemInformationLength;
                api::mem_write(emu, SystemInformation, &tod.get_bytes()[..size as usize])?;
                nts = ddk::STATUS_SUCCESS;
            }
            class::SystemKernelDebuggerInformation => {
                if SystemInformation != 0 && SystemInformationLength >= 2 {
                    size = 2;
                    api::mem_write(emu, SystemInformation, &[0, 1])?;
                    nts = ddk::STATUS_SUCCESS;
                }
            }
            class::SystemCodeIntegrityInformation => {
                if SystemInformation != 0 && SystemInformationLength >= 8 {
                    // The Length and the CodeIntegrityOptions
                    api::mem_write(emu, SystemInformation, &[8, 0, 0, 0, 1, 0, 0, 0])?;
                    nts = ddk::STATUS_SUCCESS;
                }
            }
            class::SystemProcessInformation => {
                let processes = emu.get_processes().to_vec();
                let data = get_process_information(&processes, emu.ptr_size, SystemInformation);
                size = data.iter().map(|entry| entry.len() as u64).sum();

                if size <= SystemInformationLength {
                    let mut buf_ptr = SystemInformation;
                    for entry in data {
                        api::mem_write(emu, buf_ptr, &entry)?;
                        buf_ptr = buf_ptr.wrapping_add(entry.len() as u64);
                    }
                    nts = ddk::STATUS_SUCCESS;
                }
            }
            _ => return Ok(ddk::STATUS_INVALID_INFO_CLASS),
        }

        if ReturnLength != 0 {
            api::write_dword(emu, ReturnLength, size as u32)?;
        }
        Ok(nts)
    }

    // LONGLONG _allshl(LONGLONG a, LONG b);
    /// The x86 compiler helper takes the value in EDX:EAX and the count in CL, and returns the result in EDX:EAX.
    #[apihook("_allshl", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _allshl(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let count = emu.reg_read(arch::X86_REG_ECX) as u32 & 0xFF;
        let value = get_edx_eax(emu).checked_shl(count).unwrap_or(0);
        Ok(return_edx_eax(emu, value))
    }

    // LONGLONG _allshr(LONGLONG a, LONG b);
    /// The x86 compiler helper takes the value in EDX:EAX and the count in CL, and returns the arithmetic shift in EDX:EAX.
    #[apihook("_allshr", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _allshr(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let count = emu.reg_read(arch::X86_REG_ECX) as u32 & 0xFF;
        let value = get_edx_eax(emu) as i64 >> count.min(63);
        Ok(return_edx_eax(emu, value as u64))
    }

    // ULONGLONG _aullshr(ULONGLONG a, LONG b);
    /// The x86 compiler helper takes the value in EDX:EAX and the count in CL, and returns the logical shift in EDX:EAX.
    #[apihook("_aullshr", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _aullshr(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let count = emu.reg_read(arch::X86_REG_ECX) as u32 & 0xFF;
        let value = get_edx_eax(emu).checked_shr(count).unwrap_or(0);
        Ok(return_edx_eax(emu, value))
    }

    // LONGLONG _allmul(LONGLONG a, LONGLONG b);
    /// The x86 compiler helper returns the result in EDX:EAX.
    #[apihook("_allmul", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _allmul(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let (a, b) = get_int64_args(argv);
        Ok(return_edx_eax(emu, (a as u64).wrapping_mul(b as u64)))
    }

    // LONGLONG _alldiv(LONGLONG dividend, LONGLONG divisor);
    /// The x86 compiler helper returns the result in EDX:EAX. A divisor of 0 raises STATUS_INTEGER_DIVIDE_BY_ZERO in the
    /// caller.
    #[apihook("_alldiv", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _alldiv(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((quotient, _)) = divide(argv, true) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, quotient).into())))
    }

    // LONGLONG _allrem(LONGLONG dividend, LONGLONG divisor);
    /// The x86 compiler helper returns the result in EDX:EAX. A divisor of 0 raises STATUS_INTEGER_DIVIDE_BY_ZERO in the
    /// caller.
    #[apihook("_allrem", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _allrem(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((_, remainder)) = divide(argv, true) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, remainder).into())))
    }

    // ULONGLONG _aulldiv(ULONGLONG dividend, ULONGLONG divisor);
    /// The x86 compiler helper returns the result in EDX:EAX. A divisor of 0 raises STATUS_INTEGER_DIVIDE_BY_ZERO in the
    /// caller.
    #[apihook("_aulldiv", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _aulldiv(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((quotient, _)) = divide(argv, false) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, quotient).into())))
    }

    // ULONGLONG _aullrem(ULONGLONG dividend, ULONGLONG divisor);
    /// The x86 compiler helper returns the result in EDX:EAX. A divisor of 0 raises STATUS_INTEGER_DIVIDE_BY_ZERO in the
    /// caller.
    #[apihook("_aullrem", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _aullrem(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((_, remainder)) = divide(argv, false) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, remainder).into())))
    }

    // LONGLONG _alldvrm(LONGLONG dividend, LONGLONG divisor);
    /// The x86 compiler helper returns the quotient in EDX:EAX and the remainder in EBX:ECX. A divisor of 0 raises
    /// STATUS_INTEGER_DIVIDE_BY_ZERO in the caller.
    #[apihook("_alldvrm", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _alldvrm(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((quotient, remainder)) = divide(argv, true) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        write_u64_to_ebx_ecx(emu, remainder);
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, quotient).into())))
    }

    // ULONGLONG _aulldvrm(ULONGLONG dividend, ULONGLONG divisor);
    /// The x86 compiler helper returns the quotient in EDX:EAX and the remainder in EBX:ECX. A divisor of 0 raises
    /// STATUS_INTEGER_DIVIDE_BY_ZERO in the caller.
    #[apihook("_aulldvrm", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    pub fn _aulldvrm(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<HandlerResult> {
        let Some((quotient, remainder)) = divide(argv, false) else {
            return Ok(HandlerResult::Call(HandlerFunctionCall::new(raise_divide_by_zero, argv, ctx)));
        };
        write_u64_to_ebx_ecx(emu, remainder);
        Ok(HandlerResult::Return(Some(return_edx_eax(emu, quotient).into())))
    }

    // void _chkstk();
    /// The x86 compiler helper takes the frame size in EAX, moves ESP down by that size, and returns to the caller. The
    /// handler does not touch the pages of the new frame.
    #[apihook("_chkstk", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _chkstk(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        allocate_eax_bytes_on_stack(emu, 1)
    }

    // void _alloca_probe();
    /// The x86 compiler helper is the same function as _chkstk.
    #[apihook("_alloca_probe", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _alloca_probe(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::_chkstk(emu, argv, ctx)
    }

    // void _alloca_probe_8();
    /// The x86 compiler helper does the same as _chkstk, and then rounds ESP down to a multiple of 8.
    #[apihook("_alloca_probe_8", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _alloca_probe_8(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        allocate_eax_bytes_on_stack(emu, 8)
    }

    // void _alloca_probe_16();
    /// The x86 compiler helper does the same as _chkstk, and then rounds ESP down to a multiple of 16.
    #[apihook("_alloca_probe_16", argc = 0, conv = arch::CALL_CONV_CDECL)]
    pub fn _alloca_probe_16(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        allocate_eax_bytes_on_stack(emu, 16)
    }

    // void __chkstk();
    /// The x64 compiler helper takes the frame size in RAX and returns with RAX and RSP unchanged. The caller then moves
    /// RSP. The handler does not touch the pages of the new frame.
    #[apihook("__chkstk", argc = 0)]
    pub fn __chkstk(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // void RtlMoveMemory(void *Destination, const void *Source, size_t Length);
    #[apihook("RtlMoveMemory", argc = 3)]
    pub fn RtlMoveMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[Destination, Source, Length] = argv else { unreachable!() };
        let data = emu.mem_read(Source, Length as usize)?;
        api::mem_write(emu, Destination, &data)
    }

    // int _vsnprintf_s(char *buffer, size_t sizeOfBuffer, size_t count, const char *format, va_list argptr);
    #[apihook("_vsnprintf_s", argc = 5, conv = arch::CALL_CONV_CDECL)]
    fn _vsnprintf_s(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[buffer, sizeOfBuffer, count, format, argptr] = argv else { unreachable!() };
        let fmt_str = emu.read_mem_string(format, 1, 0)?;
        let arg_count = api::get_va_arg_count(emu, &fmt_str);
        let vargs = api::va_args(emu, argptr, arg_count)?;
        let fin = api::do_str_format(emu, &fmt_str, &vargs, false)?;
        ctx.args.at(3).set_display(fmt_str);
        write_secure_counted_string(emu, &fin, buffer, sizeOfBuffer, count)
    }

    // NTSTATUS PsCreateSystemThread(
    //     PHANDLE ThreadHandle, ULONG DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, HANDLE ProcessHandle,
    //     PCLIENT_ID ClientId, PKSTART_ROUTINE StartRoutine, PVOID StartContext);
    #[apihook("PsCreateSystemThread", argc = 7)]
    fn PsCreateSystemThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, _, _, ProcessHandle, ClientId, StartRoutine, StartContext] = argv else {
            unreachable!()
        };
        let mut process = None;
        if ProcessHandle != 0 {
            process = emu.get_handle_object::<Shared<Process>>(ProcessHandle);
            if process.is_none() {
                return Ok(ddk::STATUS_INVALID_HANDLE);
            }
        }

        let thread = emu.create_thread(StartRoutine, StartContext, process.as_ref(), None, false)?;
        api::write_ptr(emu, ThreadHandle, thread.as_ref().map_or(0, |(handle, _)| *handle))?;

        if ClientId != 0 {
            let Some((_, thread)) = thread else { bail!(Value, "'NoneType' object has no attribute 'tid'") };
            let mut cid = ntos::CLIENT_ID::new(emu.ptr_size);
            cid.UniqueProcess = if ProcessHandle == 0 { 4 } else { 0 };
            cid.UniqueThread = thread.borrow().tid.into();
            write_struct(emu, ClientId, &cid)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID RtlCopyUnicodeString(PUNICODE_STRING DestinationString, PCUNICODE_STRING SourceString);
    #[apihook("RtlCopyUnicodeString", argc = 2)]
    fn RtlCopyUnicodeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[DestinationString, SourceString] = argv else { unreachable!() };
        let mut dest = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), DestinationString)?;
        let mut src = ntos::UNICODE_STRING::new(emu.ptr_size);
        if SourceString != 0 {
            emu.mem_cast(&mut src, SourceString)?;
        }

        if src.Buffer == 0 || dest.Buffer == 0 {
            dest.Length = 0;
        } else {
            let to_copy = src.Length.min(dest.MaximumLength);
            let data = emu.mem_read(src.Buffer, to_copy.into())?;
            ctx.arg("SourceString").set_display(decode_utf16(&data));
            api::mem_write(emu, dest.Buffer, &data)?;
            dest.Length = to_copy;
        }
        update_struct(emu, DestinationString, &dest)
    }

    // BOOLEAN RtlEqualUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive);
    #[apihook("RtlEqualUnicodeString", argc = 3)]
    pub fn RtlEqualUnicodeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[String1, String2, CaseInSensitive] = argv else { unreachable!() };
        let s1 = api::read_unicode_string(emu, String1)?.replace('\0', "");
        let s2 = api::read_unicode_string(emu, String2)?.replace('\0', "");
        let is_equal = if CaseInSensitive != 0 { s1.to_lowercase() == s2.to_lowercase() } else { s1 == s2 };
        ctx.arg("String1").set_display(s1);
        ctx.arg("String2").set_display(s2);
        Ok(is_equal)
    }

    // LONG RtlCompareString(const STRING *String1, const STRING *String2, BOOLEAN CaseInSensitive);
    #[apihook("RtlCompareString", argc = 3)]
    pub fn RtlCompareString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[str1, str2, ci] = argv else { unreachable!() };
        let mut texts = [String::new(), String::new()];
        for (index, (text, address)) in texts.iter_mut().zip([str1, str2]).enumerate() {
            let ans = read_struct(emu, ntos::STRING::new(emu.ptr_size), address)?;
            let mut data = emu.mem_read(ans.Buffer, ans.Length.into())?;
            ctx.args.at(index).set_display(decode_ansi(&data));
            if ci & 0xFF != 0 {
                data.iter_mut().for_each(|byte| *byte = ANSI_UPPER_TABLE[usize::from(*byte)]);
            }
            // Latin-1 keeps the byte order of the compare.
            *text = data.into_iter().map(char::from).collect();
        }
        Ok(get_string_order(&texts[0], &texts[1], Fold::None))
    }

    // LONG RtlCompareUnicodeString(PCUNICODE_STRING String1, PCUNICODE_STRING String2, BOOLEAN CaseInSensitive);
    #[apihook("RtlCompareUnicodeString", argc = 3)]
    pub fn RtlCompareUnicodeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i32> {
        let &[str1, str2, ci] = argv else { unreachable!() };
        let mut texts = [Vec::new(), Vec::new()];
        for (index, (text, address)) in texts.iter_mut().zip([str1, str2]).enumerate() {
            let us = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), address)?;
            // Length is in bytes, and the compare uses whole characters.
            let data = emu.mem_read(us.Buffer, usize::from(us.Length & !1))?;
            ctx.args.at(index).set_display(decode_utf16(&data));
            // A surrogate has no upper case.
            let fold = |unit: u16| match char::from_u32(unit.into()) {
                Some(c) if ci & 0xFF != 0 => fold_upper(c) as u16,
                _ => unit,
            };
            *text = data.chunks_exact(2).map(|unit| fold(u16::from_le_bytes([unit[0], unit[1]]))).collect();
        }
        Ok(texts[0].cmp(&texts[1]) as i32)
    }

    // PIRP IoAllocateIrp(CCHAR StackSize, BOOLEAN ChargeQuota);
    #[apihook("IoAllocateIrp", argc = 2)]
    fn IoAllocateIrp(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[StackSize, _ChargeQuota] = argv else { unreachable!() };
        validate_kernel_mode(emu, "new_irp")?;
        let irp = Irp::new(emu)?;
        ctx.args.at(0).set_display(format!("{:#x}", StackSize & 0xFF));
        Ok(irp.address)
    }

    // VOID IoFreeIrp(PIRP Irp);
    #[apihook("IoFreeIrp", argc = 1)]
    fn IoFreeIrp(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID IoReuseIrp(PIRP Irp, NTSTATUS Iostatus);
    #[apihook("IoReuseIrp", argc = 2)]
    fn IoReuseIrp(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // PMDL IoAllocateMdl(
    //     PVOID VirtualAddress, ULONG Length, BOOLEAN SecondaryBuffer, BOOLEAN ChargeQuota, PIRP Irp);
    #[apihook("IoAllocateMdl", argc = 5)]
    fn IoAllocateMdl(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[VirtualAddress, Length, ..] = argv else { unreachable!() };
        new_mdl(emu, VirtualAddress, Length)
    }

    // VOID MmProbeAndLockPages(PMDL MemoryDescriptorList, KPROCESSOR_MODE AccessMode, LOCK_OPERATION Operation);
    #[apihook("MmProbeAndLockPages", argc = 3)]
    fn MmProbeAndLockPages(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS KeDelayExecutionThread(KPROCESSOR_MODE WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Interval);
    #[apihook("KeDelayExecutionThread", argc = 3)]
    fn KeDelayExecutionThread(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // LONG KeSetEvent(PRKEVENT Event, KPRIORITY Increment, BOOLEAN Wait);
    /// Speakeasy does not model kernel events, so the event does not change.
    #[apihook("KeSetEvent", argc = 3)]
    fn KeSetEvent(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    // PKEVENT IoCreateSynchronizationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle);
    #[apihook("IoCreateSynchronizationEvent", argc = 2)]
    fn IoCreateSynchronizationEvent(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let &[EventName, EventHandle] = argv else { unreachable!() };
        let name = api::read_unicode_string(emu, EventName)?;
        let (handle, event) = emu.create_event(&name)?;
        if EventHandle != 0 {
            api::write_ptr(emu, EventHandle, handle)?;
        }
        ctx.args.at(0).set_display(name);
        let address = event.borrow().address;
        Ok(address)
    }

    // VOID KeInitializeEvent(PRKEVENT Event, EVENT_TYPE Type, BOOLEAN State);
    #[apihook("KeInitializeEvent", argc = 3)]
    fn KeInitializeEvent(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // LONG KeResetEvent(PRKEVENT Event);
    #[apihook("KeResetEvent", argc = 1)]
    fn KeResetEvent(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    // VOID KeClearEvent(PRKEVENT Event);
    #[apihook("KeClearEvent", argc = 1)]
    fn KeClearEvent(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID KeInitializeTimer(PKTIMER Timer);
    #[apihook("KeInitializeTimer", argc = 1)]
    fn KeInitializeTimer(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // BOOLEAN KeSetTimer(PKTIMER Timer, LARGE_INTEGER DueTime, PKDPC Dpc);
    /// DueTime is passed by value: two stack slots on x86, one register on x64. Four arguments cover the x86 layout. On x64
    /// the fourth slot is not used.
    ///
    /// Speakeasy does not model kernel timers, so the DPC of the timer does not run.
    #[apihook("KeSetTimer", argc = 4)]
    fn KeSetTimer(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    // NTSTATUS PsLookupProcessByProcessId(HANDLE ProcessId, PEPROCESS *Process);
    #[apihook("PsLookupProcessByProcessId", argc = 2)]
    fn PsLookupProcessByProcessId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessId, Process] = argv else { unreachable!() };
        let object = if ProcessId == 4 {
            validate_kernel_mode(emu, "get_system_process")?;
            Some(Object::Process(emu.get_system_process().ok_or_else(|| missing_attribute("address"))?))
        } else {
            emu.get_object_from_id(ProcessId)
        };
        let Some(object) = object else { return Ok(ddk::STATUS_INVALID_CID) };
        write_object_address(emu, Process, &object)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ObOpenObjectByPointer(
    //     PVOID Object, ULONG HandleAttributes, PACCESS_STATE PassedAccessState, ACCESS_MASK DesiredAccess,
    //     POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PHANDLE Handle);
    #[apihook("ObOpenObjectByPointer", argc = 7)]
    fn ObOpenObjectByPointer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Object, _, _, _, _, _, Handle] = argv else { unreachable!() };
        let Some(object) = emu.get_object_from_addr(Object) else {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        };
        let handle = emu.get_object_handle(&object);
        write_handle(emu, Handle, handle)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwOpenProcess(
    //     PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, PCLIENT_ID ClientId);
    #[apihook("ZwOpenProcess", argc = 4)]
    pub fn ZwOpenProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, _DesiredAccess, _ObjectAttributes, ClientId] = argv else { unreachable!() };
        if ClientId == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER_MIX);
        }
        let pid = emu.read_ptr(ClientId)?;
        let handle = emu.open_process(to_u32(pid));
        if handle == 0 {
            return Ok(ddk::STATUS_INVALID_CID);
        }
        api::write_ptr(emu, ProcessHandle, handle)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PHANDLE TokenHandle);
    #[apihook("ZwOpenProcessToken", argc = 3)]
    pub fn ZwOpenProcessToken(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, _DesiredAccess, TokenHandle] = argv else { unreachable!() };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let token = process.borrow().token.clone();
        let handle = emu.new_handle(token);
        api::write_ptr(emu, TokenHandle, handle)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwQueryInformationToken(
    //     HANDLE TokenHandle, TOKEN_INFORMATION_CLASS TokenInformationClass, PVOID TokenInformation,
    //     ULONG TokenInformationLength, PULONG ReturnLength);
    #[apihook("ZwQueryInformationToken", argc = 5)]
    pub fn ZwQueryInformationToken(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[TokenHandle, TokenInformationClass, TokenInformation, TokenInformationLength, ReturnLength] =
            argv
        else {
            unreachable!()
        };
        if emu.get_handle_object::<Shared<Token>>(TokenHandle).is_none() {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        }
        let (status, size) =
            query_token_information(emu, TokenInformationClass, TokenInformation, TokenInformationLength)?;
        if ReturnLength != 0 {
            api::write_dword(emu, ReturnLength, size)?;
        }
        Ok(status)
    }

    // PPEB PsGetProcessPeb(PEPROCESS Process);
    #[apihook("PsGetProcessPeb", argc = 1)]
    fn PsGetProcessPeb(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[Process] = argv else { unreachable!() };
        match emu.get_object_from_addr(Process) {
            Some(Object::Process(process)) if emu.is_kernel_mode => emu.get_process_peb(&process),
            Some(Object::Process(process)) => Ok(process.borrow().peb.address),
            _ => Err(missing_attribute("peb_ldr_data")),
        }
    }

    // VOID KeStackAttachProcess(PRKPROCESS PROCESS, PRKAPC_STATE ApcState);
    #[apihook("KeStackAttachProcess", argc = 2)]
    fn KeStackAttachProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[PROCESS, _ApcState] = argv else { unreachable!() };
        emu.curr_process = match emu.get_object_from_addr(PROCESS) {
            Some(Object::Process(process)) => Some(process),
            _ => None,
        };
        Ok(())
    }

    // VOID KeUnstackDetachProcess(PRKAPC_STATE ApcState);
    /// Speakeasy does not save the process that KeStackAttachProcess replaced, so the attached process stays current.
    #[apihook("KeUnstackDetachProcess", argc = 1)]
    fn KeUnstackDetachProcess(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS ZwProtectVirtualMemory(
    //     HANDLE ProcessHandle, PVOID *BaseAddress, PSIZE_T RegionSize, ULONG NewProtection, PULONG OldProtection);
    /// Speakeasy does not check that the range is in one allocation.
    #[apihook("ZwProtectVirtualMemory", argc = 5)]
    pub fn ZwProtectVirtualMemory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, BaseAddress, RegionSize, NewProtection, OldProtection] = argv else {
            unreachable!()
        };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };

        let addr = emu.read_ptr(BaseAddress)?;
        let size = emu.read_ptr(RegionSize)?;
        ctx.arg("BaseAddress").set_display(format!("{addr:#x}"));
        ctx.arg("RegionSize").set_display(format!("{size:#x}"));
        ctx.arg("NewProtection").set_display(decode(&PAGE_PROTECTION_FLAGS::TABLE, NewProtection));
        if size == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        // Windows changes whole pages, and returns the page-aligned range to the caller.
        let page_mask = PAGE_SIZE - 1;
        let base = addr & !page_mask;
        let end = addr.checked_add(size).and_then(|end| end.checked_add(page_mask));
        let Some(end) = end else { return Ok(ddk::STATUS_CONFLICTING_ADDRESSES) };
        let region_size = (end & !page_mask) - base;
        // get_first_unmapped also returns the start of the range when the first page is unmapped.
        let is_mapped = emu.get_mem_region(base).is_some();
        if !is_mapped || get_first_unmapped(emu, base, region_size) != base {
            return Ok(ddk::STATUS_CONFLICTING_ADDRESSES);
        }

        // Windows returns the protection of the first page.
        let old = api::get_page_protection(emu, base);

        let new = api::win_perms_to_emu_perms(NewProtection as u32);
        let is_guard = NewProtection as u32 & PAGE_PROTECTION_FLAGS::PAGE_GUARD != 0;
        emu.protect_pages(base, region_size, new, is_guard)?;

        api::write_ptr(emu, BaseAddress, base)?;
        api::write_ptr(emu, RegionSize, region_size)?;
        if OldProtection != 0 {
            api::write_dword(emu, OldProtection, old)?;
        }

        let details = ProcessEventDetails {
            base: Some(base),
            size: Some(region_size),
            permissions: Some(get_prot_string(new).to_owned()),
            ..Default::default()
        };
        api::record_process_event(emu, &process, EventType::MemProtect, details)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwWriteVirtualMemory(
    //     HANDLE ProcessHandle, PVOID BaseAddress, PVOID Buffer, SIZE_T NumberOfBytesToWrite,
    //     PSIZE_T NumberOfBytesWritten);
    #[apihook("ZwWriteVirtualMemory", argc = 5)]
    pub fn ZwWriteVirtualMemory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, BaseAddress, Buffer, NumberOfBytesToWrite, NumberOfBytesWritten] = argv else {
            unreachable!()
        };
        let mut rv = ddk::STATUS_SUCCESS;
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        ctx.arg("ProcessHandle").set_display(&process.borrow().path);

        let mut data = Vec::new();
        if Buffer != 0 && BaseAddress != 0 {
            data = emu.mem_read(Buffer, NumberOfBytesToWrite as usize)?;
            api::mem_write(emu, BaseAddress, &data)?;
            if NumberOfBytesWritten != 0 {
                api::write_ptr(emu, NumberOfBytesWritten, data.len() as u64)?;
            }
            process.borrow_mut().is_modified = true;
        } else {
            rv = ddk::STATUS_INVALID_PARAMETER;
        }

        let details = ProcessEventDetails {
            base: Some(BaseAddress),
            size: Some(NumberOfBytesToWrite),
            data: Some(&data),
            ..Default::default()
        };
        api::record_process_event(emu, &process, EventType::MemWrite, details)?;
        Ok(rv)
    }

    // NTSTATUS ZwAllocateVirtualMemory(
    //     HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, PSIZE_T RegionSize, ULONG AllocationType,
    //     ULONG PageProtection);
    /// Speakeasy ignores ZeroBits.
    #[apihook("ZwAllocateVirtualMemory", argc = 6)]
    pub fn ZwAllocateVirtualMemory(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[ProcessHandle, BaseAddress, _ZeroBits, RegionSize, AllocationType, PageProtection] = argv
        else {
            unreachable!()
        };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let tag = format!("api.ZwAllocateVirtualMemory.{}", process.borrow().image);
        let address = emu.read_ptr(BaseAddress)?;
        let size = emu.read_ptr(RegionSize)?;
        let (rv, base, size) = api::allocate_virtual_memory(
            emu,
            Some(&process),
            address,
            size,
            AllocationType,
            PageProtection,
            &tag,
        )?;
        if rv == ddk::STATUS_SUCCESS {
            api::write_ptr(emu, BaseAddress, base)?;
            api::write_ptr(emu, RegionSize, size)?;
        }
        Ok(rv)
    }

    // NTSTATUS PsLookupThreadByThreadId(HANDLE ThreadId, PETHREAD *Thread);
    #[apihook("PsLookupThreadByThreadId", argc = 2)]
    fn PsLookupThreadByThreadId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadId, Thread] = argv else { unreachable!() };
        match emu.get_object_from_id(ThreadId) {
            Some(object) => {
                write_object_address(emu, Thread, &object)?;
                Ok(ddk::STATUS_SUCCESS)
            }
            None => {
                api::write_ptr(emu, Thread, 0)?;
                Ok(ddk::STATUS_INVALID_PARAMETER)
            }
        }
    }

    // NTSTATUS RtlGetVersion(PRTL_OSVERSIONINFOW VersionInformation);
    #[apihook("RtlGetVersion", argc = 1)]
    pub fn RtlGetVersion(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[VersionInformation] = argv else { unreachable!() };
        let size = emu.read_u32(VersionInformation)?;
        let [major, minor, build] = get_os_version(emu);

        // Windows writes each field of the structure. The fields that the handler does not set, such as szCSDVersion (no
        // service pack), are zero and not the old bytes of the guest buffer.
        let mut vi = ntos::RTL_OSVERSIONINFOEXW::new(emu.ptr_size);
        vi.dwOSVersionInfoSize = size;
        vi.dwMajorVersion = major;
        vi.dwMinorVersion = minor;
        vi.dwBuildNumber = build;
        vi.dwPlatformId = windefs::VER_PLATFORM_WIN32_NT;
        vi.wProductType = windefs::VER_NT_WORKSTATION as u8;
        let mut data = vi.get_bytes();
        // Windows writes the extended fields only when the caller gives the size of RTL_OSVERSIONINFOEXW.
        if size as usize != data.len() {
            data.truncate(ntos::RTL_OSVERSIONINFOW::new(emu.ptr_size).sizeof());
        }
        api::mem_write(emu, VersionInformation, &data)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS KeWaitForSingleObject(
    //     PVOID Object, KWAIT_REASON WaitReason, KPROCESSOR_MODE WaitMode, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
    #[apihook("KeWaitForSingleObject", argc = 5)]
    fn KeWaitForSingleObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID KeInitializeApc(
    //     PKAPC Apc, PKTHREAD Thread, KAPC_ENVIRONMENT Environment, PKKERNEL_ROUTINE KernelRoutine,
    //     PKRUNDOWN_ROUTINE RundownRoutine, PKNORMAL_ROUTINE NormalRoutine, KPROCESSOR_MODE ProcessorMode,
    //     PVOID NormalContext);
    /// The handler does not write the KAPC.
    #[apihook("KeInitializeApc", argc = 8)]
    fn KeInitializeApc(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // PVOID MmMapLockedPagesSpecifyCache(
    //     PMDL MemoryDescriptorList, KPROCESSOR_MODE AccessMode, MEMORY_CACHING_TYPE CacheType, PVOID RequestedAddress,
    //     ULONG BugCheckOnFailure, ULONG Priority);
    #[apihook("MmMapLockedPagesSpecifyCache", argc = 6)]
    fn MmMapLockedPagesSpecifyCache(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let mdl = read_struct(emu, ntos::MDL::new(emu.ptr_size), argv[0])?;
        Ok(mdl.StartVa.wrapping_add(mdl.ByteOffset.into()))
    }

    // BOOLEAN KeInsertQueueApc(PKAPC Apc, PVOID SystemArgument1, PVOID SystemArgument2, KPRIORITY PriorityBoost);
    #[apihook("KeInsertQueueApc", argc = 4)]
    fn KeInsertQueueApc(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    // VOID KeInitializeDpc(PRKDPC Dpc, PKDEFERRED_ROUTINE DeferredRoutine, PVOID DeferredContext);
    #[apihook("KeInitializeDpc", argc = 3)]
    fn KeInitializeDpc(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS ObReferenceObjectByName(
    //     PUNICODE_STRING ObjectName, ULONG Attributes, PACCESS_STATE PassedAccessState, ACCESS_MASK DesiredAccess,
    //     POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID ParseContext, PVOID *Object);
    #[apihook("ObReferenceObjectByName", argc = 8)]
    fn ObReferenceObjectByName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ObjectName, _, _, _, _, _, _, Object] = argv else { unreachable!() };
        if ObjectName == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let name = api::read_unicode_string(emu, ObjectName)?.replace('\0', "");
        ctx.args.at(0).set_display(&name);
        let Some(object) = emu.get_object_from_name(&name) else {
            return Ok(ddk::STATUS_OBJECT_NAME_NOT_FOUND);
        };
        write_object_address(emu, Object, &object)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS IoGetDeviceObjectPointer(
    //     PUNICODE_STRING ObjectName, ACCESS_MASK DesiredAccess, PFILE_OBJECT *FileObject, PDEVICE_OBJECT *DeviceObject);
    #[apihook("IoGetDeviceObjectPointer", argc = 4)]
    fn IoGetDeviceObjectPointer(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ObjectName, _DesiredAccess, FileObject, DeviceObject] = argv else { unreachable!() };
        let name = api::read_unicode_string(emu, ObjectName)?.replace('\0', "");
        ctx.args.at(0).set_display(&name);

        let Some(object) = emu.get_object_from_name(&name) else { return Ok(ddk::STATUS_INVALID_PARAMETER) };
        let Object::Device(device) = &object else {
            bail!(Value, "'{}' object has no attribute 'file_object'", get_type_name(&object))
        };
        let file_object = device.borrow().file_object.as_ref().map(|file| file.borrow().address);
        if let Some(address) = file_object {
            api::write_ptr(emu, FileObject, address)?;
        }
        write_object_address(emu, DeviceObject, &object)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS PsTerminateSystemThread(NTSTATUS ExitStatus);
    #[apihook("PsTerminateSystemThread", argc = 1)]
    fn PsTerminateSystemThread(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID IoRegisterBootDriverReinitialization(
    //     PDRIVER_OBJECT DriverObject, PDRIVER_REINITIALIZE DriverReinitializationRoutine, PVOID Context);
    #[apihook("IoRegisterBootDriverReinitialization", argc = 3)]
    fn IoRegisterBootDriverReinitialization(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        let &[DriverObject, DriverReinitializationRoutine, Context] = argv else { unreachable!() };
        let args = [DriverObject, Context, 1];
        api::queue_run(emu, RunType::DriverReinit, DriverReinitializationRoutine, &args, None)
    }

    // NTSTATUS KdDisableDebugger();
    #[apihook("KdDisableDebugger", argc = 0)]
    fn KdDisableDebugger(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_DEBUGGER_INACTIVE)
    }

    // NTSTATUS KdChangeOption(
    //     KD_OPTION Option, ULONG InBufferBytes, PVOID InBuffer, ULONG OutBufferBytes, PVOID OutBuffer,
    //     PULONG OutBufferNeeded);
    #[apihook("KdChangeOption", argc = 6)]
    fn KdChangeOption(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_DEBUGGER_INACTIVE)
    }

    // PVOID MmGetSystemRoutineAddress(PUNICODE_STRING SystemRoutineName);
    #[apihook("MmGetSystemRoutineAddress", argc = 1)]
    fn MmGetSystemRoutineAddress(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[SystemRoutineName] = argv else { unreachable!() };
        let name = api::read_unicode_string(emu, SystemRoutineName)?;
        let mut address = 0;
        for module in ["ntoskrnl", "hal"] {
            if let Some(module) = emu.get_mod_by_name(module) {
                address = emu.resolve_export(&module, &name.as_str().into(), false)?;
                if address != 0 {
                    break;
                }
            }
        }
        ctx.args.at(0).set_display(name);
        Ok(address)
    }

    // VOID KeQuerySystemTime(PLARGE_INTEGER CurrentTime);
    #[apihook("KeQuerySystemTime", argc = 1)]
    fn KeQuerySystemTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[CurrentTime] = argv else { unreachable!() };
        let time = kernel32::get_system_time(emu)?;
        api::write_qword(emu, CurrentTime, time as u64)
    }

    // VOID KeQuerySystemTimePrecise(PLARGE_INTEGER CurrentTime);
    #[apihook("KeQuerySystemTimePrecise", argc = 1)]
    fn KeQuerySystemTimePrecise(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Self::KeQuerySystemTime(emu, argv, ctx)
    }

    // VOID RtlTimeToTimeFields(PLARGE_INTEGER Time, PTIME_FIELDS TimeFields);
    #[apihook("RtlTimeToTimeFields", argc = 2)]
    pub fn RtlTimeToTimeFields(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        /// The microseconds from 1601-01-01 to 1970-01-01.
        const EPOCH_DIFFERENCE: i64 = 11_644_473_600_000_000;
        let &[Time, TimeFields] = argv else { unreachable!() };
        let quad = emu.read_u64(Time)?;
        // The handler does not support a time after the year 9999.
        let Ok(dt) = DateTime::from_unix_micros((quad / 10) as i64 - EPOCH_DIFFERENCE) else { return Ok(()) };
        let mut tf = ntos::TIME_FIELDS::new(emu.ptr_size);
        tf.Year = dt.year() as u16;
        tf.Month = dt.month() as u16;
        tf.Day = dt.day() as u16;
        tf.Hour = dt.hour() as u16;
        tf.Minute = dt.minute() as u16;
        tf.Second = dt.second() as u16;
        tf.Milliseconds = (quad / 10000 % 1000) as u16;
        // Sunday is 0.
        tf.Weekday = ((dt.weekday() + 1) % 7) as u16;
        write_struct(emu, TimeFields, &tf)
    }

    // VOID ExSystemTimeToLocalTime(PLARGE_INTEGER SystemTime, PLARGE_INTEGER LocalTime);
    #[apihook("ExSystemTimeToLocalTime", argc = 2)]
    fn ExSystemTimeToLocalTime(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[SystemTime, LocalTime] = argv else { unreachable!() };
        let time = emu.read_u64(SystemTime)?;
        api::write_qword(emu, LocalTime, time)
    }

    // NTSTATUS CmRegisterCallbackEx(
    //     PEX_CALLBACK_FUNCTION Function, PCUNICODE_STRING Altitude, PVOID Driver, PVOID Context, PLARGE_INTEGER Cookie,
    //     PVOID Reserved);
    #[apihook("CmRegisterCallbackEx", argc = 6)]
    fn CmRegisterCallbackEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // TODO: Emulate the callback routine
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS CmRegisterCallback(PEX_CALLBACK_FUNCTION Function, PVOID Context, PLARGE_INTEGER Cookie);
    #[apihook("CmRegisterCallback", argc = 3)]
    fn CmRegisterCallback(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // TODO: Emulate the callback routine
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS CmUnRegisterCallback(LARGE_INTEGER Cookie);
    /// Cookie is passed by value: two stack slots on x86, one register on x64. Two arguments cover the x86 layout. On x64
    /// the second slot is not used.
    #[apihook("CmUnRegisterCallback", argc = 2)]
    fn CmUnRegisterCallback(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS EtwRegister(
    //     LPCGUID ProviderId, PETWENABLECALLBACK EnableCallback, PVOID CallbackContext, PREGHANDLE RegHandle);
    #[apihook("EtwRegister", argc = 4)]
    fn EtwRegister(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ProviderId, _EnableCallback, _CallbackContext, _RegHandle] = argv else { unreachable!() };
        let guid = convert_guid_bytes_to_str(&emu.mem_read(ProviderId, 16)?)?;
        ctx.args.at(0).set_display(guid.trim_matches(['{', '}']).to_lowercase());
        Ok(ddk::STATUS_SUCCESS)
    }

    // PVOID RtlImageDirectoryEntryToData(
    //     PVOID BaseOfImage, BOOLEAN MappedAsImage, USHORT DirectoryEntry, PULONG Size);
    #[apihook("RtlImageDirectoryEntryToData", argc = 4)]
    pub fn RtlImageDirectoryEntryToData(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let &[BaseOfImage, MappedAsImage, DirectoryEntry, Size] = argv else { unreachable!() };
        let MappedAsImage = MappedAsImage & 0xFF;
        let DirectoryEntry = DirectoryEntry & 0xFFFF;
        ctx.arg("MappedAsImage").set_display(format!("{MappedAsImage:#x}"));

        let end = emu.get_address_map(BaseOfImage).map(|map| map.borrow().base + map.borrow().size);
        let Some(end) = end else { return Ok(0) };
        let data = emu.mem_read(BaseOfImage, (end - BaseOfImage).min(0x1000) as usize)?;
        let pe = match Pe::new(data, true) {
            Err(PeError::Format(_)) => return Ok(0),
            pe => pe?,
        };
        let directory = pe.OPTIONAL_HEADER.DATA_DIRECTORY.get(DirectoryEntry as usize);
        let Some(directory) = directory.filter(|directory| directory.VirtualAddress != 0) else {
            return Ok(0);
        };
        let rva = directory.VirtualAddress;
        api::write_dword(emu, Size, directory.Size)?;
        if MappedAsImage != 0 || rva < pe.OPTIONAL_HEADER.SizeOfHeaders {
            return Ok(BaseOfImage.wrapping_add(rva.into()));
        }
        match pe.get_offset_from_rva(rva.into()) {
            Err(PeError::Format(_)) => Ok(0),
            offset => Ok(BaseOfImage.wrapping_add(offset?)),
        }
    }

    // PIMAGE_NT_HEADERS RtlImageNtHeader(PVOID BaseOfImage);
    #[apihook("RtlImageNtHeader", argc = 1)]
    pub fn RtlImageNtHeader(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[BaseOfImage] = argv else { unreachable!() };
        get_nt_headers(emu, BaseOfImage)
    }

    // NTSTATUS RtlImageNtHeaderEx(ULONG Flags, PVOID BaseOfImage, ULONG64 Size, PIMAGE_NT_HEADERS *OutHeaders);
    /// Size is a ULONG64 passed by value: two stack slots on x86, one register on x64. Five arguments cover the x86 layout.
    /// On x64 the fifth slot is not used.
    #[apihook("RtlImageNtHeaderEx", argc = 5)]
    pub fn RtlImageNtHeaderEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        const NO_RANGE_CHECK: u64 = ddk::RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK as u64;
        let &[Flags, BaseOfImage, third, fourth, fifth] = argv else { unreachable!() };
        let (Size, OutHeaders) =
            if emu.ptr_size == 4 { ((fourth << 32) | third, fifth) } else { (third, fourth) };

        if OutHeaders == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        api::write_ptr(emu, OutHeaders, 0)?;
        if Flags & !NO_RANGE_CHECK != 0 || BaseOfImage == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let nt = get_nt_headers(emu, BaseOfImage)?;
        if nt == 0 {
            return Ok(ddk::STATUS_INVALID_IMAGE_FORMAT);
        }
        // Size must hold the DOS header and must go past the end of the IMAGE_FILE_HEADER
        if Flags & NO_RANGE_CHECK == 0 && (Size < 0x40 || nt - BaseOfImage + 0x18 >= Size) {
            return Ok(ddk::STATUS_INVALID_IMAGE_FORMAT);
        }
        api::write_ptr(emu, OutHeaders, nt)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
    #[apihook("ZwOpenEvent", argc = 3)]
    fn ZwOpenEvent(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[EventHandle, _DesiredAccess, ObjectAttributes] = argv else { unreachable!() };
        let name = read_object_name(emu, ObjectAttributes)?.unwrap_or_default();
        let rv = match emu.get_object_from_name(&name) {
            None => ddk::STATUS_OBJECT_NAME_NOT_FOUND,
            Some(object) => {
                if EventHandle != 0 {
                    let handle = emu.get_object_handle(&object);
                    write_handle(emu, EventHandle, handle)?;
                }
                ddk::STATUS_SUCCESS
            }
        };
        if !name.is_empty() {
            ctx.arg("ObjectAttributes").set_display(name);
        }
        Ok(rv)
    }

    // NTSTATUS ZwCreateEvent(
    //     PHANDLE EventHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, EVENT_TYPE EventType,
    //     BOOLEAN InitialState);
    #[apihook("ZwCreateEvent", argc = 5)]
    fn ZwCreateEvent(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[EventHandle, _DesiredAccess, ObjectAttributes, _EventType, InitialState] = argv else {
            unreachable!()
        };
        let name = read_object_name(emu, ObjectAttributes)?.unwrap_or_default();
        let (handle, _) = emu.create_event(&name)?;
        if EventHandle != 0 {
            api::write_ptr(emu, EventHandle, handle)?;
        }
        if !name.is_empty() {
            ctx.arg("ObjectAttributes").set_display(name);
        }
        ctx.arg("InitialState").set_display(format!("{:#x}", 0xFF & InitialState));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ExInitializeResourceLite(PERESOURCE Resource);
    #[apihook("ExInitializeResourceLite", argc = 1)]
    fn ExInitializeResourceLite(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID KeEnterCriticalRegion();
    #[apihook("KeEnterCriticalRegion", argc = 0)]
    fn KeEnterCriticalRegion(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // BOOLEAN ExAcquireResourceExclusiveLite(PERESOURCE Resource, BOOLEAN Wait);
    #[apihook("ExAcquireResourceExclusiveLite", argc = 2)]
    fn ExAcquireResourceExclusiveLite(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    // BOOLEAN ExAcquireResourceSharedLite(PERESOURCE Resource, BOOLEAN Wait);
    #[apihook("ExAcquireResourceSharedLite", argc = 2)]
    fn ExAcquireResourceSharedLite(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    // VOID ExReleaseResourceLite(PERESOURCE Resource);
    #[apihook("ExReleaseResourceLite", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ExReleaseResourceLite(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID ExAcquireFastMutex(PFAST_MUTEX FastMutex);
    #[apihook("ExAcquireFastMutex", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ExAcquireFastMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID ExReleaseFastMutex(PFAST_MUTEX FastMutex);
    #[apihook("ExReleaseFastMutex", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ExReleaseFastMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // LONG_PTR ObfReferenceObject(PVOID Object);
    /// Speakeasy counts only the references of the object manager and of handles, so the count does not change.
    #[apihook("ObfReferenceObject", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ObfReferenceObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    // ULONG RtlLengthRequiredSid(ULONG SubAuthorityCount);
    #[apihook("RtlLengthRequiredSid", argc = 1)]
    pub fn RtlLengthRequiredSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[SubAuthorityCount] = argv else { unreachable!() };
        let header = windefs::SID::new(emu.ptr_size, 0);
        Ok(SubAuthorityCount.wrapping_mul(4).wrapping_add(header.sizeof() as u64))
    }

    // NTSTATUS RtlInitializeSid(
    //     PSID Sid, PSID_IDENTIFIER_AUTHORITY IdentifierAuthority, UCHAR SubAuthorityCount);
    #[apihook("RtlInitializeSid", argc = 3)]
    pub fn RtlInitializeSid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Sid, IdentifierAuthority, SubAuthorityCount] = argv else { unreachable!() };
        let SubAuthorityCount = SubAuthorityCount as u8;
        if SubAuthorityCount > 15 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let mut header = windefs::SID::new(emu.ptr_size, 0);
        header.Revision = 1;
        header.SubAuthorityCount = SubAuthorityCount;
        header.IdentifierAuthority = emu.mem_read(IdentifierAuthority, 6)?;
        // Windows writes the header and does not change SubAuthority.
        write_struct(emu, Sid, &header)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // PULONG RtlSubAuthoritySid(PSID Sid, ULONG SubAuthority);
    #[apihook("RtlSubAuthoritySid", argc = 2)]
    pub fn RtlSubAuthoritySid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[Sid, SubAuthority] = argv else { unreachable!() };
        let header = windefs::SID::new(emu.ptr_size, 0);
        Ok(SubAuthority.wrapping_mul(4).wrapping_add(header.sizeof() as u64).wrapping_add(Sid))
    }

    // NTSTATUS RtlCreateAcl(PACL Acl, ULONG AclLength, ULONG AclRevision);
    #[apihook("RtlCreateAcl", argc = 3)]
    fn RtlCreateAcl(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // TODO: write the ACL
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlSetDaclSecurityDescriptor(
    //     PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN DaclPresent, PACL Dacl, BOOLEAN DaclDefaulted);
    #[apihook("RtlSetDaclSecurityDescriptor", argc = 4)]
    fn RtlSetDaclSecurityDescriptor(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        // TODO: change the security descriptor
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ObSetSecurityObjectByPointer(
    //     PVOID Object, SECURITY_INFORMATION SecurityInformation, PSECURITY_DESCRIPTOR SecurityDescriptor);
    #[apihook("ObSetSecurityObjectByPointer", argc = 3)]
    fn ObSetSecurityObjectByPointer(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        // TODO: change the security of the object
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Revision);
    #[apihook("RtlCreateSecurityDescriptor", argc = 2)]
    fn RtlCreateSecurityDescriptor(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        // TODO: write the security descriptor
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlAddAccessAllowedAce(PACL Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid);
    #[apihook("RtlAddAccessAllowedAce", argc = 4)]
    fn RtlAddAccessAllowedAce(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        // TODO: write the ACE
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID PoDeletePowerRequest(PVOID PowerRequest);
    #[apihook("PoDeletePowerRequest", argc = 1)]
    fn PoDeletePowerRequest(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS IoWMIRegistrationControl(PDEVICE_OBJECT DeviceObject, ULONG Action);
    #[apihook("IoWMIRegistrationControl", argc = 2)]
    fn IoWMIRegistrationControl(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DeviceObject, _Action] = argv else { unreachable!() };
        Ok(if DeviceObject != 0 { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_PARAMETER })
    }

    // VOID ObMakeTemporaryObject(PVOID Object);
    #[apihook("ObMakeTemporaryObject", argc = 1)]
    fn ObMakeTemporaryObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS RtlGetCompressionWorkSpaceSize(
    //     USHORT CompressionFormatAndEngine, PULONG CompressBufferWorkSpaceSize, PULONG CompressFragmentWorkSpaceSize);
    #[apihook("RtlGetCompressionWorkSpaceSize", argc = 3)]
    pub fn RtlGetCompressionWorkSpaceSize(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_, CompressBufferWorkSpaceSize, CompressFragmentWorkSpaceSize] = argv else { unreachable!() };
        for address in [CompressBufferWorkSpaceSize, CompressFragmentWorkSpaceSize] {
            if address != 0 {
                api::write_dword(emu, address, 0x1000)?;
            }
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlCompressBuffer(
    //     USHORT CompressionFormatAndEngine, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    //     PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG UncompressedChunkSize, PULONG FinalCompressedSize,
    //     PVOID WorkSpace);
    /// The output is valid LZNT1, but its bytes can differ from the output of Windows.
    #[apihook("RtlCompressBuffer", argc = 8)]
    pub fn RtlCompressBuffer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[format, source, source_size, target, target_size, _, FinalCompressedSize, _] = argv else {
            unreachable!()
        };
        match format as u32 & 0xFF {
            ddk::COMPRESSION_FORMAT_NONE | ddk::COMPRESSION_FORMAT_DEFAULT => {
                return Ok(ddk::STATUS_INVALID_PARAMETER);
            }
            ddk::COMPRESSION_FORMAT_LZNT1 => {}
            _ => return Ok(ddk::STATUS_UNSUPPORTED_COMPRESSION),
        }
        let engine = format as u32 & 0xFF00;
        if ![ddk::COMPRESSION_ENGINE_STANDARD, ddk::COMPRESSION_ENGINE_MAXIMUM].contains(&engine) {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        }

        let data = emu.mem_read(source, source_size as u32 as usize)?;
        let compressed = lznt1::compress(&data);
        if compressed.len() > target_size as u32 as usize {
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }

        api::mem_write(emu, target, &compressed)?;
        api::write_dword(emu, FinalCompressedSize, compressed.len() as u32)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlDecompressBuffer(
    //     USHORT CompressionFormat, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize, PUCHAR CompressedBuffer,
    //     ULONG CompressedBufferSize, PULONG FinalUncompressedSize);
    #[apihook("RtlDecompressBuffer", argc = 6)]
    pub fn RtlDecompressBuffer(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[format, target, target_size, source, source_size, FinalUncompressedSize] = argv else {
            unreachable!()
        };
        if format as u32 & 0xFF != ddk::COMPRESSION_FORMAT_LZNT1 {
            return Ok(ddk::STATUS_UNSUPPORTED_COMPRESSION);
        }

        let data = emu.mem_read(source, source_size as u32 as usize)?;
        let Some(decompressed) = lznt1::decompress(&data) else {
            return Ok(ddk::STATUS_BAD_COMPRESSION_BUFFER);
        };
        if (target_size as u32 as usize) < decompressed.len() {
            return Ok(ddk::STATUS_BAD_COMPRESSION_BUFFER);
        }

        api::write_dword(emu, FinalUncompressedSize, decompressed.len() as u32)?;
        api::mem_write(emu, target, &decompressed)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // PVOID FsRtlAllocatePool(POOL_TYPE PoolType, ULONG NumberOfBytes);
    #[apihook("FsRtlAllocatePool", argc = 2)]
    fn FsRtlAllocatePool(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[PoolType, NumberOfBytes] = argv else { unreachable!() };
        emu.pool_alloc(to_u32(PoolType), NumberOfBytes, "None")
    }

    // NTSTATUS IofCallDriver(PDEVICE_OBJECT DeviceObject, PIRP Irp);
    /// Speakeasy does not call the dispatch routine of the target driver or the completion routines. The IRP completes with
    /// STATUS_SUCCESS.
    #[apihook("IofCallDriver", argc = 2, conv = arch::CALL_CONV_FASTCALL)]
    fn IofCallDriver(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_DeviceObject, Irp] = argv else { unreachable!() };
        let mut irp = read_struct(emu, ntos::IRP::new(emu.ptr_size), Irp)?;
        irp.IoStatus.Status = 0;
        update_struct(emu, Irp, &irp)?;
        if irp.UserIosb != 0 {
            write_struct(emu, irp.UserIosb, &irp.IoStatus)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS IoSetCompletionRoutineEx(
    //     PDEVICE_OBJECT DeviceObject, PIRP Irp, PIO_COMPLETION_ROUTINE CompletionRoutine, PVOID Context,
    //     BOOLEAN InvokeOnSuccess, BOOLEAN InvokeOnError, BOOLEAN InvokeOnCancel);
    #[apihook("IoSetCompletionRoutineEx", argc = 7)]
    fn IoSetCompletionRoutineEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID ExQueueWorkItem(PWORK_QUEUE_ITEM WorkItem, WORK_QUEUE_TYPE QueueType);
    /// Speakeasy does not run the work item.
    #[apihook("ExQueueWorkItem", argc = 2)]
    fn ExQueueWorkItem(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // NTSTATUS ZwDeviceIoControlFile(
    //     HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    //     ULONG IoControlCode, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength);
    #[apihook("ZwDeviceIoControlFile", argc = 10)]
    fn ZwDeviceIoControlFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[
            FileHandle,
            _Event,
            _ApcRoutine,
            _ApcContext,
            _IoStatusBlock,
            IoControlCode,
            InputBuffer,
            InputBufferLength,
            OutputBuffer,
            OutputBufferLength,
        ] = argv
        else {
            unreachable!()
        };
        let Some(object) = emu.get_object_from_handle(FileHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };

        let input = if InputBuffer != 0 {
            emu.mem_read(InputBuffer, InputBufferLength as usize)?
        } else {
            Vec::new()
        };
        let (mut nts, output) = match object {
            Object::Device(device) => emu.dev_ioctl(&device, to_u32(IoControlCode), &input),
            _ => (ddk::STATUS_INVALID_DEVICE_REQUEST, Vec::new()),
        };

        if OutputBuffer != 0 {
            if OutputBufferLength < output.len() as u64 {
                nts = ddk::STATUS_BUFFER_TOO_SMALL;
            } else {
                api::mem_write(emu, OutputBuffer, &output)?;
            }
        }
        Ok(nts)
    }

    // NTSTATUS ObReferenceObjectByHandle(
    //     HANDLE Handle, ACCESS_MASK DesiredAccess, POBJECT_TYPE ObjectType, KPROCESSOR_MODE AccessMode, PVOID *Object,
    //     POBJECT_HANDLE_INFORMATION HandleInformation);
    #[apihook("ObReferenceObjectByHandle", argc = 6)]
    fn ObReferenceObjectByHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Handle, _, _, _, Object, _] = argv else { unreachable!() };
        // Only a kernel object has an ID.
        let Some(object) = emu.get_object_from_handle(Handle).filter(|object| object.id().is_some()) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if Object != 0 {
            api::write_ptr(emu, Object, object.address())?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // USHORT ObGetFilterVersion();
    #[apihook("ObGetFilterVersion", argc = 0)]
    fn ObGetFilterVersion(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(256)
    }

    // NTSTATUS ObRegisterCallbacks(POB_CALLBACK_REGISTRATION CallbackRegistration, PVOID *RegistrationHandle);
    #[apihook("ObRegisterCallbacks", argc = 2)]
    fn ObRegisterCallbacks(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwDeleteKey(HANDLE KeyHandle);
    #[apihook("ZwDeleteKey", argc = 1)]
    fn ZwDeleteKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[KeyHandle] = argv else { unreachable!() };
        let is_deleted = RegistryManager::delete_key(emu, KeyHandle)?;
        Ok(if is_deleted { ddk::STATUS_SUCCESS } else { ddk::STATUS_INVALID_HANDLE })
    }

    // NTSTATUS ZwQueryInformationProcess(
    //     HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation,
    //     ULONG ProcessInformationLength, PULONG ReturnLength);
    #[apihook("ZwQueryInformationProcess", argc = 5)]
    pub fn ZwQueryInformationProcess(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        use ddk::PROCESSINFOCLASS as class;

        let &[ProcessHandle, ProcessInformationClass, ProcessInformation, length, ReturnLength] = argv else {
            unreachable!()
        };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let ptr_size = emu.ptr_size;
        let mut write_info = |value: u64, size: usize| {
            write_process_info(emu, ProcessInformation, length, ReturnLength, value, size)
        };
        match to_u32(ProcessInformationClass) {
            class::ProcessWow64Information => {
                if ReturnLength != 0 {
                    api::write_dword(emu, ReturnLength, ptr_size as u32)?;
                }
                if length < ptr_size as u64 {
                    return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
                }
                // Send back that we are not in WOW64
                api::write_ptr(emu, ProcessInformation, 0)?;
                Ok(ddk::STATUS_SUCCESS)
            }
            class::ProcessBasicInformation => {
                let size = 6 * ptr_size;
                if length < size as u64 {
                    return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
                }
                let explorer = emu
                    .get_processes()
                    .iter()
                    .find(|process| process.borrow().name.to_lowercase() == "explorer")
                    .map_or(0, |process| process.borrow().pid());
                let (peb, pid) = {
                    let process = process.borrow();
                    (process.peb.address, process.pid())
                };
                let fields = [ddk::STATUS_PENDING.into(), peb, 1, 8, pid.into(), explorer.into()];
                let data: Vec<u8> = fields
                    .iter()
                    .map(|field: &u64| emu.pack_ptr(*field))
                    .collect::<Result<Vec<_>>>()?
                    .concat();
                api::mem_write(emu, ProcessInformation, &data)?;
                if ReturnLength != 0 {
                    api::write_dword(emu, ReturnLength, size as u32)?;
                }
                Ok(ddk::STATUS_SUCCESS)
            }
            // No debugger is attached
            class::ProcessDebugPort => write_info(0, ptr_size),
            class::ProcessDebugFlags => write_info(1, 4),
            class::ProcessDebugObjectHandle => Ok(match write_info(0, ptr_size)? {
                ddk::STATUS_SUCCESS => ddk::STATUS_PORT_NOT_SET,
                status => status,
            }),
            _ => Ok(ddk::STATUS_OBJECT_TYPE_MISMATCH),
        }
    }

    // PEPROCESS IoGetCurrentProcess();
    #[apihook("IoGetCurrentProcess", argc = 0)]
    fn IoGetCurrentProcess(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let process = emu.get_current_process().ok_or_else(|| missing_attribute("address"))?;
        let address = process.borrow().address;
        Ok(address)
    }

    // HANDLE PsGetCurrentProcessId();
    #[apihook("PsGetCurrentProcessId", argc = 0)]
    fn PsGetCurrentProcessId(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(emu.get_current_process().map_or(4, |process| process.borrow().pid()))
    }

    // HANDLE PsGetProcessId(PEPROCESS Process);
    #[apihook("PsGetProcessId", argc = 1)]
    fn PsGetProcessId(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Process] = argv else { unreachable!() };
        Ok(match emu.get_object_from_addr(Process) {
            Some(Object::Process(process)) => process.borrow().pid(),
            _ => 0,
        })
    }

    // NTSTATUS NtSetInformationThread(
    //     HANDLE ThreadHandle, THREADINFOCLASS ThreadInformationClass, PVOID ThreadInformation,
    //     ULONG ThreadInformationLength);
    #[apihook("NtSetInformationThread", argc = 4)]
    pub fn NtSetInformationThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, ThreadInformationClass, _ThreadInformation, ThreadInformationLength] = argv
        else {
            unreachable!()
        };
        if to_u32(ThreadInformationClass) == ddk::THREADINFOCLASS::ThreadHideFromDebugger {
            if ThreadInformationLength != 0 {
                return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
            }
            if emu.get_handle_object::<Shared<Thread>>(ThreadHandle).is_none() {
                return Ok(ddk::STATUS_INVALID_HANDLE);
            }
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS IoRegisterShutdownNotification(PDEVICE_OBJECT DeviceObject);
    #[apihook("IoRegisterShutdownNotification", argc = 1)]
    fn IoRegisterShutdownNotification(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS IoRegisterLastChanceShutdownNotification(PDEVICE_OBJECT DeviceObject);
    #[apihook("IoRegisterLastChanceShutdownNotification", argc = 1)]
    fn IoRegisterLastChanceShutdownNotification(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID IoUnregisterShutdownNotification(PDEVICE_OBJECT DeviceObject);
    #[apihook("IoUnregisterShutdownNotification", argc = 1)]
    fn IoUnregisterShutdownNotification(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // KIRQL KeGetCurrentIrql();
    #[apihook("KeGetCurrentIrql", argc = 0)]
    fn KeGetCurrentIrql(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_current_irql(emu)
    }

    // KIRQL KeAcquireSpinLockRaiseToDpc(PKSPIN_LOCK SpinLock);
    #[apihook("KeAcquireSpinLockRaiseToDpc", argc = 1)]
    fn KeAcquireSpinLockRaiseToDpc(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let irql = get_current_irql(emu)?;
        set_current_irql(emu, ddk::DISPATCH_LEVEL)?;
        Ok(irql)
    }

    // VOID KeInitializeSpinLock(PKSPIN_LOCK SpinLock);
    #[apihook("KeInitializeSpinLock", argc = 1)]
    fn KeInitializeSpinLock(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[SpinLock] = argv else { unreachable!() };
        if SpinLock != 0 {
            api::write_ptr(emu, SpinLock, 0)?;
        }
        Ok(())
    }

    // VOID KeAcquireSpinLock(PKSPIN_LOCK SpinLock, PKIRQL OldIrql);
    #[apihook("KeAcquireSpinLock", argc = 2)]
    fn KeAcquireSpinLock(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[_SpinLock, OldIrql] = argv else { unreachable!() };
        let irql = get_current_irql(emu)?;
        if OldIrql != 0 {
            api::mem_write(emu, OldIrql, &[irql as u8])?;
        }
        set_current_irql(emu, ddk::DISPATCH_LEVEL)
    }

    // VOID KeReleaseSpinLock(PKSPIN_LOCK SpinLock, KIRQL NewIrql);
    #[apihook("KeReleaseSpinLock", argc = 2)]
    fn KeReleaseSpinLock(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[_SpinLock, NewIrql] = argv else { unreachable!() };
        set_current_irql(emu, NewIrql as u32 & 0xFF)
    }

    // VOID MmUnlockPages(PMDL MemoryDescriptorList);
    #[apihook("MmUnlockPages", argc = 1)]
    fn MmUnlockPages(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID IoFreeMdl(PMDL Mdl);
    #[apihook("IoFreeMdl", argc = 1)]
    fn IoFreeMdl(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // BOOLEAN KeCancelTimer(PKTIMER unnamedParam1);
    #[apihook("KeCancelTimer", argc = 1)]
    fn KeCancelTimer(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    // BOOLEAN PsGetVersion(PULONG MajorVersion, PULONG MinorVersion, PULONG BuildNumber, PUNICODE_STRING CSDVersion);
    #[apihook("PsGetVersion", argc = 4)]
    fn PsGetVersion(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[MajorVersion, MinorVersion, BuildNumber, _CSDVersion] = argv else { unreachable!() };
        let version = get_os_version(emu);
        for (address, value) in [MajorVersion, MinorVersion, BuildNumber].into_iter().zip(version) {
            if address != 0 {
                api::write_dword(emu, address, value)?;
            }
        }
        Ok(0)
    }

    // NTSTATUS PsSetCreateProcessNotifyRoutineEx(PCREATE_PROCESS_NOTIFY_ROUTINE_EX NotifyRoutine, BOOLEAN Remove);
    #[apihook("PsSetCreateProcessNotifyRoutineEx", argc = 2)]
    fn PsSetCreateProcessNotifyRoutineEx(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS PsSetLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE NotifyRoutine);
    #[apihook("PsSetLoadImageNotifyRoutine", argc = 1)]
    fn PsSetLoadImageNotifyRoutine(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS PsRemoveLoadImageNotifyRoutine(PLOAD_IMAGE_NOTIFY_ROUTINE NotifyRoutine);
    #[apihook("PsRemoveLoadImageNotifyRoutine", argc = 1)]
    fn PsRemoveLoadImageNotifyRoutine(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS PsSetCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE NotifyRoutine);
    #[apihook("PsSetCreateThreadNotifyRoutine", argc = 1)]
    fn PsSetCreateThreadNotifyRoutine(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS PsRemoveCreateThreadNotifyRoutine(PCREATE_THREAD_NOTIFY_ROUTINE NotifyRoutine);
    #[apihook("PsRemoveCreateThreadNotifyRoutine", argc = 1)]
    fn PsRemoveCreateThreadNotifyRoutine(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwOpenKey(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
    #[apihook("ZwOpenKey", argc = 3)]
    fn ZwOpenKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[KeyHandle, DesiredAccess, ObjectAttributes] = argv else { unreachable!() };
        let oa = read_struct(emu, ntos::OBJECT_ATTRIBUTES::new(emu.ptr_size), ObjectAttributes)?;
        let name = api::read_unicode_string(emu, oa.ObjectName)?;
        ctx.arg("ObjectAttributes").set_display(&name);

        let handle = api::reg_open_key(emu, &name, false, 0, DesiredAccess)?;
        let Some(handle) = handle else { return Ok(ddk::STATUS_OBJECT_NAME_NOT_FOUND) };
        if KeyHandle != 0 {
            api::write_ptr(emu, KeyHandle, handle)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwQueryValueKey(
    //     HANDLE KeyHandle, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass,
    //     PVOID KeyValueInformation, ULONG Length, PULONG ResultLength);
    #[apihook("ZwQueryValueKey", argc = 6)]
    fn ZwQueryValueKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        use regdefs::KEY_VALUE_INFORMATION_CLASS as class;

        let &[KeyHandle, ValueName, KeyValueInformationClass, KeyValueInformation, Length, ResultLength] =
            argv
        else {
            unreachable!()
        };
        let mut name = String::new();
        if ValueName != 0 {
            name = api::read_unicode_string(emu, ValueName)?;
            ctx.arg("ValueName").set_display(&name);
        }

        let Some(key) = RegistryManager::get_key(emu, KeyHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let value =
            RegistryManager::read_value(emu, &key, &name, 2, KeyHandle, KeyValueInformation, Some(Length))?;
        let Some(value) = value else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        let (name, value_type, data) = {
            let value = value.borrow();
            (encode_utf16(value.get_name()), value.get_type(), value.get_bytes(2))
        };
        let info_class = to_u32(KeyValueInformationClass);
        let output = match info_class {
            class::KeyValuePartialInformation => {
                let mut partial = regdefs::KEY_VALUE_PARTIAL_INFORMATION::new(emu.ptr_size);
                partial.Type = value_type;
                partial.DataLength = data.len() as u32;
                [partial.get_bytes(), data].concat()
            }
            class::KeyValueFullInformation | class::KeyValueFullInformationAlign64 => {
                let mut full = regdefs::KEY_VALUE_FULL_INFORMATION::new(emu.ptr_size);
                full.Type = value_type;
                full.NameLength = name.len() as u32;
                full.DataLength = data.len() as u32;
                let mut padding = Vec::new();
                if data.is_empty() {
                    full.DataOffset = u32::MAX;
                } else {
                    let is_align64 = emu.ptr_size == 8 || info_class == class::KeyValueFullInformationAlign64;
                    let name_end = full.sizeof() + name.len();
                    let offset = name_end.next_multiple_of(if is_align64 { 8 } else { 4 });
                    full.DataOffset = offset as u32;
                    padding.resize(offset - name_end, 0);
                }
                [full.get_bytes(), name, padding, data].concat()
            }
            _ => bail!(Api, "Unsupported information class: 0x{KeyValueInformationClass:x}"),
        };
        api::write_dword(emu, ResultLength, output.len() as u32)?;
        if output.len() as u64 > Length {
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }
        api::mem_write(emu, KeyValueInformation, &output)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwCreateKey(
    //     PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes, ULONG TitleIndex,
    //     PUNICODE_STRING Class, ULONG CreateOptions, PULONG Disposition);
    #[apihook("ZwCreateKey", argc = 7)]
    fn ZwCreateKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[KeyHandle, DesiredAccess, ObjectAttributes, _TitleIndex, _Class, _CreateOptions, Disposition] =
            argv
        else {
            unreachable!()
        };
        let oa = read_struct(emu, ntos::OBJECT_ATTRIBUTES::new(emu.ptr_size), ObjectAttributes)?;
        let mut path = String::new();
        if oa.ObjectName != 0 {
            path = api::read_unicode_string(emu, oa.ObjectName)?;
        }
        if oa.RootDirectory != 0 {
            let Some(root) = RegistryManager::get_key(emu, oa.RootDirectory) else {
                return Ok(ddk::STATUS_INVALID_HANDLE);
            };
            let root = root.borrow().get_path().to_owned();
            path = if path.is_empty() { root } else { format!("{root}\\{path}") };
        }
        ctx.arg("ObjectAttributes").set_display(&path);

        let existing = if path.is_empty() {
            RegistryManager::get_key_from_handle(emu, 0)
        } else {
            emu.regman.get_key_from_path(&path)
        };
        let disposition =
            if existing.is_some() { regdefs::REG_OPENED_EXISTING_KEY } else { regdefs::REG_CREATED_NEW_KEY };
        let handle = api::reg_open_key(emu, &path, true, disposition.into(), DesiredAccess)?;
        let handle = handle.filter(|handle| RegistryManager::get_key(emu, *handle).is_some());
        let Some(handle) = handle else { return Ok(ddk::STATUS_OBJECT_NAME_NOT_FOUND) };

        if KeyHandle != 0 {
            api::write_ptr(emu, KeyHandle, handle)?;
        }
        if Disposition != 0 {
            api::write_dword(emu, Disposition, disposition)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwSetValueKey(
    //     HANDLE KeyHandle, PUNICODE_STRING ValueName, ULONG TitleIndex, ULONG Type, PVOID Data, ULONG DataSize);
    #[apihook("ZwSetValueKey", argc = 6)]
    fn ZwSetValueKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[KeyHandle, ValueName, _TitleIndex, Type, Data, DataSize] = argv else { unreachable!() };
        let value_type = Type as u32;
        let size = DataSize as u32 as usize;
        let Some(key) = RegistryManager::get_key(emu, KeyHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };

        let name = if ValueName != 0 { api::read_unicode_string(emu, ValueName)? } else { String::new() };
        ctx.arg("ValueName").set_display(&name);

        let raw = if Data != 0 && size != 0 { emu.mem_read(Data, size)? } else { Vec::new() };
        let to_int = |width: usize| {
            let mut bytes = [0; 16];
            let width = width.min(raw.len());
            bytes[..width].copy_from_slice(&raw[..width]);
            RegData::Int(i128::from_le_bytes(bytes))
        };
        let value = match value_type {
            REG_VALUE_TYPE::REG_SZ | REG_VALUE_TYPE::REG_EXPAND_SZ | REG_VALUE_TYPE::REG_MULTI_SZ => {
                let text = decode_utf16(&raw).trim_end_matches('\0').to_owned();
                ctx.arg("Data").set_display(&text);
                RegData::Str(text)
            }
            REG_VALUE_TYPE::REG_DWORD => to_int(4),
            REG_VALUE_TYPE::REG_QWORD => to_int(8),
            _ => RegData::Bytes(raw.clone()),
        };
        RegistryManager::write_value(emu, &key, &name, value_type, value, &raw, KeyHandle, Data)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwCreateFile(
    //     PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    //     PIO_STATUS_BLOCK IoStatusBlock, PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess,
    //     ULONG CreateDisposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength);
    #[apihook("ZwCreateFile", argc = 11)]
    pub fn ZwCreateFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        use NT_CREATE_FILE_DISPOSITION as nt;

        let &[FileHandle, DesiredAccess, ObjectAttributes, _, _, _, _, CreateDisposition, _, _, _] = argv
        else {
            unreachable!()
        };
        let oa = read_struct(emu, ntos::OBJECT_ATTRIBUTES::new(emu.ptr_size), ObjectAttributes)?;
        let name = api::read_unicode_string(emu, oa.ObjectName)?;
        let CreateDisposition = CreateDisposition as u32;

        ctx.arg("ObjectAttributes").set_display(&name);
        let disposition = decode(&nt::TABLE, CreateDisposition.into());
        ctx.arg("CreateDisposition").set_display(&disposition);
        let access = decode_file_access(DesiredAccess);
        ctx.arg("DesiredAccess").set_display(decode(&FILE_ACCESS_FLAGS::TABLE, DesiredAccess));

        let disposition = vec![disposition];
        if let Some(object) = emu.get_object_from_name(&name) {
            let handle = emu.get_object_handle(&object);
            write_handle(emu, FileHandle, handle)?;
            FileManager::record_open(emu, &name, EventType::FileOpen, handle, disposition, access)?;
            return Ok(ddk::STATUS_SUCCESS);
        }

        let path = get_nt_file_path(&name);
        // Whether to create the file, or `None` to fail
        let create = if emu.does_file_exist(path) {
            match CreateDisposition {
                nt::FILE_SUPERSEDE | nt::FILE_OVERWRITE | nt::FILE_OVERWRITE_IF => Some(true),
                nt::FILE_OPEN | nt::FILE_OPEN_IF => Some(false),
                nt::FILE_CREATE => None,
                _ => return write_handle(emu, FileHandle, Some(0)).map(|()| ddk::STATUS_SUCCESS),
            }
        } else {
            match CreateDisposition {
                nt::FILE_SUPERSEDE | nt::FILE_CREATE | nt::FILE_OPEN_IF | nt::FILE_OVERWRITE_IF => Some(true),
                nt::FILE_OPEN | nt::FILE_OVERWRITE => None,
                _ => return write_handle(emu, FileHandle, Some(0)).map(|()| ddk::STATUS_SUCCESS),
            }
        };
        match create {
            Some(create) => {
                let options = OpenOptions { create, disposition, access, ..Default::default() };
                let handle = emu.file_open(path, options)?;
                write_handle(emu, FileHandle, handle)?;
                Ok(ddk::STATUS_SUCCESS)
            }
            None => {
                FileManager::record_open(emu, path, EventType::FileOpen, None, disposition, access)?;
                api::write_ptr(emu, FileHandle, 0)?;
                Ok(ddk::STATUS_UNSUCCESSFUL)
            }
        }
    }

    // NTSTATUS ZwOpenFile(
    //     PHANDLE FileHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    //     PIO_STATUS_BLOCK IoStatusBlock, ULONG ShareAccess, ULONG OpenOptions);
    #[apihook("ZwOpenFile", argc = 6)]
    pub fn ZwOpenFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[FileHandle, DesiredAccess, ObjectAttributes, _, _, _] = argv else { unreachable!() };
        let mut nts = ddk::STATUS_OBJECT_NAME_NOT_FOUND;
        let oa = read_struct(emu, ntos::OBJECT_ATTRIBUTES::new(emu.ptr_size), ObjectAttributes)?;
        let path = api::read_unicode_string(emu, oa.ObjectName)?;

        ctx.arg("ObjectAttributes").set_display(&path);
        let access = decode_file_access(DesiredAccess);
        ctx.arg("DesiredAccess").set_display(decode(&FILE_ACCESS_FLAGS::TABLE, DesiredAccess));

        let handle;
        if let Some(object) = emu.get_object_from_name(&path) {
            nts = ddk::STATUS_SUCCESS;
            handle = emu.get_object_handle(&object);
            FileManager::record_open(emu, &path, EventType::FileOpen, handle, Vec::new(), access)?;
        } else {
            let options = OpenOptions { access, ..Default::default() };
            handle = emu.file_open(get_nt_file_path(&path), options)?;
            if handle.is_some() {
                nts = ddk::STATUS_SUCCESS;
            }
        }
        if let Some(handle) = handle {
            api::write_ptr(emu, FileHandle, handle)?;
        }
        Ok(nts)
    }

    // NTSTATUS ZwQueryInformationFile(
    //     HANDLE FileHandle, PIO_STATUS_BLOCK IoStatusBlock, PVOID FileInformation, ULONG Length,
    //     FILE_INFORMATION_CLASS FileInformationClass);
    #[apihook("ZwQueryInformationFile", argc = 5)]
    pub fn ZwQueryInformationFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[FileHandle, _IoStatusBlock, FileInformation, Length, FileInformationClass] = argv else {
            unreachable!()
        };
        let Some(file) = api::get_file(emu, FileHandle) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        let is_standard =
            to_u32(FileInformationClass) == ddk::FILE_INFORMATION_CLASS::FileStandardInformation;
        if FileInformation == 0 || !is_standard {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let mut fsi = ntos::FILE_STANDARD_INFORMATION::new(emu.ptr_size);
        if Length < fsi.sizeof() as u64 {
            return Ok(ddk::STATUS_INFO_LENGTH_MISMATCH);
        }
        let size = file.borrow_mut().get_size()? as i64;
        fsi.AllocationSize.QuadPart = 512 - size % 512;
        fsi.EndOfFile.QuadPart = size;
        write_struct(emu, FileInformation, &fsi)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // SIZE_T RtlCompareMemory(const VOID *Source1, const VOID *Source2, SIZE_T Length);
    #[apihook("RtlCompareMemory", argc = 3)]
    pub fn RtlCompareMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[Source1, Source2, Length] = argv else { unreachable!() };
        let first = emu.mem_read(Source1, Length as usize)?;
        let second = emu.mem_read(Source2, Length as usize)?;
        let difference = first.iter().zip(&second).position(|(first, second)| first != second);
        Ok(difference.map_or(Length, |position| position as u64))
    }

    // NTSTATUS RtlQueryRegistryValuesEx(
    //     ULONG RelativeTo, PCWSTR Path, PRTL_QUERY_REGISTRY_TABLE QueryTable, PVOID Context, PVOID Environment);
    #[apihook("RtlQueryRegistryValuesEx", argc = 5)]
    fn RtlQueryRegistryValuesEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        // TODO: read the values of the query table
        let &[_RelativeTo, Path, _QueryTable, _Context, _Environment] = argv else { unreachable!() };
        ctx.arg("Path").set_display(api::read_wide_string(emu, Path)?);
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwWriteFile(
    //     HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    //     PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);
    #[apihook("ZwWriteFile", argc = 9)]
    pub fn ZwWriteFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[FileHandle, _, _, _, IoStatusBlock, Buffer, Length, ByteOffset, _] = argv else {
            unreachable!()
        };
        let length = Length as u32;
        let Some(file) = api::get_file(emu, FileHandle) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        if Buffer == 0 || length == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        ctx.arg("FileHandle").set_display(&file.borrow().path);

        let data = emu.mem_read(Buffer, length as usize)?;
        seek_to_byte_offset(emu, &file, ByteOffset)?;
        FileManager::write_file(emu, &file, &data, Buffer, false)?;

        let text = String::from_utf8(data)
            .unwrap_or_else(|error| error.as_bytes().iter().map(|byte| format!("{byte:02x}")).collect());
        ctx.arg("Buffer").set_display(text.chars().take(0x10).collect::<String>());
        write_io_status(emu, IoStatusBlock, ddk::STATUS_SUCCESS, length.into())?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwReadFile(
    //     HANDLE FileHandle, HANDLE Event, PIO_APC_ROUTINE ApcRoutine, PVOID ApcContext, PIO_STATUS_BLOCK IoStatusBlock,
    //     PVOID Buffer, ULONG Length, PLARGE_INTEGER ByteOffset, PULONG Key);
    #[apihook("ZwReadFile", argc = 9)]
    pub fn ZwReadFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[FileHandle, _, _, _, IoStatusBlock, Buffer, Length, ByteOffset, _] = argv else {
            unreachable!()
        };
        let length = Length as u32;
        let Some(file) = api::get_file(emu, FileHandle) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        if Buffer == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        ctx.arg("FileHandle").set_display(&file.borrow().path);

        seek_to_byte_offset(emu, &file, ByteOffset)?;
        let data = FileManager::read_file(emu, &file, length.into(), Buffer)?;
        api::mem_write(emu, Buffer, &data)?;

        let nts = if !data.is_empty() || length == 0 { ddk::STATUS_SUCCESS } else { ddk::STATUS_END_OF_FILE };
        write_io_status(emu, IoStatusBlock, nts, data.len() as u64)?;
        Ok(nts)
    }

    // LOGICAL MmIsDriverVerifying(struct _DRIVER_OBJECT *DriverObject);
    #[apihook("MmIsDriverVerifying", argc = 1)]
    fn MmIsDriverVerifying(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    // NTSTATUS ZwCreateSection(
    //     PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes,
    //     PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle);
    #[apihook("ZwCreateSection", argc = 7)]
    pub fn ZwCreateSection(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[SectionHandle, _, ObjectAttributes, MaximumSize, SectionPageProtection, _, FileHandle] = argv
        else {
            unreachable!()
        };
        if SectionHandle == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let name = read_object_name(emu, ObjectAttributes)?;
        ctx.arg("ObjectAttributes").set_display(&name);
        let size = if MaximumSize != 0 { emu.read_u64(MaximumSize)? } else { 0 };
        let protection = SectionPageProtection as u32;
        let handle = FileManager::file_create_mapping(emu, FileHandle, name, size, protection);
        let Some(handle) = handle else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        api::write_ptr(emu, SectionHandle, handle)?;
        ctx.arg("SectionHandle").set_display(format!("{handle:#x}"));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwOpenSection(PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, POBJECT_ATTRIBUTES ObjectAttributes);
    #[apihook("ZwOpenSection", argc = 3)]
    pub fn ZwOpenSection(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[SectionHandle, _DesiredAccess, ObjectAttributes] = argv else { unreachable!() };
        if SectionHandle == 0 || ObjectAttributes == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        let name = read_object_name(emu, ObjectAttributes)?.unwrap_or_default();
        ctx.arg("ObjectAttributes").set_display(&name);
        if name.to_lowercase() == "\\device\\physicalmemory" {
            return Ok(ddk::STATUS_ACCESS_DENIED);
        }

        let Some(handle) = FileManager::open_mapping(emu, &name) else {
            return Ok(ddk::STATUS_OBJECT_NAME_NOT_FOUND);
        };
        api::write_ptr(emu, SectionHandle, handle)?;
        ctx.arg("SectionHandle").set_display(format!("{handle:#x}"));
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress);
    #[apihook("ZwUnmapViewOfSection", argc = 2)]
    pub fn ZwUnmapViewOfSection(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle, BaseAddress] = argv else { unreachable!() };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if Some(process) != emu.get_current_process() {
            return Ok(ddk::STATUS_SUCCESS);
        }
        let base = emu.get_address_map(BaseAddress).map(|map| map.borrow().base);
        let Some(base) = base else { return Ok(ddk::STATUS_NOT_MAPPED_VIEW) };
        emu.mem_free(base)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwMapViewOfSection(
    //     HANDLE SectionHandle, HANDLE ProcessHandle, PVOID *BaseAddress, ULONG_PTR ZeroBits, SIZE_T CommitSize,
    //     PLARGE_INTEGER SectionOffset, PSIZE_T ViewSize, SECTION_INHERIT InheritDisposition, ULONG AllocationType,
    //     ULONG PageProtection);
    #[apihook("ZwMapViewOfSection", argc = 10)]
    pub fn ZwMapViewOfSection(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            SectionHandle,
            ProcessHandle,
            BaseAddress,
            _ZeroBits,
            _CommitSize,
            SectionOffset,
            ViewSize,
            _InheritDisposition,
            _AllocationType,
            PageProtection,
        ] = argv
        else {
            unreachable!()
        };
        let section = FileManager::get_mapping(emu, SectionHandle);
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };

        let offset = if SectionOffset != 0 { emu.read_u64(SectionOffset)? } else { 0 };
        let mut bytes_to_map = if ViewSize != 0 { emu.read_ptr(ViewSize)? } else { 0 };
        let pref_address = emu.read_ptr(BaseAddress)?;
        let access = api::win_perms_to_emu_perms(PageProtection as u32);
        let Some(section) = section else { return Ok(ddk::STATUS_INVALID_HANDLE) };

        let mut buf = pref_address;
        let mut size = 0;
        if pref_address == 0 {
            let file = section.borrow().backed_file.clone();
            let mut contents = None;
            if let Some(file) = &file {
                let mut data = file.borrow_mut().get_contents()?;
                if bytes_to_map != 0 {
                    let start = offset.min(data.len() as u64) as usize;
                    let end = offset.saturating_add(bytes_to_map).min(data.len() as u64) as usize;
                    data = data[start..end].to_vec();
                }
                bytes_to_map = data.len() as u64;
                contents = Some(data);
            } else if bytes_to_map == 0 {
                bytes_to_map = section.borrow().size;
            }

            let base;
            (base, size) = emu.get_valid_ranges(bytes_to_map, None, Some(ALLOCATION_GRANULARITY))?;
            buf = emu.mem_map(
                size,
                MapOptions {
                    base: Some(base),
                    perms: access,
                    shared: true,
                    tag: file.as_ref().map(|_| "api"),
                    process: Some(process.clone()),
                    ..Default::default()
                },
            )?;
            if file.is_some() {
                section.borrow_mut().add_view(buf, offset, size, access);
            }
            let file_name = file.map(|file| {
                let file_name = ntpath::basename(&file.borrow().path).replace('.', "_");
                format!("{file_name}.")
            });
            if let Some(map) = emu.get_address_map(buf) {
                let file_name = file_name.unwrap_or_default();
                map.borrow_mut().tag = Some(format!("api.ZwMapViewOfSection.{file_name}0x{buf:x}"));
            }
            if let Some(contents) = &contents {
                api::mem_write(emu, buf, contents)?;
            }
            if ViewSize != 0 {
                api::write_ptr(emu, ViewSize, size)?;
            }
            ctx.arg("BaseAddress").set_display(format!("{buf:#x}"));
            ctx.arg("ViewSize").set_display(format!("{size:#x}"));
            if contents.is_none() {
                section.borrow_mut().add_view(buf, offset, size, access);
            }
        }

        let mut rv = ddk::STATUS_INVALID_HANDLE;
        if BaseAddress != 0 && buf != 0 {
            rv = ddk::STATUS_SUCCESS;
            api::write_ptr(emu, BaseAddress, buf)?;
            if Some(&process) != emu.get_current_process().as_ref() {
                process.borrow_mut().is_modified = true;
            }
        }

        let views: Vec<_> = section.borrow().views.values().cloned().collect();
        for view in views {
            if view.base != buf && view.size == size && view.offset == offset {
                let data = emu.mem_read(view.base, size as usize)?;
                api::mem_write(emu, buf, &data)?;
            }
        }
        Ok(rv)
    }

    // PVOID RtlCreateHeap(
    //     ULONG Flags, PVOID HeapBase, SIZE_T ReserveSize, SIZE_T CommitSize, PVOID Lock,
    //     PRTL_HEAP_PARAMETERS Parameters);
    #[apihook("RtlCreateHeap", argc = 6)]
    pub fn RtlCreateHeap(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        api::create_heap(emu)
    }

    // PVOID RtlDestroyHeap(PVOID HeapHandle);
    /// RtlDestroyHeap returns NULL on success and the heap handle on failure.
    #[apihook("RtlDestroyHeap", argc = 1)]
    pub fn RtlDestroyHeap(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    // PVOID RtlAllocateHeap(PVOID HeapHandle, ULONG Flags, SIZE_T Size);
    #[apihook("RtlAllocateHeap", argc = 3)]
    pub fn RtlAllocateHeap(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_HeapHandle, _Flags, Size] = argv else { unreachable!() };
        emu.heap_alloc(Size, "RtlAllocateHeap")
    }

    // NTSTATUS ZwGetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext);
    #[apihook("ZwGetContextThread", argc = 2)]
    pub fn ZwGetContextThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, ThreadContext] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let context = emu.get_thread_context(Some(&thread))?;
        api::mem_write(emu, ThreadContext, &context.get_bytes())?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwSetContextThread(HANDLE ThreadHandle, PCONTEXT ThreadContext);
    #[apihook("ZwSetContextThread", argc = 2)]
    pub fn ZwSetContextThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, ThreadContext] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if ThreadContext != 0 {
            let context = seh::read_context(emu, ThreadContext)?;
            thread.borrow_mut().ctx = Some(context);
            if let Some(process) = thread.borrow().process.clone() {
                process.borrow_mut().is_modified = true;
            }
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwResumeProcess(HANDLE ProcessHandle);
    #[apihook("ZwResumeProcess", argc = 1)]
    pub fn ZwResumeProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle] = argv else { unreachable!() };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        for thread in emu.get_process_threads(&process) {
            emu.resume_thread(&thread)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwSuspendProcess(HANDLE ProcessHandle);
    /// Speakeasy does not stop the current thread. The current run continues, and only the queued runs of the process wait
    /// for a resume.
    #[apihook("ZwSuspendProcess", argc = 1)]
    pub fn ZwSuspendProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ProcessHandle] = argv else { unreachable!() };
        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        for thread in emu.get_process_threads(&process) {
            emu.suspend_thread(&thread);
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
    #[apihook("ZwResumeThread", argc = 2)]
    pub fn ZwResumeThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, PreviousSuspendCount] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let count = emu.resume_thread(&thread)?;
        if PreviousSuspendCount != 0 {
            api::write_dword(emu, PreviousSuspendCount, count)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS ZwSuspendThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
    /// Speakeasy does not stop the current thread. The current run continues, and only a queued run of another thread waits
    /// for a resume.
    #[apihook("ZwSuspendThread", argc = 2)]
    pub fn ZwSuspendThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, PreviousSuspendCount] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let count = emu.suspend_thread(&thread);
        if PreviousSuspendCount != 0 {
            api::write_dword(emu, PreviousSuspendCount, count)?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // BOOLEAN RtlFreeHeap(PVOID HeapHandle, ULONG Flags, PVOID BaseAddress);
    #[apihook("RtlFreeHeap", argc = 3)]
    pub fn RtlFreeHeap(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_HeapHandle, _Flags, BaseAddress] = argv else { unreachable!() };
        Ok(BaseAddress == 0 || api::heap_free(emu, BaseAddress)?)
    }

    // VOID KeBugCheckEx(
    //     ULONG BugCheckCode, ULONG_PTR BugCheckParameter1, ULONG_PTR BugCheckParameter2, ULONG_PTR BugCheckParameter3,
    //     ULONG_PTR BugCheckParameter4);
    #[apihook("KeBugCheckEx", argc = 5)]
    fn KeBugCheckEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[BugCheckCode, ref params @ ..] = argv else { unreachable!() };
        let params: Vec<String> = params.iter().map(|param| format!("{param:#x}")).collect();
        let reason = format!("bug check 0x{:x} ({})", BugCheckCode as u32, params.join(", "));
        log::error!("{}: {reason}", ctx.func_name);

        let return_address = emu.get_ret_address()?;
        let mut error = emu.get_api_error_info(ErrorType::BugCheck, return_address, &ctx.func_name);
        error.api_name = Some(ctx.func_name.to_string());
        let summary = error.context_summary.as_deref().unwrap_or("None");
        error.context_summary = Some(format!("{summary}: {reason}"));
        emu.end_run(Some(error), false);
        Ok(())
    }

    // PIRP IoBuildDeviceIoControlRequest(
    //     ULONG IoControlCode, PDEVICE_OBJECT DeviceObject, PVOID InputBuffer, ULONG InputBufferLength,
    //     PVOID OutputBuffer, ULONG OutputBufferLength, BOOLEAN InternalDeviceIoControl, PKEVENT Event,
    //     PIO_STATUS_BLOCK IoStatusBlock);
    #[apihook("IoBuildDeviceIoControlRequest", argc = 9)]
    fn IoBuildDeviceIoControlRequest(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let &[
            IoControlCode,
            _DeviceObject,
            InputBuffer,
            InputBufferLength,
            OutputBuffer,
            OutputBufferLength,
            InternalDeviceIoControl,
            Event,
            IoStatusBlock,
        ] = argv
        else {
            unreachable!()
        };
        let IoControlCode = IoControlCode as u32;
        let InputBufferLength = InputBufferLength as u32;
        let OutputBufferLength = OutputBufferLength as u32;

        validate_kernel_mode(emu, "new_irp")?;
        let mut irp = Irp::new(emu)?;
        let mut location = irp.get_next_stack_loc().clone();
        let major = if InternalDeviceIoControl & 0xFF != 0 {
            ddk::IRP_MJ_INTERNAL_DEVICE_CONTROL
        } else {
            ddk::IRP_MJ_DEVICE_CONTROL
        };
        location.object.MajorFunction = major as u8;
        let mut params = location.object.Parameters.get_device_io_control();
        params.IoControlCode = IoControlCode.into();
        params.InputBufferLength = InputBufferLength.into();
        params.OutputBufferLength = OutputBufferLength;

        let method = IoControlCode & 3;
        if method == ddk::METHOD_NEITHER {
            params.Type3InputBuffer = InputBuffer;
        } else {
            let is_buffered = method == ddk::METHOD_BUFFERED;
            let size =
                if is_buffered { InputBufferLength.max(OutputBufferLength) } else { InputBufferLength };
            if size != 0 {
                let buffer = emu.pool_alloc(
                    ddk::POOL_TYPE::NonPagedPool,
                    size.into(),
                    "IoBuildDeviceIoControlRequest",
                )?;
                let mut data = if InputBuffer != 0 && InputBufferLength != 0 {
                    emu.mem_read(InputBuffer, InputBufferLength as usize)?
                } else {
                    Vec::new()
                };
                data.resize(size as usize, 0);
                api::mem_write(emu, buffer, &data)?;
                irp.object.AssociatedIrp = buffer;
                irp.object.Flags = ddk::IRP_BUFFERED_IO | ddk::IRP_DEALLOCATE_BUFFER;
                if is_buffered && OutputBufferLength != 0 {
                    irp.object.Flags |= ddk::IRP_INPUT_OPERATION;
                }
            }
            if !is_buffered && OutputBuffer != 0 && OutputBufferLength != 0 {
                irp.object.MdlAddress = new_mdl(emu, OutputBuffer, OutputBufferLength.into())?;
            }
        }
        location.object.Parameters.set_device_io_control(params);

        irp.object.UserBuffer = OutputBuffer;
        irp.object.UserIosb = IoStatusBlock;
        irp.object.UserEvent = Event;
        location.write_back(emu)?;
        irp.write_back(emu)?;

        ctx.args.at(0).set_display(format!("{IoControlCode:#x}"));
        Ok(irp.address)
    }

    // VOID ProbeForRead(const volatile VOID *Address, SIZE_T Length, ULONG Alignment);
    #[apihook("ProbeForRead", argc = 3)]
    fn ProbeForRead(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID ProbeForWrite(volatile VOID *Address, SIZE_T Length, ULONG Alignment);
    #[apihook("ProbeForWrite", argc = 3)]
    fn ProbeForWrite(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // PVOID MmMapIoSpace(PHYSICAL_ADDRESS PhysicalAddress, SIZE_T NumberOfBytes, MEMORY_CACHING_TYPE CacheType);
    /// PhysicalAddress is passed by value: two stack slots on x86, one register on x64. Four arguments cover the x86
    /// layout.
    #[apihook("MmMapIoSpace", argc = 4)]
    fn MmMapIoSpace(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[first, second, third, _] = argv else { unreachable!() };
        let (phys, size) = if emu.ptr_size == 4 { ((second << 32) | first, third) } else { (first, second) };
        if size == 0 {
            return Ok(0);
        }

        let offset = phys & 0xFFF;
        let map_size = size.saturating_add(offset).saturating_add(0xFFF) & !0xFFF;
        let base = emu.mem_alloc(map_size, &format!("api.MmMapIoSpace.0x{phys:x}"))?;
        ctx.args.at(0).set_display(format!("{phys:#x}"));
        Ok(base + offset)
    }

    // VOID MmUnmapIoSpace(PVOID BaseAddress, SIZE_T NumberOfBytes);
    #[apihook("MmUnmapIoSpace", argc = 2)]
    fn MmUnmapIoSpace(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[BaseAddress, _NumberOfBytes] = argv else { unreachable!() };
        if BaseAddress == 0 { Ok(()) } else { emu.mem_free(BaseAddress) }
    }

    // wchar_t *_wcsnset(wchar_t *str, wchar_t c, size_t count);
    #[apihook("_wcsnset", argc = 3, conv = arch::CALL_CONV_CDECL)]
    fn _wcsnset(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[str, c, count] = argv else { unreachable!() };
        let length = emu.mem_string_len(str, 2)?.min(count as usize);
        api::mem_write(emu, str, &(c as u16).to_le_bytes().repeat(length))?;
        Ok(str)
    }

    // NTSTATUS RtlAppendUnicodeToString(PUNICODE_STRING Destination, PCWSTR Source);
    #[apihook("RtlAppendUnicodeToString", argc = 2)]
    fn RtlAppendUnicodeToString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[Destination, Source] = argv else { unreachable!() };
        if Source == 0 {
            return Ok(ddk::STATUS_SUCCESS);
        }
        ctx.arg("Source").set_display(api::read_wide_string(emu, Source)?);
        let length = emu.mem_string_len(Source, 2)?;
        let data = emu.mem_read(Source, length * 2)?;
        append_to_unicode_string(emu, Destination, &data)
    }

    // NTSTATUS RtlAppendUnicodeStringToString(PUNICODE_STRING Destination, PCUNICODE_STRING Source);
    #[apihook("RtlAppendUnicodeStringToString", argc = 2)]
    fn RtlAppendUnicodeStringToString(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        let &[Destination, Source] = argv else { unreachable!() };
        let us = read_struct(emu, ntos::UNICODE_STRING::new(emu.ptr_size), Source)?;
        let data = if us.Buffer != 0 && us.Length != 0 {
            emu.mem_read(us.Buffer, us.Length.into())?
        } else {
            Vec::new()
        };
        ctx.arg("Source").set_display(decode_utf16(&data));
        append_to_unicode_string(emu, Destination, &data)
    }

    // NTSTATUS RtlQueryFeatureConfiguration(
    //     RTL_FEATURE_ID FeatureId, RTL_FEATURE_CONFIGURATION_TYPE ConfigurationType, PRTL_FEATURE_CHANGE_STAMP ChangeStamp,
    //     PRTL_FEATURE_CONFIGURATION FeatureConfiguration);
    /// No feature has a configuration, so drivers use their defaults.
    #[apihook("RtlQueryFeatureConfiguration", argc = 4)]
    fn RtlQueryFeatureConfiguration(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_NOT_FOUND)
    }

    // RTL_FEATURE_CHANGE_STAMP RtlQueryFeatureConfigurationChangeStamp();
    #[apihook("RtlQueryFeatureConfigurationChangeStamp", argc = 0)]
    fn RtlQueryFeatureConfigurationChangeStamp(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        if emu.ptr_size == 4 {
            emu.reg_write(arch::X86_REG_EDX, 0);
        }
        Ok(1)
    }

    // NTSTATUS RtlRegisterFeatureConfigurationChangeNotification(
    //     PRTL_FEATURE_CONFIGURATION_CHANGE_CALLBACK Callback, PVOID Context,
    //     PRTL_FEATURE_CHANGE_STAMP ObservedChangeStamp,
    //     PRTL_FEATURE_CONFIGURATION_CHANGE_REGISTRATION RegistrationHandle);
    #[apihook("RtlRegisterFeatureConfigurationChangeNotification", argc = 4)]
    fn RtlRegisterFeatureConfigurationChangeNotification(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_Callback, _Context, _ObservedChangeStamp, RegistrationHandle] = argv else { unreachable!() };
        write_new_handle(emu, RegistrationHandle)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlUnregisterFeatureConfigurationChangeNotification(
    //     RTL_FEATURE_CONFIGURATION_CHANGE_REGISTRATION RegistrationHandle);
    #[apihook("RtlUnregisterFeatureConfigurationChangeNotification", argc = 1)]
    fn RtlUnregisterFeatureConfigurationChangeNotification(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlRegisterFeatureUsageProvider(PVOID Callback, PVOID Descriptor, PHANDLE ProviderHandle);
    #[apihook("RtlRegisterFeatureUsageProvider", argc = 3)]
    fn RtlRegisterFeatureUsageProvider(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_Callback, _Descriptor, ProviderHandle] = argv else { unreachable!() };
        write_new_handle(emu, ProviderHandle)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlUnregisterFeatureUsageProvider(HANDLE ProviderHandle);
    #[apihook("RtlUnregisterFeatureUsageProvider", argc = 1)]
    fn RtlUnregisterFeatureUsageProvider(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlArmFeatureUsageProviderFlushNotification(HANDLE ProviderHandle, ULONG Flags);
    #[apihook("RtlArmFeatureUsageProviderFlushNotification", argc = 2)]
    fn RtlArmFeatureUsageProviderFlushNotification(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlRecordFeatureUsage(PVOID Record, ULONG Flags);
    #[apihook("RtlRecordFeatureUsage", argc = 2)]
    fn RtlRecordFeatureUsage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlNotifyFeatureUsage(PRTL_FEATURE_USAGE_REPORT FeatureUsageReport);
    #[apihook("RtlNotifyFeatureUsage", argc = 1)]
    fn RtlNotifyFeatureUsage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }
}
