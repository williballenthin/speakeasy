//! The API handlers of the native functions of ntdll.dll.
//!
//! The ntoskrnl handler has the functions that this handler does not have, for example NtCreateFile.
use speakeasy_macros::api_handler;

use super::kernel32;
use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    profiler::ProcessEventDetails,
    profiler_events::EventType,
    shared::Shared,
    util::winpath,
    windows::{
        api_registry::SymbolRef,
        common::normalize_dll_name,
        guest_callbacks::{Coroutine, HandlerFunctionCall, HandlerFuture, HandlerResult},
        objman::{Process, Thread},
        seh,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext},
            kernelmode::ntoskrnl::{Ntoskrnl, get_os_version},
            state::{ModuleState, get_state},
        },
        arch,
        codepage::encode_utf16,
        defs::{
            nt::{ddk, ntoskrnl as ntos},
            windows::windows as windefs,
        },
    },
};

/// The initial values of the RtlRandom shuffle table, as in Wine dlls/ntdll/rtl.c
#[rustfmt::skip]
const RTL_RANDOM_VALUES: [u32; 128] = [
    0x4C8B_C0AA, 0x4C02_2957, 0x2232_827A, 0x2F1E_7626, 0x7F8B_DAFB, 0x5C37_D02A, 0x0AB4_8F72, 0x2F0C_4FFA,
    0x290E_1954, 0x6B63_5F23, 0x5D38_85C0, 0x74B4_9FF8, 0x5155_FA54, 0x6214_AD3F, 0x111E_9C29, 0x242A_3A09,
    0x7593_2AE1, 0x40AC_432E, 0x54F7_BA7A, 0x585C_CBD5, 0x6DF5_C727, 0x0374_DAD1, 0x7112_B3F1, 0x735F_C311,
    0x4043_31A9, 0x74D9_7781, 0x6449_5118, 0x323E_04BE, 0x5974_B425, 0x4862_E393, 0x6238_9C1D, 0x28A6_8B82,
    0x0F95_DA37, 0x7A50_BBC6, 0x09B0_091C, 0x22CD_B7B4, 0x4FAA_ED26, 0x6641_7CCD, 0x189E_4BFA, 0x1CE4_E8DD,
    0x5274_C742, 0x3BDC_F4DC, 0x2D94_E907, 0x32EA_C016, 0x26D3_3CA3, 0x6041_5A8A, 0x31F5_7880, 0x68C8_AA52,
    0x23EB_16DA, 0x6204_F4A1, 0x3739_27C1, 0x0D24_EB7C, 0x06DD_7379, 0x2B3B_E507, 0x0F9C_55B1, 0x2C79_25EB,
    0x36D6_7C9A, 0x42F8_31D9, 0x5E39_61CB, 0x65D6_37A8, 0x24BB_3820, 0x4D08_E33D, 0x2188_754F, 0x147E_409E,
    0x6A96_20A0, 0x62E2_6657, 0x7BD8_CE81, 0x11DA_0ABB, 0x5F9E_7B50, 0x23E4_44B6, 0x2592_0C78, 0x5FC8_94F0,
    0x5E33_8CBB, 0x4042_37FD, 0x1D60_F80F, 0x320A_1743, 0x7601_3D2B, 0x0702_94EE, 0x695E_243B, 0x56B1_77FD,
    0x7524_92E1, 0x6DEC_D52F, 0x125F_5219, 0x139D_2E78, 0x1898_D11E, 0x2F7E_E785, 0x4DB4_05D8, 0x1A02_8A35,
    0x63F6_F323, 0x1F6D_0078, 0x307C_FD67, 0x3F32_A78A, 0x6980_796C, 0x462B_3D83, 0x34B6_39F2, 0x53FC_E379,
    0x74BA_50F4, 0x1ABC_2C4B, 0x5EEA_EB8D, 0x335A_7A0D, 0x3973_DD20, 0x0462_D66B, 0x1598_13FF, 0x1E46_43FD,
    0x06BC_5C62, 0x3115_E3FC, 0x0910_1613, 0x47AF_2515, 0x4F11_EC54, 0x78B9_9911, 0x3DB8_DD44, 0x1EC1_0B9B,
    0x5B55_06CA, 0x773C_E092, 0x567B_E81A, 0x5475_B975, 0x7A2C_DE1A, 0x4945_36F5, 0x3473_7BB4, 0x76D9_750B,
    0x2A1F_6232, 0x2E49_644D, 0x7DDD_CBE7, 0x500C_EBDB, 0x619D_AB9E, 0x48C6_26FE, 0x1CDA_3193, 0x52DA_BE9D,
];

struct NtdllState {
    random_values: [u32; 128],
}

impl ModuleState for NtdllState {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { random_values: RTL_RANDOM_VALUES }
    }
}

/// Continue the CRC-32 `crc` with `data`.
fn compute_crc32(crc: u32, data: &[u8]) -> u32 {
    !data.iter().fold(!crc, |crc, byte| {
        (0..8).fold(
            crc ^ u32::from(*byte),
            |crc, _| if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 },
        )
    })
}

fn ipv4_address_to_string(
    emu: &mut WindowsEmulator,
    addr: u64,
    out: u64,
    char_width: usize,
    ctx: &ApiContext,
) -> Result<u64> {
    let text = emu.mem_read(addr, 4)?.iter().map(u8::to_string).collect::<Vec<_>>().join(".");
    ctx.args.at(0).set_display(&text);
    emu.write_mem_string(&format!("{text}\0"), out, char_width)?;
    Ok(out.wrapping_add((text.len() * char_width) as u64))
}

fn raise_exception_record(mut co: Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> HandlerFuture {
    Box::pin(async move { seh::rtl_raise_exception(&mut co, argv[0]).await })
}

pub struct Ntdll;

#[api_handler("ntdll")]
impl Ntdll {
    // EXCEPTION_DISPOSITION RtlpExceptionProtector(PEXCEPTION_RECORD ExceptionRecord, PEXCEPTION_REGISTRATION_RECORD
    //     EstablisherFrame, PCONTEXT ContextRecord, PVOID DispatcherContext);
    /// The handler of the registration that ExecuteHandler2 links while an x86 exception handler runs. For an exception
    /// in that handler, Windows returns ExceptionNestedException, and the dispatcher sets EXCEPTION_NESTED_CALL in the
    /// record. The emulator does not set this flag.
    #[apihook("RtlpExceptionProtector", argc = 4, conv = arch::CALL_CONV_CDECL)]
    pub fn RtlpExceptionProtector(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(windefs::ExceptionContinueSearch)
    }

    // EXCEPTION_DISPOSITION RtlpUnwindProtector(PEXCEPTION_RECORD ExceptionRecord, PEXCEPTION_REGISTRATION_RECORD
    //     EstablisherFrame, PCONTEXT ContextRecord, PVOID DispatcherContext);
    /// The handler of the registration that ExecuteHandler2 links while an x86 unwind handler runs. For an unwind in
    /// that handler, Windows returns ExceptionCollidedUnwind. The emulator does not detect collided unwinds.
    #[apihook("RtlpUnwindProtector", argc = 4, conv = arch::CALL_CONV_CDECL)]
    pub fn RtlpUnwindProtector(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ExceptionContinueSearch)
    }

    // LONG RtlGetLastWin32Error();
    #[apihook("RtlGetLastWin32Error", argc = 0)]
    pub fn RtlGetLastWin32Error(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        emu.get_last_error()
    }

    // VOID RtlSetLastWin32Error(LONG Win32Error);
    #[apihook("RtlSetLastWin32Error", argc = 1)]
    pub fn RtlSetLastWin32Error(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.set_last_error(argv[0] as u32)
    }

    // NTSTATUS RtlEnterCriticalSection(PRTL_CRITICAL_SECTION CriticalSection);
    #[apihook("RtlEnterCriticalSection", argc = 1)]
    pub fn RtlEnterCriticalSection(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlLeaveCriticalSection(PRTL_CRITICAL_SECTION CriticalSection);
    #[apihook("RtlLeaveCriticalSection", argc = 1)]
    pub fn RtlLeaveCriticalSection(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlDeleteCriticalSection(PRTL_CRITICAL_SECTION CriticalSection);
    #[apihook("RtlDeleteCriticalSection", argc = 1)]
    pub fn RtlDeleteCriticalSection(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // SIZE_T RtlSizeHeap(HANDLE HeapHandle, ULONG Flags, PCVOID BaseAddress);
    #[apihook("RtlSizeHeap", argc = 3)]
    pub fn RtlSizeHeap(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_HeapHandle, _Flags, BaseAddress] = argv else { unreachable!() };
        let max_int = if emu.ptr_size == 4 { u32::MAX.into() } else { u64::MAX };
        Ok(api::heap_size(emu, BaseAddress).unwrap_or(max_int))
    }

    // PVOID RtlReAllocateHeap(HANDLE HeapHandle, ULONG Flags, PVOID BaseAddress, SIZE_T Size);
    #[apihook("RtlReAllocateHeap", argc = 4)]
    pub fn RtlReAllocateHeap(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_HeapHandle, Flags, BaseAddress, Size] = argv else { unreachable!() };
        let Some(old_size) = api::heap_size(emu, BaseAddress) else { return Ok(0) };
        if Flags & u64::from(windefs::HEAP_REALLOC_IN_PLACE_ONLY) != 0 {
            return Ok(0);
        }
        let new = emu.heap_alloc(Size, "RtlReAllocateHeap")?;
        if new != 0 {
            let data = emu.mem_read(BaseAddress, old_size.min(Size) as usize)?;
            emu.mem_write(new, &data)?;
            api::heap_free(emu, BaseAddress)?;
        }
        Ok(new)
    }

    // PSTR RtlIpv4AddressToStringA(const struct in_addr *Addr, PSTR S);
    #[apihook("RtlIpv4AddressToStringA", argc = 2)]
    pub fn RtlIpv4AddressToStringA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Addr, S] = argv else { unreachable!() };
        ipv4_address_to_string(emu, Addr, S, 1, ctx)
    }

    // PWSTR RtlIpv4AddressToStringW(const struct in_addr *Addr, PWSTR S);
    #[apihook("RtlIpv4AddressToStringW", argc = 2)]
    pub fn RtlIpv4AddressToStringW(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Addr, S] = argv else { unreachable!() };
        ipv4_address_to_string(emu, Addr, S, 2, ctx)
    }

    // ULONG RtlNtStatusToDosError(NTSTATUS Status);
    #[apihook("RtlNtStatusToDosError", argc = 1)]
    pub fn RtlNtStatusToDosError(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    // BOOLEAN RtlFlushSecureMemoryCache(PVOID MemoryCache, SIZE_T MemoryLength);
    #[apihook("RtlFlushSecureMemoryCache", argc = 2)]
    pub fn RtlFlushSecureMemoryCache(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(true)
    }

    // PVOID RtlAddVectoredExceptionHandler(ULONG First, PVECTORED_EXCEPTION_HANDLER Handler);
    #[apihook("RtlAddVectoredExceptionHandler", argc = 2)]
    pub fn RtlAddVectoredExceptionHandler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[First, Handler] = argv else { unreachable!() };
        emu.add_vectored_exception_handler(First != 0, Handler);
        Ok(Handler)
    }

    // VOID RtlRaiseException(PEXCEPTION_RECORD ExceptionRecord);
    #[apihook("RtlRaiseException", argc = 1)]
    pub fn RtlRaiseException(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<HandlerResult> {
        Ok(if emu.config.exceptions.dispatch {
            HandlerResult::Call(HandlerFunctionCall::new(raise_exception_record, argv, ctx))
        } else {
            HandlerResult::Return(None)
        })
    }

    // NTSTATUS NtContinue(PCONTEXT ContextRecord, BOOLEAN TestAlert);
    #[apihook("NtContinue", argc = 2)]
    pub fn NtContinue(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<HandlerResult> {
        seh::restore_context(emu, argv[0])
    }

    // NTSTATUS NtAlertResumeThread(HANDLE ThreadHandle, PULONG PreviousSuspendCount);
    #[apihook("NtAlertResumeThread", argc = 2)]
    fn NtAlertResumeThread(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Ntoskrnl::ZwResumeThread(emu, argv, ctx)
    }

    // NTSTATUS NtTerminateThread(HANDLE ThreadHandle, NTSTATUS ExitStatus);
    /// NULL is the current thread.
    #[apihook("NtTerminateThread", argc = 2)]
    fn NtTerminateThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, ExitStatus] = argv else { unreachable!() };
        let thread =
            if ThreadHandle == 0 { emu.get_current_thread() } else { emu.get_handle_object(ThreadHandle) };
        let Some(thread) = thread else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        emu.terminate_thread(&thread, ExitStatus & 0xFFFF_FFFF);
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS NtQueueApcThread(
    //     HANDLE ThreadHandle, PPS_APC_ROUTINE ApcRoutine, PVOID ApcArgument1, PVOID ApcArgument2, PVOID ApcArgument3);
    /// The routine gets only its first argument.
    #[apihook("NtQueueApcThread", argc = 5)]
    fn NtQueueApcThread(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ThreadHandle, ApcRoutine, ApcArgument1, ..] = argv else { unreachable!() };
        let Some(thread) = emu.get_handle_object::<Shared<Thread>>(ThreadHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if thread.borrow().exit_code.is_some() {
            return Ok(ddk::STATUS_UNSUCCESSFUL);
        }
        emu.queue_apc(&thread, ApcRoutine, ApcArgument1)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS NtYieldExecution();
    #[apihook("NtYieldExecution", argc = 0)]
    pub fn NtYieldExecution(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // ULONG RtlRemoveVectoredExceptionHandler(PVOID Handle);
    #[apihook("RtlRemoveVectoredExceptionHandler", argc = 1)]
    pub fn RtlRemoveVectoredExceptionHandler(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let Handle = argv[0];
        emu.remove_vectored_exception_handler(Handle);
        Ok(Handle)
    }

    // NTSTATUS LdrLoadDll(PCWSTR DllPath, PULONG DllCharacteristics, PCUNICODE_STRING DllName, PVOID *DllHandle);
    #[apihook("LdrLoadDll", argc = 4)]
    pub fn LdrLoadDll(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        const STATUS_DLL_NOT_FOUND: u32 = 0xC000_0135;
        const STATUS_DLL_INIT_FAILED: u64 = 0xC000_0142;

        let &[DllPath, DllCharacteristics, DllName, DllHandle] = argv else { unreachable!() };
        let req_lib = api::read_unicode_string(emu, DllName)?;
        let hmod = emu.load_library(normalize_dll_name(&req_lib))?;

        if DllPath != 0 {
            ctx.arg("DllPath").set_display(api::read_wide_string(emu, DllPath)?);
        }
        ctx.arg("DllName").set_display(&req_lib);
        if DllCharacteristics != 0 {
            ctx.arg("DllCharacteristics").set_display(format!("{:#x}", emu.read_u32(DllCharacteristics)?));
        }

        if hmod == 0 {
            return Ok(STATUS_DLL_NOT_FOUND);
        }
        if DllHandle != 0 {
            api::write_ptr(emu, DllHandle, hmod)?;
        }
        if let Some(frame) = &emu.active_api_frame {
            let mut frame = frame.borrow_mut();
            if !frame.initializers.is_empty() {
                frame.failure_result = STATUS_DLL_INIT_FAILED;
                if DllHandle != 0 {
                    frame.failure_writes.push((DllHandle, vec![0; emu.ptr_size]));
                }
            }
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS LdrGetProcedureAddress(PVOID DllHandle, PCANSI_STRING ProcedureName, ULONG ProcedureNumber, PVOID
    //     *ProcedureAddress);
    #[apihook("LdrGetProcedureAddress", argc = 4)]
    pub fn LdrGetProcedureAddress(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[DllHandle, ProcedureName, ProcedureNumber, ProcedureAddress] = argv else { unreachable!() };
        let procedure = if ProcedureName != 0 {
            let name = api::read_ansi_string(emu, ProcedureName)?;
            ctx.arg("ProcedureName").set_display(&name);
            name
        } else if ProcedureNumber != 0 {
            format!("ordinal_{ProcedureNumber}")
        } else {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        };

        let module = emu.get_peb_modules().into_iter().find(|module| module.borrow().base == DllHandle);
        let Some(module) = module else { return Ok(ddk::STATUS_PROCEDURE_NOT_FOUND) };
        let address = emu.resolve_export(&module, &SymbolRef::from(&procedure[..]), false)?;
        if address == 0 {
            return Ok(ddk::STATUS_PROCEDURE_NOT_FOUND);
        }
        api::write_ptr(emu, ProcedureAddress, address)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // ULONG RtlUniform(PULONG Seed);
    #[apihook("RtlUniform", argc = 1)]
    pub fn RtlUniform(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let Seed = argv[0];
        let value = ((u64::from(emu.read_u32(Seed)?) * 0x7FFF_FFED + 0x7FFF_FFC3) % 0x7FFF_FFFF) as u32;
        api::write_dword(emu, Seed, value)?;
        Ok(value)
    }

    // ULONG RtlRandom(PULONG Seed);
    #[apihook("RtlRandom", argc = 1)]
    pub fn RtlRandom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let get_next = |value: u32| value.wrapping_mul(0x7FFF_FFED).wrapping_add(0x7FFF_FFC3) % 0x7FFF_FFFF;
        let Seed = argv[0];
        let value = get_next(emu.read_u32(Seed)?);
        let next_seed = get_next(value);
        api::write_dword(emu, Seed, next_seed)?;
        let slot = &mut get_state::<NtdllState>(emu).random_values[(next_seed & 0x7F) as usize];
        Ok(std::mem::replace(slot, value))
    }

    // ULONG RtlRandomEx(PULONG Seed);
    #[apihook("RtlRandomEx", argc = 1)]
    pub fn RtlRandomEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::RtlRandom(emu, argv, ctx)
    }

    // void RtlZeroMemory(void *Destination, size_t Length);
    #[apihook("RtlZeroMemory", argc = 2)]
    pub fn RtlZeroMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[Destination, Length] = argv else { unreachable!() };
        api::fill_memory(emu, Destination, 0, Length)
    }

    // void RtlMoveMemory(void *Destination, const void *Source, size_t Length);
    #[apihook("RtlMoveMemory", argc = 3)]
    pub fn RtlMoveMemory(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        Ntoskrnl::RtlMoveMemory(emu, argv, ctx)
    }

    // NTSTATUS NtSetInformationProcess(HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID
    //     ProcessInformation, ULONG ProcessInformationLength);
    #[apihook("NtSetInformationProcess", argc = 4)]
    pub fn NtSetInformationProcess(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // PVOID RtlEncodePointer(PVOID Ptr);
    /// An encoded pointer is the pointer plus 1, as in EncodePointer.
    #[apihook("RtlEncodePointer", argc = 1)]
    pub fn RtlEncodePointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0].wrapping_add(1))
    }

    // PVOID RtlDecodePointer(PVOID Ptr);
    #[apihook("RtlDecodePointer", argc = 1)]
    pub fn RtlDecodePointer(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(argv[0].wrapping_sub(1))
    }

    // NTSTATUS NtWaitForSingleObject(HANDLE Handle, BOOLEAN Alertable, PLARGE_INTEGER Timeout);
    #[apihook("NtWaitForSingleObject", argc = 3)]
    pub fn NtWaitForSingleObject(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // ULONG32 RtlComputeCrc32(ULONG32 PartialCrc, PVOID Buffer, ULONG Length);
    #[apihook("RtlComputeCrc32", argc = 3)]
    pub fn RtlComputeCrc32(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[PartialCrc, Buffer, Length] = argv else { unreachable!() };
        let data = emu.mem_read(Buffer, Length as usize)?;
        Ok(compute_crc32(PartialCrc as u32, &data))
    }

    // NTSTATUS LdrFindResource_U(PVOID DllHandle, PULONG_PTR ResourcePath, ULONG Count, PIMAGE_RESOURCE_DATA_ENTRY
    //     *ResourceDataEntry);
    #[apihook("LdrFindResource_U", argc = 4)]
    pub fn LdrFindResource_U(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DllHandle, ResourcePath, _Count, ResourceDataEntry] = argv else { unreachable!() };
        let pe = if DllHandle == 0 {
            emu.modules.first().cloned()
        } else {
            emu.get_mod_from_addr(DllHandle).filter(|pe| pe.borrow().base == DllHandle)
        };
        let Some(pe) = pe else { return Ok(ddk::STATUS_INVALID_HANDLE) };

        // ULONG_PTR Type, Name, Language
        let type_ptr = emu.read_ptr(ResourcePath)?;
        let name_ptr = emu.read_ptr(ResourcePath.wrapping_add(emu.ptr_size as u64))?;
        let Ok(name) = api::normalize_res_identifier(emu, 2, name_ptr) else {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        };
        let Ok(r#type) = api::normalize_res_identifier(emu, 2, type_ptr) else {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        };

        let Some(resource) = kernel32::find_resource(&pe.borrow(), &name, &r#type) else {
            return Ok(ddk::STATUS_RESOURCE_DATA_NOT_FOUND);
        };
        let address = pe.borrow().base.wrapping_add(resource.entry_rva);
        api::write_ptr(emu, ResourceDataEntry, address)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS LdrAccessResource(PVOID DllHandle, PIMAGE_RESOURCE_DATA_ENTRY ResourceDataEntry, PVOID *ResourceBuffer,
    //     ULONG *ResourceLength);
    #[apihook("LdrAccessResource", argc = 4)]
    pub fn LdrAccessResource(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DllHandle, ResourceDataEntry, ResourceBuffer, ResourceLength] = argv else { unreachable!() };
        if ResourceDataEntry == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let mut entry = [0; 8];
        emu.mem_read_into(ResourceDataEntry, &mut entry)?;
        let value = u64::from_le_bytes(entry);
        let (offset, size) = (value & 0xFFFF_FFFF, (value >> 32) as u32);

        if ResourceLength != 0 {
            api::write_dword(emu, ResourceLength, size)?;
        }
        if ResourceBuffer != 0 {
            api::write_ptr(emu, ResourceBuffer, DllHandle.wrapping_add(offset))?;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    // VOID RtlGetNtVersionNumbers(PULONG NtMajorVersion, PULONG NtMinorVersion, PULONG NtBuildNumber);
    #[apihook("RtlGetNtVersionNumbers", argc = 3)]
    pub fn RtlGetNtVersionNumbers(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[NtMajorVersion, NtMinorVersion, NtBuildNumber] = argv else { unreachable!() };
        let [major, minor, build] = get_os_version(emu);
        if NtMajorVersion != 0 {
            api::write_dword(emu, NtMajorVersion, major)?;
        }
        if NtMinorVersion != 0 {
            api::write_dword(emu, NtMinorVersion, minor)?;
        }
        if NtBuildNumber != 0 {
            // Windows sets the top four bits of the build number (0xF) for a free build.
            api::write_dword(emu, NtBuildNumber, 0xF000_0000 | build)?;
        }
        Ok(())
    }

    // NTSTATUS RtlGetNativeSystemInformation(SYSTEM_INFORMATION_CLASS SystemInformationClass, PVOID
    //     NativeSystemInformation, ULONG InformationLength, PULONG ReturnLength);
    /// In a WOW64 process, Windows gives the data of the 64-bit system. The emulator never runs a WOW64 process, so
    /// this handler gives the same data as NtQuerySystemInformation.
    #[apihook("RtlGetNativeSystemInformation", argc = 4)]
    pub fn RtlGetNativeSystemInformation(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        Ntoskrnl::ZwQuerySystemInformation(emu, argv, ctx)
    }

    // NTSTATUS RtlFormatCurrentUserKeyPath(PUNICODE_STRING CurrentUserKeyPath);
    #[apihook("RtlFormatCurrentUserKeyPath", argc = 1)]
    pub fn RtlFormatCurrentUserKeyPath(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        let CurrentUserKeyPath = argv[0];
        let path = format!("\\REGISTRY\\USER\\{}", emu.config.user.sid);
        let data = encode_utf16(&format!("{path}\0"));

        let mut string = ntos::UNICODE_STRING::new(emu.ptr_size);
        string.Length = (data.len() - 2) as u16;
        string.MaximumLength = data.len() as u16;
        string.Buffer = emu.mem_alloc(data.len() as u64, "api.RtlFormatCurrentUserKeyPath")?;
        emu.mem_write(string.Buffer, &data)?;
        emu.mem_write(CurrentUserKeyPath, &string.get_bytes())?;
        ctx.arg("CurrentUserKeyPath").set_display(path);
        Ok(ddk::STATUS_SUCCESS)
    }

    // PPEB RtlGetCurrentPeb();
    #[apihook("RtlGetCurrentPeb", argc = 0)]
    pub fn RtlGetCurrentPeb(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.get_current_process().map_or(0, |process| process.borrow().peb.address))
    }

    // ULONG EtwRegisterTraceGuidsW(WMIDPREQUEST RequestAddress, PVOID RequestContext, LPCGUID ControlGuid, ULONG
    //     GuidCount, PTRACE_GUID_REGISTRATION TraceGuidReg, LPCWSTR MofImagePath, LPCWSTR MofResourceName,
    //     TRACEGUID_HANDLE *RegistrationHandle);
    #[apihook("EtwRegisterTraceGuidsW", argc = 8)]
    pub fn EtwRegisterTraceGuidsW(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let RegistrationHandle = argv[7];
        if RegistrationHandle == 0 {
            return Ok(windefs::ERROR_INVALID_PARAMETER);
        }
        let handle = emu.handle_allocator.allocate_handle();
        api::write_qword(emu, RegistrationHandle, handle)?;
        Ok(windefs::ERROR_SUCCESS)
    }

    // ULONG EtwRegisterTraceGuidsA(WMIDPREQUEST RequestAddress, PVOID RequestContext, LPCGUID ControlGuid, ULONG
    //     GuidCount, PTRACE_GUID_REGISTRATION TraceGuidReg, LPCSTR MofImagePath, LPCSTR MofResourceName,
    //     TRACEGUID_HANDLE *RegistrationHandle);
    #[apihook("EtwRegisterTraceGuidsA", argc = 8)]
    pub fn EtwRegisterTraceGuidsA(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::EtwRegisterTraceGuidsW(emu, argv, ctx)
    }

    // ULONG EtwUnregisterTraceGuids(TRACEGUID_HANDLE RegistrationHandle);
    /// The handle takes two stack slots on x86. On x64 the second slot is unused.
    #[apihook("EtwUnregisterTraceGuids", argc = 2)]
    pub fn EtwUnregisterTraceGuids(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(windefs::ERROR_SUCCESS)
    }

    // TRACELOGGER_HANDLE EtwGetTraceLoggerHandle(PVOID Buffer);
    #[apihook("EtwGetTraceLoggerHandle", argc = 1)]
    pub fn EtwGetTraceLoggerHandle(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
        Ok(0)
    }

    // ULONG EtwGetTraceEnableFlags(TRACELOGGER_HANDLE TraceHandle);
    /// The handle takes two stack slots on x86. On x64 the second slot is unused.
    #[apihook("EtwGetTraceEnableFlags", argc = 2)]
    pub fn EtwGetTraceEnableFlags(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    // UCHAR EtwGetTraceEnableLevel(TRACELOGGER_HANDLE TraceHandle);
    /// The handle takes two stack slots on x86. On x64 the second slot is unused.
    #[apihook("EtwGetTraceEnableLevel", argc = 2)]
    pub fn EtwGetTraceEnableLevel(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }

    // ULONG EtwTraceMessage(TRACELOGGER_HANDLE LoggerHandle, ULONG MessageFlags, LPCGUID MessageGuid, USHORT
    //     MessageNumber, ...);
    #[apihook("EtwTraceMessage", argc = arch::VAR_ARGS, conv = arch::CALL_CONV_CDECL)]
    pub fn EtwTraceMessage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ERROR_SUCCESS)
    }

    // VOID MicrosoftTelemetryAssertTriggeredUM(PVOID AssertRecord);
    #[apihook("MicrosoftTelemetryAssertTriggeredUM", argc = 1)]
    pub fn MicrosoftTelemetryAssertTriggeredUM(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    // NTSTATUS RtlGetPersistedStateLocation(PCWSTR SourceID, PCWSTR CustomValue, PCWSTR DefaultPath,
    //     STATE_LOCATION_TYPE StateLocationType, PWCHAR TargetPath, ULONG BufferLengthIn, PULONG BufferLengthOut);
    #[apihook("RtlGetPersistedStateLocation", argc = 7)]
    pub fn RtlGetPersistedStateLocation(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[
            _SourceID,
            _CustomValue,
            DefaultPath,
            _StateLocationType,
            TargetPath,
            BufferLengthIn,
            BufferLengthOut,
        ] = argv
        else {
            unreachable!()
        };
        if DefaultPath == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }

        let mut path = api::read_wide_string(emu, DefaultPath)?;
        path.push('\0');
        let data = encode_utf16(&path);
        if BufferLengthOut != 0 {
            api::write_dword(emu, BufferLengthOut, data.len() as u32)?;
        }
        if TargetPath == 0 || BufferLengthIn < data.len() as u64 {
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }

        emu.mem_write(TargetPath, &data)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS RtlDisownModuleHeapAllocation(HANDLE HeapHandle, PVOID Allocation);
    #[apihook("RtlDisownModuleHeapAllocation", argc = 2)]
    pub fn RtlDisownModuleHeapAllocation(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    // BOOLEAN RtlDllShutdownInProgress();
    #[apihook("RtlDllShutdownInProgress", argc = 0)]
    pub fn RtlDllShutdownInProgress(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(false)
    }

    // NTSTATUS NtCreateThreadEx(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, PCOBJECT_ATTRIBUTES ObjectAttributes,
    //     HANDLE ProcessHandle, PUSER_THREAD_START_ROUTINE StartRoutine, PVOID Argument, ULONG CreateFlags, SIZE_T
    //     ZeroBits, SIZE_T StackSize, SIZE_T MaximumStackSize, PPS_ATTRIBUTE_LIST AttributeList);
    #[apihook("NtCreateThreadEx", argc = 11)]
    pub fn NtCreateThreadEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[
            ThreadHandle,
            _DesiredAccess,
            _ObjectAttributes,
            ProcessHandle,
            StartRoutine,
            Argument,
            CreateFlags,
            ..,
        ] = argv
        else {
            unreachable!()
        };

        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let path = process.borrow().path.clone();
        ctx.arg("ProcessHandle").set_display(&path);

        let (run_name, event_type) = if emu.get_current_process().as_ref() == Some(&process) {
            (None, EventType::ThreadCreate)
        } else {
            (Some(winpath::basename(&path)), EventType::ThreadInject)
        };

        let is_suspended = CreateFlags & u64::from(ddk::THREAD_CREATE_FLAGS_CREATE_SUSPENDED) != 0;
        let thread = emu.create_thread(StartRoutine, Argument, Some(&process), run_name, is_suspended)?;
        let Some((handle, thread)) = thread else { return Ok(ddk::STATUS_UNSUCCESSFUL) };

        if ThreadHandle != 0 {
            api::write_ptr(emu, ThreadHandle, handle)?;
        }

        let details = ProcessEventDetails {
            start_address: Some(StartRoutine),
            param: Some(Argument),
            tid: Some(thread.borrow().id),
            ..ProcessEventDetails::default()
        };
        api::record_process_event(emu, &process, event_type, details)?;

        Ok(ddk::STATUS_SUCCESS)
    }

    // NTSTATUS NtTerminateProcess(HANDLE ProcessHandle, NTSTATUS ExitStatus);
    /// A NULL ProcessHandle ends only the other threads of the current process, so the caller keeps running.
    #[apihook("NtTerminateProcess", argc = 2)]
    pub fn NtTerminateProcess(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let ProcessHandle = argv[0];
        if ProcessHandle == 0 {
            return Ok(ddk::STATUS_SUCCESS);
        }

        let Some(process) = emu.get_handle_object::<Shared<Process>>(ProcessHandle) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        if emu.get_current_process().as_ref() == Some(&process) {
            emu.exit_process()?;
        } else {
            emu.kill_process(&process);
        }
        Ok(ddk::STATUS_SUCCESS)
    }
}
