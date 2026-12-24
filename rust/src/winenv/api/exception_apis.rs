//! Exception and unwind APIs that ntdll implements and kernel32 forwards to ntdll.
//!
//! The kernel32 and ntdll API handlers both include these hooks. Most of these APIs exist only on x64, where the
//! exception dispatch uses the unwind data.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::{
        guest_callbacks::{Coroutine, HandlerResult},
        seh, seh32, seh64,
        winemu::WindowsEmulator,
    },
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::windows::ExceptionContinueSearch,
    },
};

/// `__C_specific_handler`, which the C runtimes also export.
pub async fn c_specific_handler(co: &mut Coroutine, argv: &[u64]) -> Result<HandlerResult> {
    if !co.emu().is_x64() {
        return Ok(HandlerResult::Return(Some(ExceptionContinueSearch as u64)));
    }
    seh64::c_specific_handler(co, argv[0], argv[1], argv[2], argv[3]).await
}

pub struct ExceptionApis;

#[api_handler("exception_apis")]
impl ExceptionApis {
    #[apihook("RtlUnwind", argc = 4)]
    async fn RtlUnwind(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<HandlerResult> {
        if co.emu().is_x64() {
            seh64::rtl_unwind_ex(co, argv[0], argv[1], argv[2], argv[3]).await
        } else {
            seh32::rtl_unwind(co, argv[0], argv[2], argv[3]).await
        }
    }

    #[apihook("RtlUnwindEx", argc = 6)]
    async fn RtlUnwindEx(co: &mut Coroutine, argv: Vec<u64>, _ctx: ApiContext) -> Result<HandlerResult> {
        if co.emu().is_x64() {
            seh64::rtl_unwind_ex(co, argv[0], argv[1], argv[2], argv[3]).await
        } else {
            Ok(HandlerResult::Return(None))
        }
    }

    #[apihook("__C_specific_handler", argc = 4)]
    async fn __C_specific_handler(
        co: &mut Coroutine,
        argv: Vec<u64>,
        _ctx: ApiContext,
    ) -> Result<HandlerResult> {
        c_specific_handler(co, &argv).await
    }

    #[apihook("RtlCaptureContext", argc = 1)]
    fn RtlCaptureContext(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        if argv[0] != 0 {
            seh::capture_context(emu, argv[0])?;
        }
        Ok(())
    }

    #[apihook("RtlRestoreContext", argc = 2)]
    fn RtlRestoreContext(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<HandlerResult> {
        if emu.is_x64() { seh::restore_context(emu, argv[0]) } else { Ok(HandlerResult::Return(None)) }
    }

    #[apihook("RtlAddFunctionTable", argc = 3)]
    fn RtlAddFunctionTable(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(emu.is_x64() && seh64::add_function_table(emu, argv[0], argv[1], argv[2])?)
    }

    #[apihook("RtlInstallFunctionTableCallback", argc = 6)]
    fn RtlInstallFunctionTableCallback(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        Ok(emu.is_x64() && seh64::install_function_table_callback(emu, argv[0], argv[1], argv[2], argv[3]))
    }

    #[apihook("RtlDeleteFunctionTable", argc = 1)]
    fn RtlDeleteFunctionTable(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(emu.is_x64() && seh64::delete_function_table(emu, argv[0]))
    }

    #[apihook("RtlPcToFileHeader", argc = 2)]
    fn RtlPcToFileHeader(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let base = emu.get_module_from_addr(argv[0]).map_or(0, |module| module.borrow().base);
        api::write_ptr(emu, argv[1], base)?;
        Ok(base)
    }

    #[apihook("RtlLookupFunctionEntry", argc = 3)]
    fn RtlLookupFunctionEntry(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        if emu.is_x64() { seh64::lookup_function_entry(emu, argv[0], argv[1]) } else { Ok(0) }
    }

    #[apihook("RtlVirtualUnwind", argc = 8)]
    fn RtlVirtualUnwind(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        if !emu.is_x64() {
            return Ok(0);
        }
        seh64::virtual_unwind(emu, argv[0] as u32, argv[1], argv[2], argv[3], argv[4], argv[5], argv[6])
    }
}
