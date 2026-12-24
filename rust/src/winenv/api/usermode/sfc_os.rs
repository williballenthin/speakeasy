//! The API handlers of sfc_os.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct SfcOs;

#[api_handler("sfc_os")]
impl SfcOs {
    // BOOL SfcIsFileProtected(HANDLE RpcHandle, LPCWSTR ProtFileName);
    #[apihook("SfcIsFileProtected", argc = 2)]
    fn SfcIsFileProtected(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(false)
    }

    // void SfcTerminateWatcherThread();
    #[apihook("SfcTerminateWatcherThread", argc = 0, ordinal = 2)]
    fn SfcTerminateWatcherThread(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(0)
    }
}
