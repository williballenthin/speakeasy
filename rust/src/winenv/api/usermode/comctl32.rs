//! The API handlers of comctl32.dll.
use super::shell32::write_dll_version;
use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Comctl32;

#[speakeasy_macros::api_handler("comctl32")]
impl Comctl32 {
    #[apihook("InitCommonControlsEx", argc = 1)]
    fn InitCommonControlsEx(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    /// InitCommonControls does nothing in comctl32.dll version 6.0 and later. Applications register the common controls
    /// with InitCommonControlsEx.
    #[apihook("InitCommonControls", argc = 0)]
    fn InitCommonControls(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// Common controls version 6 reports 6.10 with the build of the OS.
    #[apihook("DllGetVersion", argc = 1)]
    fn DllGetVersion(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let build = emu.config.system.os_ver.build.unwrap_or(0);
        write_dll_version(emu, argv[0], 6, 10, build)
    }
}
