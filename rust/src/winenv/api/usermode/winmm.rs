//! The API handlers of winmm.dll.
use speakeasy_macros::api_handler;

use super::kernel32;
use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

const DRV_LOAD: u64 = 0x0001;
const DRV_ENABLE: u64 = 0x0002;
const DRV_DISABLE: u64 = 0x0005;
const DRV_FREE: u64 = 0x0006;
const DRV_INSTALL: u64 = 0x0009;
const DRV_REMOVE: u64 = 0x000A;

const TIMERR_NOERROR: u32 = 0;

pub struct Winmm;

#[api_handler("winmm")]
impl Winmm {
    #[apihook("DefDriverProc", argc = 5)]
    fn DefDriverProc(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[_dwDriverIdentifier, _hdrvr, uMsg, _lParam1, _lParam2] = argv else { unreachable!() };
        Ok(matches!(uMsg, DRV_LOAD | DRV_ENABLE | DRV_DISABLE | DRV_FREE | DRV_INSTALL | DRV_REMOVE))
    }

    #[apihook("timeBeginPeriod", argc = 1)]
    fn timeBeginPeriod(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(TIMERR_NOERROR)
    }

    #[apihook("timeEndPeriod", argc = 1)]
    fn timeEndPeriod(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(TIMERR_NOERROR)
    }

    /// Return the system time in milliseconds.
    #[apihook("timeGetTime", argc = 0)]
    fn timeGetTime(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(kernel32::get_tick_count(emu)? as u32)
    }
}
