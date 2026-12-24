//! The API handlers of the Visual Basic 6 runtime, msvbvm60.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

/// The Visual Basic 6 runtime, msvbvm60.dll.
pub struct Msvbvm60;

#[api_handler("msvbvm60")]
impl Msvbvm60 {
    /// The entry point of a VB6 program calls ThunRTMain, which runs the program and then ends the process. The emulator
    /// does not model the VB6 runtime, so the handler ends the process at once.
    #[apihook("ThunRTMain", argc = 1)]
    fn ThunRTMain(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        emu.exit_process()?;
        Ok(0)
    }
}
