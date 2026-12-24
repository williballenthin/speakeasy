//! The API handlers of mscoree.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Mscoree;

#[api_handler("mscoree")]
impl Mscoree {
    // void CorExitProcess(int exitCode);
    #[apihook("CorExitProcess", argc = 1)]
    fn CorExitProcess(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }
}
