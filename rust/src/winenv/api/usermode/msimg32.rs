//! The API handlers of msimg32.dll.
use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Msimg32;

#[speakeasy_macros::api_handler("msimg32")]
impl Msimg32 {
    #[apihook("TransparentBlt", argc = 11)]
    fn TransparentBlt(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }
}
