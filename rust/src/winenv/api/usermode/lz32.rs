//! The API handlers of lz32.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Lz32;

#[api_handler("lz32")]
impl Lz32 {
    // LONG LZSeek(INT hFile, LONG lOffset, INT iOrigin);
    #[apihook("LZSeek", argc = 3)]
    fn LZSeek(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        Ok(-1)
    }
}
