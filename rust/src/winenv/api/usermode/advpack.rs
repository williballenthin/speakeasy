//! The API handlers of advpack.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Advpack;

#[api_handler("advpack")]
impl Advpack {
    // BOOL IsNTAdmin(DWORD dwReserved, DWORD *lpdwReserved);
    #[apihook("IsNTAdmin", argc = 2)]
    fn IsNTAdmin(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(emu.config.user.admin)
    }
}
