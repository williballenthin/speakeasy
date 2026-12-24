//! The API handlers of netutils.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{api::api::ApiContext, defs::windows::netapi32 as netapi32defs},
};

pub struct NetUtils;

#[api_handler("netutils")]
impl NetUtils {
    #[apihook("NetApiBufferFree", argc = 1)]
    fn NetApiBufferFree(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(netapi32defs::NERR_Success)
    }
}
