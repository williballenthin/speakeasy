//! The API handlers of netutils.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::{api::ApiContext, usermode::netapi32::NetApi32},
};

pub struct NetUtils;

#[api_handler("netutils")]
impl NetUtils {
    #[apihook("NetApiBufferFree", argc = 1)]
    fn NetApiBufferFree(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        NetApi32::NetApiBufferFree(emu, argv, ctx)
    }
}
