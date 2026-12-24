//! The API handlers of mpr.dll. The emulated computer has no network connection.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::ApiContext,
        arch,
        defs::{
            enums::{NET_RESOURCE_SCOPE, NET_RESOURCE_TYPE, WNET_OPEN_ENUM_USAGE},
            lookup::decode,
            windows::{mpr, windows as windefs},
        },
    },
};

pub struct Mpr;

#[api_handler("mpr")]
impl Mpr {
    #[apihook("WNetOpenEnum", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn WNetOpenEnum(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[dwScope, dwType, dwUsage, _lpNetResource, _lphEnum] = argv else { unreachable!() };

        ctx.arg("dwScope").set_display(decode(&NET_RESOURCE_SCOPE::TABLE, dwScope));
        ctx.arg("dwType").set_display(decode(&NET_RESOURCE_TYPE::TABLE, dwType));
        ctx.arg("dwUsage").set_display(decode(&WNET_OPEN_ENUM_USAGE::TABLE, dwUsage));

        Ok(mpr::ERROR_NO_NETWORK)
    }

    #[apihook("WNetEnumResource", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WNetEnumResource(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(mpr::ERROR_NO_NETWORK)
    }

    #[apihook("WNetAddConnection2", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WNetAddConnection2(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(mpr::ERROR_NO_NETWORK)
    }

    #[apihook("WNetGetConnection", argc = 3, conv = arch::CALL_CONV_STDCALL)]
    fn WNetGetConnection(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpLocalName, _lpRemoteName, _lpnLength] = argv else { unreachable!() };

        if lpLocalName == 0 {
            return Ok(windefs::ERROR_BAD_DEVICE);
        }
        let local_name = emu.read_mem_string(lpLocalName, ctx.get_char_width(), 0)?;
        if !local_name.is_empty() {
            ctx.arg("lpLocalName").set_display(local_name);
        }

        Ok(mpr::ERROR_NO_NETWORK)
    }
}
