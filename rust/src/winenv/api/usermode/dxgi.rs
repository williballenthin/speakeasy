//! The API handlers of dxgi.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::api::{self, ApiContext},
};

pub const DXGI_ERROR_UNSUPPORTED: u32 = 0x887A0004;

/// The emulator has no DXGI objects, so factory creation reports that DXGI is not supported.
pub struct Dxgi;

fn clear_pointer(emu: &mut WindowsEmulator, address: u64) -> Result<()> {
    if address != 0 { api::write_ptr(emu, address, 0) } else { Ok(()) }
}

#[api_handler("dxgi")]
impl Dxgi {
    // HRESULT CreateDXGIFactory(REFIID riid, void **ppFactory);
    #[apihook("CreateDXGIFactory", argc = 2)]
    fn CreateDXGIFactory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        clear_pointer(emu, argv[1])?;
        Ok(DXGI_ERROR_UNSUPPORTED)
    }

    // HRESULT CreateDXGIFactory1(REFIID riid, void **ppFactory);
    #[apihook("CreateDXGIFactory1", argc = 2)]
    fn CreateDXGIFactory1(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        clear_pointer(emu, argv[1])?;
        Ok(DXGI_ERROR_UNSUPPORTED)
    }

    // HRESULT CreateDXGIFactory2(UINT Flags, REFIID riid, void **ppFactory);
    #[apihook("CreateDXGIFactory2", argc = 3)]
    fn CreateDXGIFactory2(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        clear_pointer(emu, argv[2])?;
        Ok(DXGI_ERROR_UNSUPPORTED)
    }
}
