//! The API handlers of d3d11.dll.
use speakeasy_macros::api_handler;

use super::dxgi::DXGI_ERROR_UNSUPPORTED;
use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::api::{self, ApiContext},
};

/// The emulator has no Direct3D devices, so device creation reports that no adapter supports the request.
pub struct D3d11;

fn clear_outputs(emu: &mut WindowsEmulator, pointers: &[u64], feature_level: u64) -> Result<()> {
    for address in pointers {
        if *address != 0 {
            api::write_ptr(emu, *address, 0)?;
        }
    }
    if feature_level != 0 {
        api::write_dword(emu, feature_level, 0)?;
    }
    Ok(())
}

#[api_handler("d3d11")]
impl D3d11 {
    // HRESULT D3D11CreateDevice(IDXGIAdapter *pAdapter, D3D_DRIVER_TYPE DriverType, HMODULE Software, UINT Flags,
    //     const D3D_FEATURE_LEVEL *pFeatureLevels, UINT FeatureLevels, UINT SDKVersion, ID3D11Device **ppDevice,
    //     D3D_FEATURE_LEVEL *pFeatureLevel, ID3D11DeviceContext **ppImmediateContext);
    #[apihook("D3D11CreateDevice", argc = 10)]
    fn D3D11CreateDevice(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[.., ppDevice, pFeatureLevel, ppImmediateContext] = argv else { unreachable!() };
        clear_outputs(emu, &[ppDevice, ppImmediateContext], pFeatureLevel)?;
        Ok(DXGI_ERROR_UNSUPPORTED)
    }

    // HRESULT D3D11CreateDeviceAndSwapChain(IDXGIAdapter *pAdapter, D3D_DRIVER_TYPE DriverType, HMODULE Software,
    //     UINT Flags, const D3D_FEATURE_LEVEL *pFeatureLevels, UINT FeatureLevels, UINT SDKVersion,
    //     const DXGI_SWAP_CHAIN_DESC *pSwapChainDesc, IDXGISwapChain **ppSwapChain, ID3D11Device **ppDevice,
    //     D3D_FEATURE_LEVEL *pFeatureLevel, ID3D11DeviceContext **ppImmediateContext);
    #[apihook("D3D11CreateDeviceAndSwapChain", argc = 12)]
    fn D3D11CreateDeviceAndSwapChain(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[.., ppSwapChain, ppDevice, pFeatureLevel, ppImmediateContext] = argv else { unreachable!() };
        clear_outputs(emu, &[ppSwapChain, ppDevice, ppImmediateContext], pFeatureLevel)?;
        Ok(DXGI_ERROR_UNSUPPORTED)
    }
}
