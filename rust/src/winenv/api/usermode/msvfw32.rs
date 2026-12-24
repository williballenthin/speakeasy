//! The API handlers of msvfw32.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Msvfw32;

#[api_handler("msvfw32")]
impl Msvfw32 {
    // HIC ICOpen(DWORD fccType, DWORD fccHandler, UINT wMode);
    #[apihook("ICOpen", argc = 3)]
    fn ICOpen(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.handle_allocator.allocate_handle())
    }

    // LRESULT ICSendMessage(HIC hic, UINT msg, DWORD_PTR dw1, DWORD_PTR dw2);
    #[apihook("ICSendMessage", argc = 4)]
    fn ICSendMessage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // LRESULT ICClose(HIC hic);
    #[apihook("ICClose", argc = 1)]
    fn ICClose(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // HDRAWDIB DrawDibOpen();
    #[apihook("DrawDibOpen", argc = 0)]
    fn DrawDibOpen(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.handle_allocator.allocate_handle())
    }

    // BOOL DrawDibClose(HDRAWDIB hdd);
    #[apihook("DrawDibClose", argc = 1)]
    fn DrawDibClose(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    // BOOL DrawDibDraw(HDRAWDIB hdd, HDC hdc, int xDst, int yDst, int dxDst, int dyDst, LPBITMAPINFOHEADER lpbi,
    //     LPVOID lpBits, int xSrc, int ySrc, int dxSrc, int dySrc, UINT wFlags);
    #[apihook("DrawDibDraw", argc = 13)]
    fn DrawDibDraw(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }
}
