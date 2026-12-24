//! The API handlers of ddraw.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::ddraw::DDERR_NODIRECTDRAWHW,
    },
};

/// The emulator has no display driver, so object creation reports that no DirectDraw hardware is present.
pub struct Ddraw;

#[api_handler("ddraw")]
impl Ddraw {
    // HRESULT DirectDrawCreate(GUID *lpGUID, LPDIRECTDRAW *lplpDD, IUnknown *pUnkOuter);
    #[apihook("DirectDrawCreate", argc = 3)]
    fn DirectDrawCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let lplpDD = argv[1];
        if lplpDD != 0 {
            api::write_ptr(emu, lplpDD, 0)?;
        }
        Ok(DDERR_NODIRECTDRAWHW)
    }

    // HRESULT DirectDrawCreateEx(GUID *lpGuid, LPVOID *lplpDD, REFIID iid, IUnknown *pUnkOuter);
    #[apihook("DirectDrawCreateEx", argc = 4)]
    fn DirectDrawCreateEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let lplpDD = argv[1];
        if lplpDD != 0 {
            api::write_ptr(emu, lplpDD, 0)?;
        }
        Ok(DDERR_NODIRECTDRAWHW)
    }
}
