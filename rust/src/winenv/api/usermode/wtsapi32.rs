//! The API handlers of wtsapi32.dll.
use speakeasy_macros::api_handler;

use crate::{
    emu_struct,
    emu_struct::{EmuStruct, Ptr},
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        arch,
    },
};

emu_struct! {
    pub struct WTS_SESSION_INFO {
        SessionId: u32,
        pWinStationName: Ptr,
        State: u32,
    }
}

pub struct WtsApi32;

#[api_handler("wtsapi32")]
impl WtsApi32 {
    #[apihook("WTSEnumerateSessions", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn WTSEnumerateSessions(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hServer, _Reserved, _Version, ppSessionInfo, pCount] = argv else { unreachable!() };

        let sn = api::encode_string("RDP-Tcp#1\0", ctx.get_char_width())?;

        let mut wsi = WTS_SESSION_INFO::new(emu.ptr_size);

        let buf = emu.mem_alloc((sn.len() + wsi.sizeof()) as u64, &format!("api.{}", ctx.func_name))?;
        let name = buf + wsi.sizeof() as u64;

        wsi.SessionId = 1;
        wsi.pWinStationName = name;
        wsi.State = 0;

        api::mem_write(emu, buf, &wsi.get_bytes())?;
        // Write the string at the end of the structure
        api::mem_write(emu, name, &sn)?;

        if ppSessionInfo == 0 || pCount == 0 {
            return Ok(false);
        }
        api::write_dword(emu, pCount, 1)?;
        api::write_ptr(emu, ppSessionInfo, buf)?;
        Ok(true)
    }

    #[apihook("WTSFreeMemory", argc = 1, conv = arch::CALL_CONV_STDCALL)]
    fn WTSFreeMemory(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[pMemory] = argv else { unreachable!() };
        emu.mem_free(pMemory)?;
        Ok(true)
    }
}
