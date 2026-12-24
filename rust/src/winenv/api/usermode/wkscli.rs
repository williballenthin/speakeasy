//! The API handlers of wkscli.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    memmgr::MapOptions,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::netapi32 as netapi32defs,
    },
};

pub struct Wkscli;

#[api_handler("wkscli")]
impl Wkscli {
    // NET_API_STATUS NetGetJoinInformation(LPCWSTR lpServer, LPWSTR *lpNameBuffer, PNETSETUP_JOIN_STATUS BufferType);
    #[apihook("NetGetJoinInformation", argc = 3)]
    fn NetGetJoinInformation(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpServer, lpNameBuffer, BufferType] = argv else { unreachable!() };

        if lpServer != 0 {
            let server = api::read_wide_string(emu, lpServer)?;
            ctx.arg("lpServer").set_display(server);
        }

        // Assumes the server being queried is the local computer
        let domain = emu.config.system.domain.clone().unwrap_or_default();
        ctx.arg("lpNameBuffer").set_display(&domain);
        let name_buffer = emu.mem_map((domain.chars().count() as u64 + 1) * 2, MapOptions::default())?;
        api::write_wide_string(emu, &domain, name_buffer)?;
        api::write_ptr(emu, lpNameBuffer, name_buffer)?;

        ctx.arg("BufferType").set_display("NetSetupDomainName");
        api::write_dword(emu, BufferType, netapi32defs::NetSetupDomainName)?;

        Ok(netapi32defs::NERR_Success)
    }
}
