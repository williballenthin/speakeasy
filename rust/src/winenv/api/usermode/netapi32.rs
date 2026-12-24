//! The API handlers of netapi32.dll.
use speakeasy_macros::api_handler;

use super::kernel32;
use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    windows::{common::FILETIME_UNIX_EPOCH, winemu::WindowsEmulator},
    winenv::{
        api::{
            api::{self, ApiContext},
            compare::{Fold, get_string_order},
        },
        codepage::encode_utf16,
        defs::windows::{netapi32 as netapi32defs, windows as windefs},
    },
};

/// Allocate a buffer that NetApiBufferFree frees, and write the data to it.
fn alloc_buffer(emu: &mut WindowsEmulator, data: &[u8]) -> Result<u64> {
    let address = emu.heap_alloc(data.len() as u64, "NetApiBufferAllocate")?;
    if address != 0 {
        api::mem_write(emu, address, data)?;
    }
    Ok(address)
}

/// Get a UTF-16 string with its null character.
fn encode_wide_string(string: &str) -> Vec<u8> {
    encode_utf16(&format!("{string}\0"))
}

pub struct NetApi32;

#[api_handler("netapi32")]
impl NetApi32 {
    /// The handler assumes that the server is the local computer.
    #[apihook("NetGetJoinInformation", argc = 3)]
    fn NetGetJoinInformation(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpServer, lpNameBuffer, BufferType] = argv else { unreachable!() };

        if lpServer != 0 {
            let server = api::read_wide_string(emu, lpServer)?;
            ctx.arg("lpServer").set_display(server);
        }

        let domain = emu.config.system.domain.clone().unwrap_or_default();
        ctx.arg("lpNameBuffer").set_display(&domain);
        let namebuf = alloc_buffer(emu, &encode_wide_string(&domain))?;
        if namebuf == 0 {
            return Ok(windefs::ERROR_NOT_ENOUGH_MEMORY);
        }
        api::write_ptr(emu, lpNameBuffer, namebuf)?;

        ctx.arg("BufferType").set_display("NetSetupDomainName");
        api::write_dword(emu, BufferType, netapi32defs::NetSetupDomainName)?;

        Ok(netapi32defs::NERR_Success)
    }

    #[apihook("NetWkstaGetInfo", argc = 3)]
    fn NetWkstaGetInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        const PLATFORM_ID_NT: u64 = 500;
        let &[_servername, level, bufptr] = argv else { unreachable!() };

        // The fields of each level are the first fields of WKSTA_INFO_102.
        let mut wki = netapi32defs::WKSTA_INFO_102::new(emu.ptr_size);
        let size = match level {
            100 => netapi32defs::WKSTA_INFO_100::new(emu.ptr_size).sizeof(),
            101 => netapi32defs::WKSTA_INFO_101::new(emu.ptr_size).sizeof(),
            102 => wki.sizeof(),
            _ => return Ok(windefs::ERROR_INVALID_LEVEL),
        };
        wki.wki_platform_id = PLATFORM_ID_NT;
        wki.wki_logged_on_users = 2;

        let lanroot = encode_wide_string("");
        let hostname = encode_wide_string(&emu.config.system.hostname);
        let domain = encode_wide_string(emu.config.system.domain.as_deref().unwrap_or_default());

        let osver = &emu.config.system.os_ver;
        wki.wki_ver_major = osver.major.unwrap_or(0) as u32;
        wki.wki_ver_minor = osver.minor.unwrap_or(0) as u32;

        // The strings are in the same block, because the guest frees only the structure.
        let wki_addr =
            alloc_buffer(emu, &[vec![0; size], hostname.clone(), domain.clone(), lanroot].concat())?;
        if wki_addr == 0 {
            return Ok(windefs::ERROR_NOT_ENOUGH_MEMORY);
        }
        wki.wki_computername = wki_addr + size as u64;
        wki.wki_langroup = wki.wki_computername + hostname.len() as u64;
        wki.wki_lanroot = wki.wki_langroup + domain.len() as u64;
        api::mem_write(emu, wki_addr, &wki.get_bytes()[..size])?;
        api::write_ptr(emu, bufptr, wki_addr)?;

        Ok(netapi32defs::NERR_Success)
    }

    /// The statistics start when the system starts. All counters are zero.
    #[apihook("NetStatisticsGet", argc = 5)]
    fn NetStatisticsGet(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ServerName, Service, Level, Options, Buffer] = argv else { unreachable!() };

        if ServerName != 0 {
            let server = api::read_wide_string(emu, ServerName)?;
            ctx.arg("ServerName").set_display(server);
        }
        let mut service = String::new();
        if Service != 0 {
            service = api::read_wide_string(emu, Service)?;
            ctx.arg("Service").set_display(&service);
        }

        api::write_ptr(emu, Buffer, 0)?;

        let start = (kernel32::get_boot_time(emu) as i64 - FILETIME_UNIX_EPOCH).div_euclid(10_000_000);

        let is_service = |name: &str| get_string_order(&service, name, Fold::AsciiLower) == 0;
        let stats = if is_service(netapi32defs::SERVICE_WORKSTATION) {
            let mut stats = netapi32defs::STAT_WORKSTATION_0::new(emu.ptr_size);
            stats.StatisticsStartTime = start;
            stats.get_bytes()
        } else if is_service(netapi32defs::SERVICE_SERVER) {
            let mut stats = netapi32defs::STAT_SERVER_0::new(emu.ptr_size);
            stats.sts0_start = start as u32;
            stats.get_bytes()
        } else {
            return Ok(windefs::ERROR_NOT_SUPPORTED);
        };

        if Level != 0 {
            return Ok(windefs::ERROR_INVALID_LEVEL);
        }
        if Options != 0 {
            return Ok(windefs::ERROR_INVALID_PARAMETER);
        }

        let buf = alloc_buffer(emu, &stats)?;
        if buf == 0 {
            return Ok(windefs::ERROR_NOT_ENOUGH_MEMORY);
        }
        api::write_ptr(emu, Buffer, buf)?;

        Ok(netapi32defs::NERR_Success)
    }

    #[apihook("NetUserAdd", argc = 4)]
    fn NetUserAdd(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[servername, _level, _buf, _parm_err] = argv else { unreachable!() };

        if servername != 0 {
            let server = api::read_wide_string(emu, servername)?;
            ctx.arg("servername").set_display(server);
        }

        Ok(netapi32defs::NERR_Success)
    }

    #[apihook("NetApiBufferFree", argc = 1)]
    pub fn NetApiBufferFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Buffer] = argv else { unreachable!() };
        if Buffer != 0 {
            api::heap_free(emu, Buffer)?;
        }
        Ok(netapi32defs::NERR_Success)
    }
}
