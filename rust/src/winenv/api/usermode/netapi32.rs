//! The API handlers of netapi32.dll.
use speakeasy_macros::api_handler;

use super::kernel32;
use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    memmgr::MapOptions,
    windows::{common::FILETIME_UNIX_EPOCH, winemu::WindowsEmulator},
    winenv::{
        api::{
            api::{self, ApiContext},
            compare::{Fold, get_string_order},
        },
        defs::windows::{netapi32 as netapi32defs, windows as windefs},
    },
};

/// Allocate a UTF-16 string with its null character.
fn alloc_wide_string(emu: &mut WindowsEmulator, string: &str) -> Result<u64> {
    let size = (string.chars().count() as u64 + 1) * 2;
    let address = emu.mem_map(size, MapOptions::default())?;
    api::write_wide_string(emu, string, address)?;
    Ok(address)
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
        let namebuf = alloc_wide_string(emu, &domain)?;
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
        if level > 100 {
            wki.wki_lanroot = alloc_wide_string(emu, "")?;
            wki.wki_logged_on_users = 2;
        }

        let wki_addr = emu.mem_map(size as u64, MapOptions::default())?;

        wki.wki_platform_id = PLATFORM_ID_NT;

        let hostname = emu.config.system.hostname.clone();
        wki.wki_computername = alloc_wide_string(emu, &hostname)?;

        let domain = emu.config.system.domain.clone().unwrap_or_default();
        wki.wki_langroup = alloc_wide_string(emu, &domain)?;

        let osver = &emu.config.system.os_ver;
        wki.wki_ver_major = osver.major.unwrap_or(0) as u32;
        wki.wki_ver_minor = osver.minor.unwrap_or(0) as u32;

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

        let buf = emu.heap_alloc(stats.len() as u64, "NetApiBufferAllocate")?;
        if buf == 0 {
            return Ok(windefs::ERROR_NOT_ENOUGH_MEMORY);
        }
        api::mem_write(emu, buf, &stats)?;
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
    fn NetApiBufferFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Buffer] = argv else { unreachable!() };
        if Buffer != 0 {
            api::heap_free(emu, Buffer)?;
        }
        Ok(netapi32defs::NERR_Success)
    }
}
