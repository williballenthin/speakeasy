//! The API handlers of dnsapi.dll.
use speakeasy_macros::api_handler;

use super::ws2_32::inet_aton;
use crate::{
    emu_struct,
    emu_struct::{EmuStruct, Ptr},
    errors::Result,
    windows::{netman::NetworkManager, winemu::WindowsEmulator},
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::windows as windefs,
    },
};

const DNS_TYPE_A: u64 = 0x0001;
const DNS_TYPE_TEXT: u64 = 0x0010;

emu_struct! {
    pub struct DnsRecord {
        pNext: Ptr,
        pName: Ptr,
        wType: u16,
        wDataLength: u16,
        Flags: u32,
        dwTtl: u32,
        dwReserved: u32,
    }

    pub struct DNS_TXT_DATA {
        dwStringCount: Ptr,
        pStringArray: Ptr,
    }
}

pub struct DnsApi;

#[api_handler("dnsapi")]
impl DnsApi {
    #[apihook("DnsQuery_", argc = 6)]
    fn DnsQuery_(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszName, wType, _Options, _pExtra, ppQueryResults, _pReserved] = argv else { unreachable!() };

        if pszName == 0 {
            return Ok(windefs::ERROR_INVALID_PARAMETER);
        }
        let name = emu.read_mem_string(pszName, ctx.get_char_width(), 0)?;
        let ip = NetworkManager::name_lookup(emu, &name).filter(|ip| !ip.is_empty());

        let mut rr = None;
        let mut rec = DnsRecord::new(emu.ptr_size);
        rec.pName = pszName;
        rec.wType = wType as u16;
        if wType == DNS_TYPE_TEXT {
            ctx.arg("wType").set_display("DNS_TYPE_TEXT");

            let text = emu.netman.get_dns_txt(&name)?.filter(|text| !text.is_empty());
            let text = text.unwrap_or_else(|| vec![0; 12]);

            let mut ts = DNS_TXT_DATA::new(emu.ptr_size);
            let size = text.len() + ts.sizeof();

            let address = emu.mem_alloc((rec.sizeof() + size) as u64, "api.DnsQuery._DnsRecord")?;
            ts.dwStringCount = 1;
            ts.pStringArray = address + (rec.sizeof() + ts.sizeof()) as u64;
            rec.wDataLength = size as u16;

            api::mem_write(emu, address, &[rec.get_bytes(), ts.get_bytes()].concat())?;
            api::mem_write(emu, ts.pStringArray, &text)?;
            rr = Some(address);
        } else if let (DNS_TYPE_A, Some(ip)) = (wType, ip) {
            ctx.arg("wType").set_display("DNS_TYPE_A");

            let address = emu.mem_alloc(rec.sizeof() as u64 + 4, "api.DnsQuery._DnsRecord")?;
            rec.wDataLength = 4;
            api::mem_write(emu, address, &[rec.get_bytes(), inet_aton(&ip)?.to_vec()].concat())?;
            rr = Some(address);
        }

        match rr {
            Some(rr) if ppQueryResults != 0 => {
                api::write_ptr(emu, ppQueryResults, rr)?;
                Ok(windefs::ERROR_SUCCESS)
            }
            _ => Ok(windefs::ERROR_INVALID_PARAMETER),
        }
    }
}
