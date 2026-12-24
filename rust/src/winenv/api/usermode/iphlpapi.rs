//! The API handlers of iphlpapi.dll.
use speakeasy_macros::api_handler;

use crate::{
    config::parse_mac_address,
    emu_struct::{EmuStruct, overwrite},
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        codepage::encode_ansi,
        defs::windows::{iphlpapi as iphlpapi_types, windows as windefs},
    },
};

/// Write a text to a field of zeros. The field keeps the part of the text that fits before the terminator.
fn set_text(field: &mut [u8], text: Option<&str>) {
    let data = encode_ansi(text.unwrap_or_default());
    let length = data.len().min(field.len() - 1);
    overwrite(field, &data[..length]);
}

pub struct Iphlpapi;

#[api_handler("iphlpapi")]
impl Iphlpapi {
    #[apihook("GetAdaptersInfo", argc = 2)]
    fn GetAdaptersInfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[mut AdapterInfo, SizePointer] = argv else { unreachable!() };

        let adapters = emu.config.network.adapters.clone();

        let size = iphlpapi_types::IP_ADAPTER_INFO::new(emu.ptr_size).sizeof() as u32;
        if AdapterInfo == 0 || emu.read_u32(SizePointer)? < size {
            api::write_dword(emu, SizePointer, size)?;
            return Ok(windefs::ERROR_BUFFER_OVERFLOW);
        }

        for (index, adapter) in adapters.iter().enumerate() {
            let mut adapter_info = iphlpapi_types::IP_ADAPTER_INFO::new(emu.ptr_size);

            set_text(&mut adapter_info.AdapterName, adapter.name.as_deref());
            set_text(&mut adapter_info.Description, adapter.description.as_deref());
            let mac_address = adapter.mac_address.as_deref().and_then(parse_mac_address).unwrap_or_default();
            adapter_info.AddressLength = mac_address.len() as u32;
            overwrite(&mut adapter_info.Address, &mac_address);
            adapter_info.Type =
                iphlpapi_types::get_adapter_type(adapter.r#type.as_deref().unwrap_or_default());
            let addresses = &mut adapter_info.IpAddressList;
            set_text(&mut addresses.IpAddress, adapter.ip_address.as_deref());
            set_text(&mut addresses.IpMask, adapter.subnet_mask.as_deref());
            adapter_info.DhcpEnabled = adapter.dhcp_enabled.unwrap_or(false).into();

            let ptr_next = if index + 1 < adapters.len() {
                emu.mem_alloc(adapter_info.sizeof() as u64, "api.struct.IP_ADAPTER_INFO")?
            } else {
                0
            };

            adapter_info.Next = ptr_next;
            api::mem_write(emu, AdapterInfo, &adapter_info.get_bytes())?;
            AdapterInfo = ptr_next;
        }

        Ok(windefs::ERROR_SUCCESS)
    }
}
