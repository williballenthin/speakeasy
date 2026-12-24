//! The API handlers of iphlpapi.dll.
use speakeasy_macros::api_handler;

use crate::{
    bail,
    emu_struct::{EmuStruct, overwrite},
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        codepage::encode_ansi,
        defs::windows::{iphlpapi as iphlpapi_types, windows as windefs},
    },
};

/// Write data to the start of an array field.
///
/// # Errors
/// `Value`: if the field is too small.
fn set_array(field: &mut [u8], data: &[u8]) -> Result<()> {
    if data.len() > field.len() {
        bail!(Value, "Can only assign sequence of same size");
    }
    overwrite(field, data);
    Ok(())
}

/// Get the bytes of a MAC address with dashes between the bytes.
///
/// # Errors
/// `Value`: if the address is not a sequence of hex bytes.
fn parse_mac_address(text: &str) -> Result<Vec<u8>> {
    let digits: Option<Vec<u8>> =
        text.chars().filter(|c| *c != '-').map(|c| c.to_digit(16).map(|digit| digit as u8)).collect();
    let Some(digits) = digits else { bail!(Value, "Non-hexadecimal digit found") };
    if digits.len() % 2 != 0 {
        bail!(Value, "Odd-length string");
    }
    Ok(digits.chunks_exact(2).map(|pair| pair[0] << 4 | pair[1]).collect())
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
            let get_text = |text: &Option<String>| text.clone().unwrap_or_default();

            set_array(&mut adapter_info.AdapterName, &encode_ansi(&get_text(&adapter.name)))?;
            set_array(&mut adapter_info.Description, &encode_ansi(&get_text(&adapter.description)))?;
            adapter_info.AddressLength = 6;
            let mac_address = adapter.mac_address.as_deref().filter(|address| !address.is_empty());
            let mac_address = parse_mac_address(mac_address.unwrap_or("00-00-00-00-00-00"))?;
            set_array(&mut adapter_info.Address, &mac_address)?;
            adapter_info.Type =
                iphlpapi_types::get_adapter_type(adapter.r#type.as_deref().unwrap_or_default());
            let addresses = &mut adapter_info.IpAddressList;
            set_array(&mut addresses.IpAddress, get_text(&adapter.ip_address).as_bytes())?;
            set_array(&mut addresses.IpMask, get_text(&adapter.subnet_mask).as_bytes())?;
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
