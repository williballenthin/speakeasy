use crate::{emu_struct, emu_struct::Ptr};

pub const MAX_ADAPTER_NAME_LENGTH: usize = 256;
pub const MAX_ADAPTER_DESCRIPTION_LENGTH: usize = 128;
pub const MAX_ADAPTER_ADDRESS_LENGTH: usize = 8;

pub const MIB_IF_TYPE_OTHER: u32 = 1;
pub const MIB_IF_TYPE_ETHERNET: u32 = 6;
pub const MIB_IF_TYPE_PPP: u32 = 23;
pub const MIB_IF_TYPE_LOOPBACK: u32 = 24;
pub const MIB_IF_TYPE_SLIP: u32 = 28;

pub const IF_TYPE_ISO88025_TOKENRING: u32 = 9;
pub const IF_TYPE_IEEE80211: u32 = 71;

emu_struct! {
    pub struct IP_ADAPTER_INFO {
        Next: Ptr,
        ComboIndex: u32,
        AdapterName: [u8; MAX_ADAPTER_NAME_LENGTH + 4],
        Description: [u8; MAX_ADAPTER_DESCRIPTION_LENGTH + 4],
        AddressLength: u32,
        Address: [u8; MAX_ADAPTER_ADDRESS_LENGTH],
        Index: u32,
        Type: u32,
        DhcpEnabled: u32,
        CurrentIpAddress: Ptr,
        IpAddressList: IP_ADDR_STRING,
        GatewayList: IP_ADDR_STRING,
        DhcpServer: IP_ADDR_STRING,
        HaveWins: u32,
        PrimaryWinsServer: IP_ADDR_STRING,
        SecondaryWinsServer: IP_ADDR_STRING,
        LeaseObtained: i64,
        LeaseExpires: i64,
    }

    pub struct IP_ADDR_STRING {
        Next: Ptr,
        IpAddress: [u8; 16],
        IpMask: [u8; 16],
        Context: u32,
    }
}

pub fn get_adapter_type(type_str: &str) -> u32 {
    if type_str == "ethernet" { MIB_IF_TYPE_ETHERNET } else { MIB_IF_TYPE_OTHER }
}
