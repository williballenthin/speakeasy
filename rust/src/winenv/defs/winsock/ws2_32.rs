use crate::{
    emu_struct,
    emu_struct::Ptr,
    emu_struct::{EmuStruct, FieldLayout},
};

pub const WSADESCRIPTION_LEN: usize = 256;
pub const WSASYS_STATUS_LEN: usize = 128;

/// On x64, the strings are at the end of the struct.
#[derive(Clone, Debug, PartialEq)]
pub struct WSAData {
    ptr_size: usize,
    pub wVersion: u16,
    pub wHighVersion: u16,
    pub szDescription: Vec<u8>,
    pub szSystemStatus: Vec<u8>,
    pub iMaxSockets: u16,
    pub iMaxUdpDg: u16,
    pub lpVendorInfo: u64,
}

emu_struct! {
    pub struct WSADATA32 {
        wVersion: u16,
        wHighVersion: u16,
        szDescription: [u8; WSADESCRIPTION_LEN + 1],
        szSystemStatus: [u8; WSASYS_STATUS_LEN + 1],
        iMaxSockets: u16,
        iMaxUdpDg: u16,
        lpVendorInfo: Ptr,
    }

    pub struct WSADATA64 {
        wVersion: u16,
        wHighVersion: u16,
        iMaxSockets: u16,
        iMaxUdpDg: u16,
        lpVendorInfo: Ptr,
        szDescription: [u8; WSADESCRIPTION_LEN + 1],
        szSystemStatus: [u8; WSASYS_STATUS_LEN + 1],
    }
}

macro_rules! convert_wsadata {
    ($from:expr => $target:expr) => {{
        let mut target = $target;
        target.wVersion = $from.wVersion;
        target.wHighVersion = $from.wHighVersion;
        target.szDescription.clone_from(&$from.szDescription);
        target.szSystemStatus.clone_from(&$from.szSystemStatus);
        target.iMaxSockets = $from.iMaxSockets;
        target.iMaxUdpDg = $from.iMaxUdpDg;
        target.lpVendorInfo = $from.lpVendorInfo;
        target
    }};
}

impl WSAData {
    pub fn new(ptr_size: usize) -> Self {
        Self {
            ptr_size,
            wVersion: 0,
            wHighVersion: 0,
            szDescription: vec![0; WSADESCRIPTION_LEN + 1],
            szSystemStatus: vec![0; WSASYS_STATUS_LEN + 1],
            iMaxSockets: 0,
            iMaxUdpDg: 0,
            lpVendorInfo: 0,
        }
    }

    pub fn from_bytes(ptr_size: usize, data: &[u8]) -> Self {
        let mut this = Self::new(ptr_size);
        this.cast(data);
        this
    }
}

impl EmuStruct for WSAData {
    const NAME: &'static str = "WSAData";

    fn ptr_size(&self) -> usize {
        self.ptr_size
    }

    fn fields(&self) -> Vec<FieldLayout> {
        match self.ptr_size {
            8 => WSADATA64::new(8).fields(),
            ptr_size => WSADATA32::new(ptr_size).fields(),
        }
    }

    fn sizeof(&self) -> usize {
        match self.ptr_size {
            8 => WSADATA64::new(8).sizeof(),
            ptr_size => WSADATA32::new(ptr_size).sizeof(),
        }
    }

    fn get_bytes(&self) -> Vec<u8> {
        match self.ptr_size {
            8 => convert_wsadata!(self => WSADATA64::new(8)).get_bytes(),
            ptr_size => convert_wsadata!(self => WSADATA32::new(ptr_size)).get_bytes(),
        }
    }

    fn cast(&mut self, data: &[u8]) {
        if self.ptr_size == 8 {
            let mut fields = convert_wsadata!(self => WSADATA64::new(8));
            fields.cast(data);
            *self = convert_wsadata!(fields => Self::new(8));
        } else {
            let mut fields = convert_wsadata!(self => WSADATA32::new(self.ptr_size));
            fields.cast(data);
            *self = convert_wsadata!(fields => Self::new(self.ptr_size));
        }
    }
}

emu_struct! {
    pub struct sockaddr {
        sa_family: u16,
        sa_data: [u8; 14],
    }

    pub struct sockaddr_in {
        sin_family: u16,
        sin_port: u16,
        sin_addr: u32,
        sin_zero: [u8; 8],
    }

    pub struct hostent {
        h_name: Ptr,
        h_aliases: Ptr,
        h_addrtype: u16,
        h_length: u16,
        h_addr_list: Ptr,
    }

    pub struct addrinfo {
        ai_flags: u32,
        ai_family: u32,
        ai_socktype: u32,
        ai_protocol: u32,
        ai_addrlen: Ptr,
        ai_canonname: Ptr,
        ai_addr: Ptr,
        ai_next: Ptr,
    }
}
