// Protocol types
pub const IPPROTO_ICMP: u32 = 1;
pub const IPPROTO_IGMP: u32 = 2;
pub const BTHPROTO_RFCOMM: u32 = 3;
pub const IPPROTO_TCP: u32 = 6;
pub const IPPROTO_UDP: u32 = 17;
pub const IPPROTO_ICMPV6: u32 = 58;
pub const IPPROTO_RM: u32 = 113;

pub const WSA_FLAG_OVERLAPPED: u32 = 1;
pub const WSA_FLAG_ACCESS_SYSTEM_SECURITY: u32 = 0x40;
pub const WSA_FLAG_NO_HANDLE_INHERIT: u32 = 0x80;

pub const HOST_NOT_FOUND: u32 = 11001;
pub const SOCKET_ERROR: u32 = 0xffffffff;
pub const WSAEFAULT: u32 = 10014;
pub const WSAEWOULDBLOCK: u32 = 10035;
pub const WSAENOTSOCK: u32 = 10038;
pub const WSAENOTCONN: u32 = 10057;
pub const WSATYPE_NOT_FOUND: u32 = 10109;

pub const MSG_PEEK: u32 = 0x2;

pub const INADDR_NONE: u32 = 0xffffffff;

pub const AI_NUMERICHOST: u32 = 4;

// Incomplete mapping of services to ports
pub const SERVICE_PORTS: &[(&str, u16)] =
    &[("ftp", 21), ("ssh", 22), ("smtp", 25), ("http", 80), ("https", 443)];

pub const SOCK_BUF_SIZE: usize = 0x2000;
