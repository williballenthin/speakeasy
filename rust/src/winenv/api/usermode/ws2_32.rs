//! The API handlers of ws2_32.dll.
use std::{collections::HashMap, net::Ipv4Addr, sync::LazyLock};

use regex::Regex;
use speakeasy_macros::api_handler;

use crate::{
    bail,
    emu_struct::{EmuStruct, overwrite},
    errors::{EmuError, Result},
    shared::Shared,
    windows::{
        netman::{self, NetworkManager, Socket, is_ip_address},
        winemu::WindowsEmulator,
    },
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        arch,
        codepage::encode_ansi,
        defs::{
            enums::{ADDRESS_FAMILY, SOCKET_OPTION, SOCKET_OPTION_LEVEL, SOCKET_TYPE},
            lookup::{decode, get_value},
            windows::windows as windefs,
            winsock::{winsock, ws2_32 as wstypes},
        },
    },
};

const AF_INET: u64 = ADDRESS_FAMILY::AF_INET as u64;
const SOCKET_BUFFER_OPTIONS: [u64; 2] = [SOCKET_OPTION::SO_RCVBUF as u64, SOCKET_OPTION::SO_SNDBUF as u64];

static IP_URL: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"^https?://([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3})").expect("the pattern is valid")
});

struct Ws2_32State {
    /// The buffers that inet_ntoa returned, by address text.
    addr_bufs: HashMap<String, u64>,
}

impl ModuleState for Ws2_32State {
    fn new(_: &WindowsEmulator) -> Self {
        Self { addr_bufs: HashMap::new() }
    }
}

/// Get the bytes of an IPv4 address in network order.
///
/// # Errors
/// `Value`: if the text is not an address.
pub(crate) fn inet_aton(ip: &str) -> Result<[u8; 4]> {
    netman::inet_aton(ip)
        .ok_or_else(|| EmuError::Value("illegal IP address string passed to inet_aton".to_owned()))
}

/// Convert a port to network order.
///
/// # Errors
/// `Value`: if the port is larger than 65535.
fn htons(port: u64) -> Result<u16> {
    match u16::try_from(port) {
        Ok(port) => Ok(port.to_be()),
        Err(_) => bail!(Value, "port {port} is larger than 65535"),
    }
}

/// Get the size argument of a read from a received buffer.
///
/// # Errors
/// `Value`: if the size does not fit in a signed 64-bit integer.
pub(crate) fn get_read_size(size: u64) -> Result<i64> {
    i64::try_from(size)
        .map_err(|_| EmuError::Value("cannot fit 'int' into an index-sized integer".to_owned()))
}

/// Read the address and the port of a sockaddr_in.
pub(crate) fn read_sockaddr(emu: &mut WindowsEmulator, address: u64) -> Result<(String, u64)> {
    let mut sockaddr = wstypes::sockaddr_in::new(emu.ptr_size);
    emu.mem_cast(&mut sockaddr, address)?;
    let host = Ipv4Addr::from(sockaddr.sin_addr.to_le_bytes()).to_string();
    Ok((host, u16::from_be(sockaddr.sin_port).into()))
}

/// Get the socket of a handle. If the handle is not open, set the last error to WSAENOTSOCK.
fn get_socket(emu: &mut WindowsEmulator, handle: u64) -> Result<Option<Shared<Socket>>> {
    let socket = emu.netman.get_socket(handle);
    if socket.is_none() {
        emu.set_last_error(winsock::WSAENOTSOCK)?;
    }
    Ok(socket)
}

fn write_sockaddr(emu: &mut WindowsEmulator, name: u64, namelen: u64, host: &str, port: u64) -> Result<u32> {
    let mut sockaddr = wstypes::sockaddr_in::new(emu.ptr_size);
    let size = sockaddr.sizeof() as u32;
    if name == 0 || namelen == 0 || emu.read_u32(namelen)? < size {
        emu.set_last_error(winsock::WSAEFAULT)?;
        return Ok(winsock::SOCKET_ERROR);
    }
    sockaddr.sin_family = ADDRESS_FAMILY::AF_INET as u16;
    sockaddr.sin_addr = u32::from_le_bytes(inet_aton(host)?);
    sockaddr.sin_port = htons(port)?;
    api::mem_write(emu, name, &sockaddr.get_bytes())?;
    api::write_dword(emu, namelen, size)?;
    Ok(0)
}

/// Parse a service name that is a number.
///
/// # Errors
/// `Value`: if the name has a numeric character that is not a decimal digit, such as a superscript, or if it has more
/// than 4300 digits.
fn parse_port(service_name: &str) -> Result<Option<u64>> {
    let is_numeric = |c: char| c.is_ascii_digit() || "²³¹¼½¾".contains(c);
    if service_name.is_empty() || !service_name.chars().all(is_numeric) {
        return Ok(None);
    }
    let port = crate::pyutil::parse_int(service_name, 10)?;
    Ok(Some(u64::try_from(port).unwrap_or(u64::MAX)))
}

pub struct Ws2_32;

#[api_handler("ws2_32")]
impl Ws2_32 {
    #[apihook("WSAStartup", argc = 2, conv = arch::CALL_CONV_STDCALL, ordinal = 115)]
    fn WSAStartup(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[wVersionRequested, lpWSAData] = argv else { unreachable!() };

        let mut data = wstypes::WSAData::new(emu.ptr_size);

        let is_newer = (wVersionRequested & 0xFF, (wVersionRequested >> 8) & 0xFF) >= (2, 2);
        data.wVersion = if is_newer { 0x0202 } else { wVersionRequested as u16 };
        data.wHighVersion = 0x0202;
        data.iMaxSockets = 0x1000;
        data.iMaxUdpDg = 0x1000;
        overwrite(&mut data.szDescription, b"WinSock 2.0");
        overwrite(&mut data.szSystemStatus, b"Running");

        api::mem_write(emu, lpWSAData, &data.get_bytes())?;

        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("WSACleanup", argc = 0, ordinal = 116)]
    fn WSACleanup(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("WSASocket", argc = 6)]
    fn WSASocket(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[af, r#type, protocol, _lpProtocolInfo, _g, dwFlags] = argv else { unreachable!() };

        let sock = emu.netman.new_socket(af, r#type, protocol, dwFlags)?;

        ctx.arg("af").set_display(decode(&ADDRESS_FAMILY::TABLE, af));
        ctx.arg("type").set_display(decode(&SOCKET_TYPE::TABLE, r#type));

        let fd = sock.borrow().fd;
        Ok(fd)
    }

    /// Return success with no other effect.
    #[apihook("WSAIoctl", argc = 9, conv = arch::CALL_CONV_STDCALL)]
    fn WSAIoctl(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ERROR_SUCCESS)
    }

    /// Connect as `connect` does. The caller data and the callee data have no effect.
    #[apihook("WSAConnect", argc = 7, conv = arch::CALL_CONV_STDCALL)]
    fn WSAConnect(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::connect(emu, &argv[..3], ctx)
    }

    #[apihook("socket", argc = 3, conv = arch::CALL_CONV_STDCALL, ordinal = 23)]
    fn socket(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[af, r#type, protocol] = argv else { unreachable!() };

        let sock = emu.netman.new_socket(af, r#type, protocol, 0)?;

        ctx.arg("af").set_display(decode(&ADDRESS_FAMILY::TABLE, af));
        ctx.arg("type").set_display(decode(&SOCKET_TYPE::TABLE, r#type));

        let fd = sock.borrow().fd;
        Ok(fd)
    }

    #[apihook("inet_addr", argc = 1, ordinal = 11)]
    fn inet_addr(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[cp] = argv else { unreachable!() };
        if cp == 0 {
            return Ok(winsock::INADDR_NONE);
        }

        let addr = emu.read_mem_string(cp, 1, 0)?;
        ctx.arg("cp").set_display(&addr);
        Ok(netman::inet_aton(&addr).map_or(winsock::INADDR_NONE, u32::from_le_bytes))
    }

    #[apihook("htons", argc = 1, conv = arch::CALL_CONV_STDCALL, ordinal = 9)]
    fn htons(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        let &[hostshort] = argv else { unreachable!() };
        Ok((hostshort as u16).to_be())
    }

    #[apihook("ntohs", argc = 1, ordinal = 15)]
    fn ntohs(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u16> {
        let &[netshort] = argv else { unreachable!() };
        Ok(u16::from_be(netshort as u16))
    }

    #[apihook("ntohl", argc = 1, ordinal = 14)]
    fn ntohl(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[netlong] = argv else { unreachable!() };
        Ok(u32::from_be(netlong as u32))
    }

    #[apihook("setsockopt", argc = 5, ordinal = 21)]
    fn setsockopt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_s, level, optname, optval, optlen] = argv else { unreachable!() };

        ctx.arg("level").set_display(decode(&SOCKET_OPTION_LEVEL::TABLE, level));

        ctx.arg("optname").set_display(decode(&SOCKET_OPTION::TABLE, optname));

        if SOCKET_BUFFER_OPTIONS.contains(&optname) {
            let opt_val = emu.mem_read(optval, optlen as usize)?;
            let Ok(opt_val) = opt_val.try_into().map(u32::from_le_bytes) else {
                bail!(Value, "unpack requires a buffer of 4 bytes");
            };
            ctx.arg("optval").set_display(format!("{opt_val:#x}"));
        }

        Ok(0)
    }

    #[apihook("WSASetLastError", argc = 1, ordinal = 112)]
    fn WSASetLastError(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[iError] = argv else { unreachable!() };
        emu.set_last_error(iError as u32)
    }

    #[apihook("WSAGetLastError", argc = 0, ordinal = 111)]
    fn WSAGetLastError(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        emu.get_last_error()
    }

    #[apihook("gethostname", argc = 2, ordinal = 57)]
    fn gethostname(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i32> {
        let &[name, namelen] = argv else { unreachable!() };

        let host = emu.config.system.hostname.clone();
        if name == 0 || host.is_empty() || namelen < host.chars().count() as u64 + 1 {
            return Ok(-1);
        }
        api::mem_write(emu, name, &encode_ansi(&format!("{host}\0")))?;
        Ok(0)
    }

    #[apihook("gethostbyname", argc = 1, conv = arch::CALL_CONV_STDCALL, ordinal = 52)]
    fn gethostbyname(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[name] = argv else { unreachable!() };

        let host = emu.read_mem_string(name, 1, 0)?;
        let mut ptr_hostent = 0;

        let ip = NetworkManager::name_lookup(emu, &host).filter(|ip| !ip.is_empty());

        if let Some(ip) = ip {
            let ptr_size = emu.ptr_size as u64;
            let mut hostent = wstypes::hostent::new(emu.ptr_size);
            ptr_hostent = emu.mem_alloc(hostent.sizeof() as u64, "api.struct.HOSTENT")?;
            hostent.h_name = name;

            // List contains no aliases so just the NULL terminator
            hostent.h_aliases = emu.mem_alloc(ptr_size, "api.struct.HOSTENT.h_aliases")?;

            hostent.h_addrtype = ADDRESS_FAMILY::AF_INET as u16;
            hostent.h_length = 4;

            // List contains one addr pointer and the NULL terminator
            let ptr_h_addr_list = emu.mem_alloc(ptr_size * 2, "api.struct.HOSTENT.h_addr_list")?;
            let ptr_h_addr_0 = emu.mem_alloc(hostent.h_length.into(), "api.struct.HOSTENT.h_addr_0")?;
            api::mem_write(emu, ptr_h_addr_0, &inet_aton(&ip)?)?;
            api::write_ptr(emu, ptr_h_addr_list, ptr_h_addr_0)?;
            hostent.h_addr_list = ptr_h_addr_list;

            api::mem_write(emu, ptr_hostent, &hostent.get_bytes())?;
        }

        ctx.arg("name").set_display(host);

        Ok(ptr_hostent)
    }

    #[apihook("connect", argc = 3, conv = arch::CALL_CONV_STDCALL, ordinal = 4)]
    fn connect(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[s, name, _namelen] = argv else { unreachable!() };

        let (raddr, rport) = read_sockaddr(emu, name)?;

        let Some(socket) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR) };

        NetworkManager::connect(emu, &socket, &raddr, rport);

        ctx.arg("name").set_display(format!("{raddr}:{rport}"));

        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("bind", argc = 3, ordinal = 2)]
    fn bind(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[s, name, _namelen] = argv else { unreachable!() };

        let (raddr, rport) = read_sockaddr(emu, name)?;

        let Some(socket) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR) };

        NetworkManager::bind(emu, &socket, &raddr, rport);

        ctx.arg("name").set_display(format!("{raddr}:{rport}"));

        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("listen", argc = 2, ordinal = 13)]
    fn listen(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("select", argc = 5, ordinal = 18)]
    fn select(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_nfds, readfds, writefds, exceptfds, _timeout] = argv else { unreachable!() };
        let mut fd_count = 0;

        for fds in [readfds, writefds] {
            if fds != 0 {
                fd_count += u64::from(emu.read_u32(fds)?);
            }
        }

        if exceptfds != 0 {
            api::mem_write(emu, exceptfds, &[0; 4])?;
        }

        Ok(fd_count)
    }

    #[apihook("accept", argc = 3, ordinal = 1)]
    fn accept(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<i64> {
        let &[s, addr, _addrlen] = argv else { unreachable!() };

        let Some(socket) = get_socket(emu, s)? else { return Ok(-1) };

        let new_sock = NetworkManager::accept(emu, &socket)?;
        let (aip, port) = new_sock.borrow().get_connection_info();
        let nip = u32::from_le_bytes(inet_aton(&aip)?);

        if addr != 0 {
            let mut sockaddr = wstypes::sockaddr_in::new(emu.ptr_size);
            emu.mem_cast(&mut sockaddr, addr)?;
            sockaddr.sin_family = ADDRESS_FAMILY::AF_INET as u16;
            sockaddr.sin_addr = nip;
            sockaddr.sin_port = htons(port)?;
            api::mem_write(emu, addr, &sockaddr.get_bytes())?;
        }

        let fd = new_sock.borrow().fd;
        Ok(fd as i64)
    }

    #[apihook("getpeername", argc = 3, ordinal = 5)]
    fn getpeername(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[s, name, namelen] = argv else { unreachable!() };
        let Some(socket) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR) };
        let (host, port) = socket.borrow().get_connection_info();
        if host.is_empty() {
            emu.set_last_error(winsock::WSAENOTCONN)?;
            return Ok(winsock::SOCKET_ERROR);
        }
        write_sockaddr(emu, name, namelen, &host, port)
    }

    #[apihook("getsockname", argc = 3, ordinal = 6)]
    fn getsockname(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[s, name, namelen] = argv else { unreachable!() };
        let Some(socket) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR) };
        let mut addresses = emu.config.network.adapters.iter().filter_map(|a| a.ip_address.clone());
        let host = addresses.find(|address| !address.is_empty()).unwrap_or_else(|| "127.0.0.1".to_owned());
        let port = 49152 + socket.borrow().fd % 16384;
        write_sockaddr(emu, name, namelen, &host, port)
    }

    #[apihook("inet_ntoa", argc = 1, ordinal = 12)]
    fn inet_ntoa(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[in_] = argv else { unreachable!() };

        let Ok(address) = u32::try_from(in_) else { bail!(Value, "int too big to convert") };
        let raddr = Ipv4Addr::from(address.to_le_bytes()).to_string();
        if let Some(buf) = get_state::<Ws2_32State>(emu).addr_bufs.get(&raddr) {
            return Ok(*buf);
        }
        let buf = emu.mem_alloc(raddr.len() as u64 + 1, &format!("api.ws2_32.inet_ntoa.{raddr}"))?;
        api::mem_write(emu, buf, format!("{raddr}\0").as_bytes())?;
        get_state::<Ws2_32State>(emu).addr_bufs.insert(raddr, buf);
        Ok(buf)
    }

    /// Return NULL for each family except AF_INET.
    #[apihook("inet_ntop", argc = 4)]
    fn inet_ntop(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[Family, pAddr, pStringBuf, _StringBufSize] = argv else { unreachable!() };

        ctx.arg("Family").set_display(decode(&ADDRESS_FAMILY::TABLE, Family));

        if Family == AF_INET {
            let ipv4_bytes = emu.mem_read_array::<4>(pAddr)?;
            ctx.arg("pAddr").set_display(format!("{:#x}", u32::from_be_bytes(ipv4_bytes)));
            api::write_string(emu, &Ipv4Addr::from(ipv4_bytes).to_string(), pStringBuf)?;
            return Ok(pStringBuf);
        }

        Ok(0)
    }

    /// Return 0 for each family except AF_INET.
    #[apihook("inet_pton", argc = 3)]
    fn inet_pton(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[Family, pszAddrString, pAddrBuf] = argv else { unreachable!() };

        ctx.arg("Family").set_display(decode(&ADDRESS_FAMILY::TABLE, Family));

        if Family == AF_INET {
            let ipv4_str = api::read_string(emu, pszAddrString)?;
            ctx.arg("pszAddrString").set_display(&ipv4_str);
            let Ok(address) = ipv4_str.parse::<Ipv4Addr>() else { return Ok(0) };

            api::mem_write(emu, pAddrBuf, &address.octets())?;
            return Ok(1);
        }

        Ok(0)
    }

    #[apihook("htonl", argc = 1, ordinal = 8)]
    fn htonl(_emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hostlong] = argv else { unreachable!() };
        Ok((hostlong as u32).to_be())
    }

    #[apihook("__WSAFDIsSet", argc = 2, ordinal = 151)]
    fn __WSAFDIsSet(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[fd, set] = argv else { unreachable!() };
        if set == 0 {
            return Ok(false);
        }
        let ptr_size = emu.ptr_size;
        let count = emu.read_u32(set)?.min(64) as usize;
        let fds = emu.mem_read(set.wrapping_add(ptr_size as u64), count * ptr_size)?;
        Ok(fds.chunks_exact(ptr_size).any(|entry| *entry == fd.to_le_bytes()[..ptr_size]))
    }

    #[apihook("shutdown", argc = 2, ordinal = 22)]
    fn shutdown(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("recv", argc = 4, ordinal = 16)]
    fn recv(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[s, buf, blen, flags] = argv else { unreachable!() };

        let peek = flags & u64::from(winsock::MSG_PEEK) != 0;

        let Some(sock) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR.into()) };
        let data = NetworkManager::recv(emu, &sock, get_read_size(blen)?, peek)?;

        api::mem_write(emu, buf, &data)?;

        Ok(data.len() as u64)
    }

    /// When the socket has no queued data, the call fails with WSAEWOULDBLOCK, as on a non-blocking socket. The emulator
    /// does not keep the blocking mode of a socket, and a blocking call with no data would wait forever. The sender is
    /// the connected peer of the socket, else the default address of the config, else 127.0.0.1.
    #[apihook("recvfrom", argc = 6, ordinal = 17)]
    fn recvfrom(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[s, buf, blen, flags, from_, fromlen] = argv else { unreachable!() };

        let Some(sock) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR.into()) };
        if from_ != 0 {
            let (connected_host, port) = sock.borrow().get_connection_info();
            let host = Some(connected_host)
                .filter(|host| !host.is_empty())
                .or_else(|| emu.netman.get_address("default").filter(|address| !address.is_empty()))
                .unwrap_or_else(|| "127.0.0.1".to_owned());
            if write_sockaddr(emu, from_, fromlen, &host, port)? != 0 {
                return Ok(winsock::SOCKET_ERROR.into());
            }
        }

        let peek = flags & u64::from(winsock::MSG_PEEK) != 0;
        let data = NetworkManager::recv(emu, &sock, get_read_size(blen)?, peek)?;
        if data.is_empty() {
            emu.set_last_error(winsock::WSAEWOULDBLOCK)?;
            return Ok(winsock::SOCKET_ERROR.into());
        }

        api::mem_write(emu, buf, &data)?;
        Ok(data.len() as u64)
    }

    #[apihook("send", argc = 4, ordinal = 19)]
    fn send(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[s, buf, blen, _flags] = argv else { unreachable!() };

        let Some(socket) = get_socket(emu, s)? else { return Ok(winsock::SOCKET_ERROR.into()) };

        let data = if buf != 0 { emu.mem_read(buf, blen as usize)? } else { Vec::new() };
        NetworkManager::send(emu, &socket, &data);

        Ok(data.len() as u64)
    }

    #[apihook("closesocket", argc = 1, ordinal = 3)]
    fn closesocket(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[s] = argv else { unreachable!() };

        if get_socket(emu, s)?.is_none() {
            return Ok(winsock::SOCKET_ERROR);
        }
        emu.netman.close_socket(s);
        Ok(0)
    }

    #[apihook("ioctlsocket", argc = 3, ordinal = 10)]
    fn ioctlsocket(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[s, _cmd, _argp] = argv else { unreachable!() };

        Ok(if get_socket(emu, s)?.is_some() { 0 } else { winsock::SOCKET_ERROR })
    }

    /// Return one IPv4 address. A node name that is a URL with an IPv4 address gives this address.
    #[apihook("getaddrinfo", argc = 4)]
    fn getaddrinfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pNodeName, pServiceName, pHints, ppResult] = argv else { unreachable!() };

        let mut host = String::new();
        if pNodeName != 0 {
            host = api::read_string(emu, pNodeName)?;
            ctx.arg("pNodeName").set_display(&host);
        }

        let mut port = 0;
        if pServiceName != 0 {
            let service_name = api::read_string(emu, pServiceName)?;
            ctx.arg("pServiceName").set_display(&service_name);
            if let Some(number) = parse_port(&service_name)? {
                port = number;
            } else if let Some(number) = get_value(winsock::SERVICE_PORTS, service_name.as_str()) {
                port = number.into();
            } else {
                return Ok(winsock::WSATYPE_NOT_FOUND);
            }
        }

        let mut hints_ai = wstypes::addrinfo::new(emu.ptr_size);
        if pHints != 0 {
            emu.mem_cast(&mut hints_ai, pHints)?;
        }

        let ip_addr = if let Some(captures) = IP_URL.captures(&host) {
            captures[1].to_owned()
        } else if is_ip_address(&host) {
            host
        } else {
            let address = if host.is_empty() {
                emu.netman.get_address("default")
            } else {
                NetworkManager::name_lookup(emu, &host)
            };
            address.filter(|address| !address.is_empty()).unwrap_or_else(|| "127.0.0.1".to_owned())
        };

        let ip_bytes = inet_aton(&ip_addr)?;

        // Populate sockaddr_in
        let mut sockaddr_in = wstypes::sockaddr_in::new(emu.ptr_size);
        sockaddr_in.sin_family = ADDRESS_FAMILY::AF_INET as u16;
        sockaddr_in.sin_port = htons(port)?;
        sockaddr_in.sin_addr = u32::from_le_bytes(ip_bytes);
        let p_sockaddr = emu.mem_alloc(sockaddr_in.sizeof() as u64, "api.struct.sockaddr_in")?;
        api::mem_write(emu, p_sockaddr, &sockaddr_in.get_bytes())?;

        // Populate addrinfo with sockaddr_in and pHints data
        let mut addrinfo = wstypes::addrinfo::new(emu.ptr_size);
        addrinfo.ai_flags = winsock::AI_NUMERICHOST;
        addrinfo.ai_family = ADDRESS_FAMILY::AF_INET;
        addrinfo.ai_socktype = hints_ai.ai_socktype;
        addrinfo.ai_protocol = hints_ai.ai_protocol;
        addrinfo.ai_addrlen = sockaddr_in.sizeof() as u64;
        addrinfo.ai_addr = p_sockaddr;

        // Populate ppResult with addrinfo
        let pResult = emu.mem_alloc(addrinfo.sizeof() as u64, "api.struct.addrinfo")?;
        api::mem_write(emu, pResult, &addrinfo.get_bytes())?;
        api::write_ptr(emu, ppResult, pResult)?;

        Ok(0)
    }

    #[apihook("freeaddrinfo", argc = 1)]
    fn freeaddrinfo(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        emu.mem_free(argv[0])
    }

    #[apihook("getsockopt", argc = 5, ordinal = 7)]
    fn getsockopt(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_s, level, optname, optval, optlen] = argv else { unreachable!() };

        ctx.arg("level").set_display(decode(&SOCKET_OPTION_LEVEL::TABLE, level));

        let opt_len = emu.read_u32(optlen)?;
        ctx.arg("optlen").set_display(format!("{opt_len:#x}"));

        ctx.arg("optname").set_display(decode(&SOCKET_OPTION::TABLE, optname));
        if SOCKET_BUFFER_OPTIONS.contains(&optname) {
            if opt_len < 2 {
                bail!(Value, "int too big to convert");
            }
            let mut opt_val = vec![0; opt_len as usize];
            overwrite(&mut opt_val, &(winsock::SOCK_BUF_SIZE as u16).to_le_bytes());
            api::mem_write(emu, optval, &opt_val)?;
        }

        Ok(0)
    }
}
