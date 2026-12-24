//! The emulated network: sockets, WinInet objects, name lookups and HTTP requests.
use std::io::{Cursor, Read};
use std::rc::Rc;

use crate::bail;
use crate::config::{FileEntry, HttpVerb, NetworkConfig};
use crate::errors::Result;
use crate::profiler_events::{NetTrafficProtocol, NetTrafficType};
use crate::resources::read_config_file;
use crate::shared::Shared;
use crate::util::{url::Url, winpath};
use crate::windows::handles::HandleTable;
use crate::windows::objman::HandleAllocator;
use crate::windows::winemu::WindowsEmulator;
use crate::winenv::defs::enums::{INTERNET_FLAGS, SOCKET_TYPE};

/// Test if a text is an IPv4 address in a form that `inet_aton` accepts, for example `1.2.3.4`, `0x7f.1` or `10`.
pub fn is_ip_address(ip: &str) -> bool {
    inet_aton(ip).is_some()
}

/// Get the bytes of an IPv4 address in network order, or `None` if the text is not an address.
///
/// White space and any text after it can follow the address. The last part gives all bytes that the parts before it do
/// not give.
pub fn inet_aton(ip: &str) -> Option<[u8; 4]> {
    let is_space = |c: char| matches!(c, ' ' | '\t'..='\r');
    if ip.contains('\0') {
        return None;
    }
    let address = ip.split_once(is_space).map_or(ip, |(address, _)| address);
    let parts: Vec<u64> = address.split('.').map(parse_c_number).collect::<Option<_>>()?;
    let (last, first) = parts.split_last()?;
    let max = match first.len() {
        0 => 0xffff_ffff,
        1 => 0x00ff_ffff,
        2 => 0xffff,
        3 => 0xff,
        _ => return None,
    };
    if *last > max || first.iter().any(|part| *part > 0xff) {
        return None;
    }
    let mut bytes = (*last as u32).to_be_bytes();
    for (byte, part) in bytes.iter_mut().zip(first) {
        *byte = *part as u8;
    }
    Some(bytes)
}

/// Parse a number as C does: 0x starts a hex number and 0 starts an octal number.
fn parse_c_number(text: &str) -> Option<u64> {
    let hex = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let (digits, radix) = match hex {
        Some(digits) => (digits, 16),
        None if text.starts_with('0') => (text, 8),
        None => (text, 10),
    };
    if digits.is_empty() || !digits.chars().all(|c| c.is_digit(radix)) {
        return None;
    }
    u64::from_str_radix(digits, radix).ok()
}

/// A Windows network socket.
#[derive(Debug)]
pub struct Socket {
    pub fd: u64,
    pub family: u64,
    pub r#type: u64,
    pub protocol: u64,
    pub flags: u64,
    pub connected_host: String,
    pub connected_port: u64,
    pub local_port: u64,
    pub curr_packet: Cursor<Vec<u8>>,
}

impl Socket {
    pub fn new(family: u64, stype: u64, protocol: u64, flags: u64) -> Self {
        Self {
            fd: 0,
            family,
            r#type: stype,
            protocol,
            flags,
            connected_host: String::new(),
            connected_port: 0,
            local_port: 0,
            curr_packet: Cursor::default(),
        }
    }

    pub fn set_connection_info(&mut self, host: &str, port: u64) {
        self.connected_host = host.to_string();
        self.connected_port = port;
    }

    pub fn get_connection_info(&self) -> (String, u64) {
        (self.connected_host.clone(), self.connected_port)
    }

    /// Get the protocol of the socket type, for example TCP.
    pub fn get_protocol(&self) -> NetTrafficProtocol {
        const STREAM: u64 = SOCKET_TYPE::SOCK_STREAM as u64;
        const DGRAM: u64 = SOCKET_TYPE::SOCK_DGRAM as u64;
        const RAW: u64 = SOCKET_TYPE::SOCK_RAW as u64;
        match self.r#type {
            STREAM => NetTrafficProtocol::Tcp,
            DGRAM => NetTrafficProtocol::Udp,
            RAW => NetTrafficProtocol::Raw,
            _ => NetTrafficProtocol::Unknown,
        }
    }

    /// # Errors
    /// `EmuError::Value` if a response file is not readable.
    pub fn fill_recv_queue(&mut self, responses: &[FileEntry]) -> Result<()> {
        for response in responses {
            if let (FileEntry::Default(_), Some(path)) = (response, get_path(response.path())) {
                self.curr_packet = Cursor::new(read_config_file(path)?);
            }
        }
        Ok(())
    }

    /// Read received data. With `peek`, the data stays in the queue.
    pub fn get_recv_data(&mut self, size: u64, peek: bool) -> Vec<u8> {
        let position = self.curr_packet.position();
        let data = read_bytes(&mut self.curr_packet, size);
        if peek {
            self.curr_packet.set_position(position);
        }
        data
    }
}

fn read_bytes(source: &mut Cursor<Vec<u8>>, size: u64) -> Vec<u8> {
    let mut data = Vec::new();
    source.take(size).read_to_end(&mut data).expect("a read from memory does not fail");
    data
}

/// Get a path of the config that is not empty.
fn get_path(path: Option<&str>) -> Option<&str> {
    path.filter(|path| !path.is_empty())
}

/// An object of a WinInet handle.
#[derive(Clone, Debug, PartialEq)]
pub enum NetObject {
    Instance(Shared<WininetInstance>),
    Session(Shared<WininetSession>),
    Request(Shared<WininetRequest>),
}

macro_rules! impl_try_from {
    ($($variant:ident => $type:ty),+) => {$(
        impl TryFrom<NetObject> for Shared<$type> {
            type Error = ();

            fn try_from(object: NetObject) -> std::result::Result<Self, ()> {
                if let NetObject::$variant(object) = object { Ok(object) } else { Err(()) }
            }
        }
    )+};
}

impl_try_from!(Instance => WininetInstance, Session => WininetSession, Request => WininetRequest);

/// The values that a caller gives for a new WinInet session.
#[derive(Clone, Debug, Default)]
pub struct SessionParams {
    /// None if the guest gives no server name. The other names have the same rule.
    pub server: Option<String>,
    pub port: u64,
    pub user: Option<String>,
    pub password: Option<String>,
    pub service: u64,
    pub flags: u64,
    pub ctx: u64,
}

/// The values that a caller gives for a new WinInet request.
#[derive(Clone, Debug, Default)]
pub struct RequestParams {
    /// None or an empty verb gives a GET request.
    pub verb: Option<String>,
    pub objname: Option<String>,
    /// None or an empty version gives HTTP/1.1.
    pub ver: Option<String>,
    pub referrer: Option<String>,
    pub accept_types: Option<u64>,
    pub flags: u64,
    pub ctx: u64,
}

/// A WinInet request.
#[derive(Debug)]
pub struct WininetRequest {
    pub handle: u64,
    /// The verb in lower case.
    pub verb: String,
    /// The path of the object name, without the query and the fragment.
    pub path: String,
    pub session: Shared<WininetSession>,
    pub ver: String,
    pub referrer: Option<String>,
    pub accept_types: Option<u64>,
    pub flags: u64,
    pub ctx: u64,
    pub response: Option<Cursor<Vec<u8>>>,
}

impl WininetRequest {
    pub fn get_handle(&self) -> u64 {
        self.handle
    }

    pub fn get_server(&self) -> Option<String> {
        self.session.borrow().server.clone()
    }

    pub fn get_port(&self) -> u64 {
        self.session.borrow().port
    }

    pub fn get_instance(&self) -> Shared<WininetInstance> {
        self.session.borrow().instance.clone()
    }

    pub fn is_secure(&self) -> bool {
        // WINHTTP_FLAG_SECURE has the same value, so this test is also correct for WinHTTP requests.
        self.has_flag(INTERNET_FLAGS::INTERNET_FLAG_SECURE)
    }

    fn has_flag(&self, flag: u32) -> bool {
        self.flags & u64::from(flag) != 0
    }

    /// Get the request line and the headers. `headers` are the header lines of the caller.
    pub fn format_http_request(&self, headers: Option<&str>) -> String {
        let mut request = format!("{} {} {}\n", self.verb.to_uppercase(), self.path, self.ver.to_uppercase());
        request.push_str(headers.unwrap_or_default());
        request.push_str(&format!("Host: {}\n", self.get_server().as_deref().unwrap_or("0")));
        if let Some(user_agent) =
            self.get_instance().borrow().user_agent.as_deref().filter(|ua| !ua.is_empty())
        {
            request.push_str(&format!("User-Agent: {user_agent}\n"));
        }
        let keep = self.has_flag(INTERNET_FLAGS::INTERNET_FLAG_KEEP_CONNECTION);
        request.push_str(if keep { "Connection: Keep-Alive\n" } else { "Connection: Close\n" });
        if self.has_flag(INTERNET_FLAGS::INTERNET_FLAG_DONT_CACHE) {
            request.push_str("Cache-Control: no-cache\n");
        }
        request
    }

    /// Get the status line and the header lines of the response.
    pub fn get_response_headers(&mut self) -> Result<Vec<String>> {
        let size = self.get_response()?.get_ref().len();
        Ok(vec!["HTTP/1.1 200 OK".to_string(), format!("Content-Length: {size}")])
    }

    /// Get the size of the response data that the guest did not read.
    pub fn get_response_size(&mut self) -> Result<u64> {
        let response = self.get_response()?;
        Ok(response.get_ref().len() as u64 - response.position())
    }

    /// Read up to `size` bytes of the response.
    pub fn read_response(&mut self, size: u64) -> Result<Vec<u8>> {
        Ok(read_bytes(self.get_response()?, size))
    }

    /// Get the response data from the HTTP config.
    ///
    /// A `by_ext` entry for the verb that matches the URL extension gives the data, else the `default` entry. With no
    /// entry, the response has no data.
    ///
    /// # Errors
    /// `EmuError::Network` if the config has no HTTP responses, and `EmuError::Value` if a response file is not
    /// readable.
    pub fn get_response(&mut self) -> Result<&mut Cursor<Vec<u8>>> {
        let response = match self.response.take() {
            Some(response) => response,
            None => Cursor::new(self.load_response()?),
        };
        Ok(self.response.insert(response))
    }

    fn load_response(&self) -> Result<Vec<u8>> {
        let config = self.get_instance().borrow().config.clone();
        if config.http.responses.is_empty() {
            bail!(Network, "No HTTP responses supplied");
        }

        let url_ext = winpath::split_extension(&self.path).1.to_lowercase();
        let mut data = None;
        let mut default_path = None;
        for response in &config.http.responses {
            if response.verb.map_or("", HttpVerb::as_str).to_lowercase() != self.verb
                || response.files.is_empty()
            {
                continue;
            }
            for file in &response.files {
                match file {
                    FileEntry::ByExt(entry)
                        if entry.ext.to_lowercase().trim_matches('.') == url_ext.trim_matches('.') =>
                    {
                        if let Some(path) = get_path(entry.path.as_deref()) {
                            data = Some(read_config_file(path)?);
                        }
                    }
                    FileEntry::Default(entry) => default_path = get_path(entry.path.as_deref()),
                    _ => {}
                }
            }
            if let (None, Some(path)) = (&data, default_path) {
                data = Some(read_config_file(path)?);
            }
        }
        Ok(data.unwrap_or_default())
    }
}

/// A WinInet session: the connection to one server.
#[derive(Debug)]
pub struct WininetSession {
    pub handle: u64,
    /// The handles of the requests.
    pub children: Vec<u64>,
    pub server: Option<String>,
    pub port: u64,
    pub user: Option<String>,
    pub password: Option<String>,
    pub service: u64,
    pub flags: u64,
    pub ctx: u64,
    pub instance: Shared<WininetInstance>,
}

impl WininetSession {
    pub fn get_handle(&self) -> u64 {
        self.handle
    }
}

/// A WinInet instance, which InternetOpen makes.
#[derive(Debug)]
pub struct WininetInstance {
    pub handle: u64,
    /// The handles of the sessions.
    pub children: Vec<u64>,
    pub config: Rc<NetworkConfig>,
    pub user_agent: Option<String>,
    pub access: u64,
    pub proxy: Option<String>,
    pub bypass: Option<String>,
    pub flags: u64,
}

impl WininetInstance {
    pub fn get_handle(&self) -> u64 {
        self.handle
    }
}

/// The sockets and WinInet objects.
///
/// Sockets and WinInet objects are not kernel objects, so their handles are in tables of the manager and not in the
/// process handle table. Each WinInet level (instance, session and request) has its own handle. The functions that take
/// the emulator record their events in the report.
#[derive(Debug)]
pub struct NetworkManager {
    pub sockets: HandleTable<Shared<Socket>>,
    pub wininets: HandleTable<NetObject>,
    pub config: Rc<NetworkConfig>,
}

impl NetworkManager {
    pub fn new(allocator: &HandleAllocator, config: Rc<NetworkConfig>) -> Self {
        Self {
            sockets: HandleTable::new(allocator.clone()),
            wininets: HandleTable::new(allocator.clone()),
            config,
        }
    }

    /// # Errors
    /// `EmuError::Value` if the file of the winsock response is not readable.
    pub fn new_socket(
        &mut self,
        family: u64,
        stype: u64,
        protocol: u64,
        flags: u64,
    ) -> Result<Shared<Socket>> {
        let mut socket = Socket::new(family, stype, protocol, flags);
        socket.fill_recv_queue(&self.config.winsock.responses)?;
        let socket = Shared::new(socket);
        socket.borrow_mut().fd = self.sockets.new_handle(socket.clone());
        Ok(socket)
    }

    /// Get the IP address of a domain name, or None when the config has no address, and record the lookup.
    pub fn name_lookup(emu: &mut WindowsEmulator, domain: &str) -> Option<String> {
        let ip = emu.netman.get_address(domain);
        emu.record_dns_event(domain, ip.as_deref().unwrap_or_default());
        ip
    }

    /// Get the IP address of a domain name, or the default address of the config.
    pub fn get_address(&self, domain: &str) -> Option<String> {
        let names = &self.config.dns.names;
        names.get(&domain.to_lowercase()).or_else(|| names.get("default")).cloned()
    }

    /// Get the data of the configured TXT record of a domain, or of the default record.
    ///
    /// # Errors
    /// `EmuError::Value` if the file of the record is not readable.
    pub fn get_dns_txt(&self, domain: &str) -> Result<Option<Vec<u8>>> {
        let find =
            |name: &str| self.config.dns.txt.iter().find(|txt| txt.name.as_deref().unwrap_or("") == name);
        let txt = find(domain).or_else(|| find("default"));
        txt.and_then(|txt| get_path(txt.path.as_deref())).map(read_config_file).transpose()
    }

    pub fn new_wininet_inst(
        &mut self,
        user_agent: Option<String>,
        access: u64,
        proxy: Option<String>,
        bypass: Option<String>,
        flags: u64,
    ) -> Shared<WininetInstance> {
        let config = self.config.clone();
        let children = Vec::new();
        let instance =
            WininetInstance { handle: 0, children, config, user_agent, access, proxy, bypass, flags };
        let instance = Shared::new(instance);
        instance.borrow_mut().handle = self.wininets.new_handle(NetObject::Instance(instance.clone()));
        instance
    }

    /// Open a session of an instance.
    pub fn new_session(
        &mut self,
        instance: &Shared<WininetInstance>,
        params: SessionParams,
    ) -> Shared<WininetSession> {
        let SessionParams { server, port, user, password, service, flags, ctx } = params;
        let session = Shared::new(WininetSession {
            handle: 0,
            children: Vec::new(),
            server,
            port,
            user,
            password,
            service,
            flags,
            ctx,
            instance: instance.clone(),
        });
        let handle = self.wininets.new_handle(NetObject::Session(session.clone()));
        session.borrow_mut().handle = handle;
        instance.borrow_mut().children.push(handle);
        session
    }

    /// Open a request of a session.
    pub fn new_request(
        &mut self,
        session: &Shared<WininetSession>,
        params: RequestParams,
    ) -> Shared<WininetRequest> {
        let RequestParams { verb, objname, ver, referrer, accept_types, flags, ctx } = params;
        let request = Shared::new(WininetRequest {
            handle: 0,
            verb: verb.filter(|verb| !verb.is_empty()).map_or("get".to_string(), |verb| verb.to_lowercase()),
            path: Url::parse(objname.as_deref().unwrap_or_default()).path.to_owned(),
            session: session.clone(),
            ver: ver.filter(|ver| !ver.is_empty()).unwrap_or_else(|| "HTTP/1.1".to_string()),
            referrer,
            accept_types,
            flags,
            ctx,
            response: None,
        });
        let handle = self.wininets.new_handle(NetObject::Request(request.clone()));
        request.borrow_mut().handle = handle;
        session.borrow_mut().children.push(handle);
        request
    }

    /// Get the WinInet object of an open handle, or None if the object has another type.
    ///
    /// `T` is `Shared<WininetInstance>`, `Shared<WininetSession>`, `Shared<WininetRequest>`, or `NetObject` for each
    /// type.
    pub fn get_wininet<T: TryFrom<NetObject>>(&self, handle: u64) -> Option<T> {
        self.wininets.get_as(handle)
    }

    /// Close a WinInet handle and the open handles of the objects under it.
    ///
    /// Returns false if the handle is not an open WinInet handle.
    pub fn close_wininet_object(&mut self, handle: u64) -> bool {
        let children = match self.wininets.get(handle) {
            Some(NetObject::Instance(instance)) => instance.borrow().children.clone(),
            Some(NetObject::Session(session)) => session.borrow().children.clone(),
            Some(NetObject::Request(_)) => Vec::new(),
            None => return false,
        };
        for child in children {
            self.close_wininet_object(child);
        }
        self.wininets.close(handle).is_some()
    }

    /// Get the socket of an open socket handle.
    pub fn get_socket(&self, fd: u64) -> Option<Shared<Socket>> {
        self.sockets.get(fd)
    }

    pub fn record_traffic(
        emu: &mut WindowsEmulator,
        socket: &Shared<Socket>,
        typ: NetTrafficType,
        method: &str,
        data: &[u8],
    ) {
        let (host, port) = socket.borrow().get_connection_info();
        let protocol = socket.borrow().get_protocol();
        emu.record_network_event(&host, port, Some(typ), protocol, data, method);
    }

    /// Connect a socket to a remote address.
    pub fn connect(emu: &mut WindowsEmulator, socket: &Shared<Socket>, host: &str, port: u64) {
        socket.borrow_mut().set_connection_info(host, port);
        Self::record_traffic(emu, socket, NetTrafficType::Connect, "winsock.connect", b"");
    }

    /// Bind a socket to a local address.
    ///
    /// The event has the local address in place of the peer.
    pub fn bind(emu: &mut WindowsEmulator, socket: &Shared<Socket>, host: &str, port: u64) {
        socket.borrow_mut().local_port = port;
        let protocol = socket.borrow().get_protocol();
        emu.record_network_event(host, port, Some(NetTrafficType::Bind), protocol, b"", "winsock.bind");
    }

    /// Accept a connection on a listening socket, and return the new socket.
    ///
    /// The peer has the default address of the config, or 127.0.0.1, and the local port of the listening socket.
    pub fn accept(emu: &mut WindowsEmulator, socket: &Shared<Socket>) -> Result<Shared<Socket>> {
        let (family, stype, protocol, port) = {
            let socket = socket.borrow();
            (socket.family, socket.r#type, socket.protocol, socket.local_port)
        };
        let new_socket = emu.netman.new_socket(family, stype, protocol, 0)?;
        let address = emu.netman.get_address("default").filter(|address| !address.is_empty());
        new_socket.borrow_mut().set_connection_info(address.as_deref().unwrap_or("127.0.0.1"), port);
        Self::record_traffic(emu, &new_socket, NetTrafficType::Accept, "winsock.accept", b"");
        Ok(new_socket)
    }

    /// Get the next data that a socket receives.
    ///
    /// Records an event only for data that is not empty.
    pub fn recv(
        emu: &mut WindowsEmulator,
        socket: &Shared<Socket>,
        size: u64,
        peek: bool,
    ) -> Result<Vec<u8>> {
        let data = socket.borrow_mut().get_recv_data(size, peek);
        if !data.is_empty() {
            Self::record_traffic(emu, socket, NetTrafficType::DataIn, "winsock.recv", &data);
        }
        Ok(data)
    }

    /// Send data on a socket.
    pub fn send(emu: &mut WindowsEmulator, socket: &Shared<Socket>, data: &[u8]) {
        Self::record_traffic(emu, socket, NetTrafficType::DataOut, "winsock.send", data);
    }

    pub fn record_http_request(
        emu: &mut WindowsEmulator,
        server: &str,
        port: u64,
        headers: &str,
        body: &[u8],
        secure: bool,
    ) {
        emu.record_http_event(server, port, headers, body, secure);
    }

    /// Send an HTTP request. A server name gets a name lookup first.
    ///
    /// # Errors
    /// `EmuError::Value` if the session has no server name.
    pub fn send_request(
        emu: &mut WindowsEmulator,
        request: &Shared<WininetRequest>,
        headers: Option<&str>,
        body: &[u8],
    ) -> Result<()> {
        let Some(server) = request.borrow().get_server() else {
            bail!(Value, "'int' object has no attribute 'lower'");
        };
        if !is_ip_address(&server) {
            Self::name_lookup(emu, &server);
        }
        let (text, port, secure) = {
            let request = request.borrow();
            (request.format_http_request(headers), request.get_port(), request.is_secure())
        };
        Self::record_http_request(emu, &server, port, &text, body, secure);
        Ok(())
    }

    /// Open a session and a GET request for a URL, and return the request.
    ///
    /// # Errors
    /// `EmuError::Value` if the URL is not valid.
    #[allow(clippy::too_many_arguments)]
    pub fn open_url(
        emu: &mut WindowsEmulator,
        instance: &Shared<WininetInstance>,
        url: &str,
        server: &str,
        port: u64,
        headers: &str,
        flags: u64,
        ctx: u64,
        secure: bool,
    ) -> Result<Shared<WininetRequest>> {
        Self::record_http_request(emu, server, port, headers, b"", secure);
        let server = Some(server.to_string());
        let session = emu
            .netman
            .new_session(instance, SessionParams { server, port, flags, ctx, ..Default::default() });
        let (verb, objname) = (Some("GET".to_string()), Some(url.to_string()));
        Ok(emu
            .netman
            .new_request(&session, RequestParams { verb, objname, flags, ctx, ..Default::default() }))
    }

    /// Close a socket handle. Returns false if the socket handle is not open.
    pub fn close_socket(&mut self, fd: u64) -> bool {
        self.sockets.close(fd).is_some()
    }
}
