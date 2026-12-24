//! The API handlers of wininet.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    shared::Shared,
    util::url::Url,
    windows::{
        netman::{
            NetworkManager, RequestParams, SessionParams, WininetInstance, WininetRequest, WininetSession,
        },
        winemu::WindowsEmulator,
    },
    winenv::{
        api::api::{self, ApiContext},
        arch,
        defs::{
            enums::{HTTP_QUERY, INTERNET_FLAGS, INTERNET_OPTION},
            lookup::decode,
            windows::windows as windefs,
            wininet as inetdefs,
        },
    },
};

const ERROR_INTERNET_INVALID_URL: u32 = 12005;
const ERROR_INTERNET_UNRECOGNIZED_SCHEME: u32 = 12006;

/// Set the last error and return FALSE.
fn fail(emu: &mut WindowsEmulator, code: u32) -> Result<bool> {
    emu.set_last_error(code)?;
    Ok(false)
}

/// Read a string argument, and show it as the display of the argument `name`. A NULL pointer gives `None`.
pub(crate) fn read_string_arg(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    name: &str,
    char_width: usize,
    address: u64,
) -> Result<Option<String>> {
    if address == 0 {
        return Ok(None);
    }
    let string = emu.read_mem_string(address, char_width, 0)?;
    ctx.arg(name).set_display(&string);
    Ok(Some(string))
}

/// Get the WinInet object of a handle. If the handle does not refer to such an object, set the last error to
/// ERROR_INVALID_HANDLE.
pub(crate) fn get_wininet<T: TryFrom<crate::windows::netman::NetObject>>(
    emu: &mut WindowsEmulator,
    handle: u64,
) -> Result<Option<T>> {
    let object = emu.netman.get_wininet(handle);
    if object.is_none() {
        emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
    }
    Ok(object)
}

/// Split the URL at `address` into the URL_COMPONENTS at `components`.
///
/// WinHTTP accepts only HTTP and HTTPS, and has its own scheme numbers. WinINet adds the extra info to the path if the
/// caller does not ask for the extra info.
pub(crate) fn crack_url(
    emu: &mut WindowsEmulator,
    url: &str,
    address: u64,
    components: u64,
    char_width: usize,
    is_winhttp: bool,
) -> Result<bool> {
    let mut url_comp = inetdefs::URL_COMPONENTS::new(emu.ptr_size);
    emu.mem_cast(&mut url_comp, components)?;

    let parts = Url::parse(url);
    let scheme = match parts.scheme.to_ascii_lowercase().as_str() {
        "http" if is_winhttp => inetdefs::WINHTTP_SCHEME_HTTP,
        "https" if is_winhttp => inetdefs::WINHTTP_SCHEME_HTTPS,
        "" => return fail(emu, ERROR_INTERNET_UNRECOGNIZED_SCHEME),
        _ if is_winhttp => return fail(emu, ERROR_INTERNET_UNRECOGNIZED_SCHEME),
        "ftp" => inetdefs::INTERNET_SCHEME_FTP,
        "gopher" => inetdefs::INTERNET_SCHEME_GOPHER,
        "http" => inetdefs::INTERNET_SCHEME_HTTP,
        "https" => inetdefs::INTERNET_SCHEME_HTTPS,
        "file" => inetdefs::INTERNET_SCHEME_FILE,
        "news" => inetdefs::INTERNET_SCHEME_NEWS,
        "mailto" => inetdefs::INTERNET_SCHEME_MAILTO,
        "javascript" => inetdefs::INTERNET_SCHEME_JAVASCRIPT,
        "vbscript" => inetdefs::INTERNET_SCHEME_VBSCRIPT,
        "res" => inetdefs::INTERNET_SCHEME_RES,
        _ => inetdefs::INTERNET_SCHEME_UNKNOWN,
    };
    if !parts.port.is_empty() && parts.get_port().is_none() {
        return fail(emu, ERROR_INTERNET_INVALID_URL);
    }
    url_comp.nScheme = scheme;
    url_comp.nPort = parts.get_port().or(parts.get_default_port()).unwrap_or(0);
    let get_offset = |part: &str| part.as_ptr() as usize - url.as_ptr() as usize;
    let mut path = parts.path;
    if !is_winhttp && url_comp.dwExtraInfoLength == 0 {
        path = &url[get_offset(path)..get_offset(parts.extra_info) + parts.extra_info.len()];
    }
    let fields = [
        (Some(parts.scheme), &mut url_comp.lpszScheme, &mut url_comp.dwSchemeLength),
        (Some(parts.host), &mut url_comp.lpszHostName, &mut url_comp.dwHostNameLength),
        (parts.user, &mut url_comp.lpszUserName, &mut url_comp.dwUserNameLength),
        (parts.password, &mut url_comp.lpszPassword, &mut url_comp.dwPasswordLength),
        (Some(path), &mut url_comp.lpszUrlPath, &mut url_comp.dwUrlPathLength),
        (Some(parts.extra_info), &mut url_comp.lpszExtraInfo, &mut url_comp.dwExtraInfoLength),
    ];
    let mut is_too_small = false;
    for (text, buffer, length) in fields {
        if *length == 0 {
            continue;
        }
        let count = text.unwrap_or_default().chars().count() as u32;
        if *buffer != 0 {
            if *length <= count {
                *length = count + 1;
                is_too_small = true;
                break;
            }
            emu.write_mem_string(text.unwrap_or_default(), *buffer, char_width)?;
        } else if let Some(text) = text {
            let offset = url[..get_offset(text)].chars().count() * char_width;
            *buffer = address.wrapping_add(offset as u64);
        }
        *length = count;
    }

    api::write_cast(emu, components, &url_comp)?;
    if is_too_small {
        return fail(emu, windefs::ERROR_INSUFFICIENT_BUFFER);
    }
    Ok(true)
}

/// Read the next data of the response of a request into guest memory.
pub(crate) fn read_response(
    emu: &mut WindowsEmulator,
    request: &Shared<WininetRequest>,
    buffer: u64,
    size: u64,
    bytes_read: u64,
) -> Result<()> {
    let data = request.borrow_mut().read_response(u64::from(size as u32))?;

    if buffer != 0 {
        emu.mem_write(buffer, &data)?;
    }

    if bytes_read != 0 {
        api::write_dword(emu, bytes_read, data.len() as u32)?;
    }
    Ok(())
}

/// Write the text of a response header, or its number, for HttpQueryInfo and WinHttpQueryHeaders.
pub(crate) fn write_header_text(
    emu: &mut WindowsEmulator,
    text: &str,
    is_number: bool,
    char_width: usize,
    buffer: u64,
    buffer_length: u64,
) -> Result<bool> {
    let (out, out_len) = if is_number {
        let number = Some(text).filter(|text| text.bytes().all(|c| c.is_ascii_digit()));
        let Some(number) = number.and_then(|text| text.parse::<u32>().ok()) else {
            emu.set_last_error(inetdefs::ERROR_HTTP_INVALID_QUERY_REQUEST)?;
            return Ok(false);
        };
        (number.to_le_bytes().to_vec(), 4)
    } else {
        let out = api::encode_string(&format!("{text}\0"), char_width)?;
        let out_len = out.len() - char_width;
        (out, out_len)
    };
    if buffer == 0 || (emu.read_u32(buffer_length)? as usize) < out.len() {
        api::write_dword(emu, buffer_length, out.len() as u32)?;
        emu.set_last_error(windefs::ERROR_INSUFFICIENT_BUFFER)?;
        return Ok(false);
    }
    emu.mem_write(buffer, &out)?;
    api::write_dword(emu, buffer_length, out_len as u32)?;
    Ok(true)
}

/// Get the text of a header query, or `None` with the last error if the handle or the header is not valid.
pub(crate) fn get_header_text(
    emu: &mut WindowsEmulator,
    request: u64,
    header_id: u64,
) -> Result<Option<String>> {
    let Some(request) = get_wininet::<Shared<WininetRequest>>(emu, request)? else { return Ok(None) };
    let headers = request.borrow_mut().get_response_headers()?;
    let text = inetdefs::get_header_text(header_id, &headers);
    if text.is_none() {
        emu.set_last_error(inetdefs::ERROR_HTTP_HEADER_NOT_FOUND)?;
    }
    Ok(text)
}

pub struct Wininet;

#[api_handler("wininet")]
impl Wininet {
    #[apihook("InternetOpen", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn InternetOpen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpszAgent, dwAccessType, lpszProxy, lpszProxyBypass, dwFlags] = argv else { unreachable!() };

        let cw = ctx.get_char_width();
        let agent = read_string_arg(emu, ctx, "lpszAgent", cw, lpszAgent)?;
        let proxy = read_string_arg(emu, ctx, "lpszProxy", cw, lpszProxy)?;
        let bypass = read_string_arg(emu, ctx, "lpszProxyBypass", cw, lpszProxyBypass)?;

        let conn = emu.netman.new_wininet_inst(agent, dwAccessType, proxy, bypass, dwFlags);
        let hnd = conn.borrow().get_handle();
        Ok(hnd)
    }

    #[apihook("InternetConnect", argc = 8, conv = arch::CALL_CONV_STDCALL)]
    fn InternetConnect(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            hInternet,
            lpszServerName,
            nServerPort,
            lpszUserName,
            lpszPassword,
            dwService,
            dwFlags,
            dwContext,
        ] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        let Some(server) = read_string_arg(emu, ctx, "lpszServerName", cw, lpszServerName)? else {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };
        let user = read_string_arg(emu, ctx, "lpszUserName", cw, lpszUserName)?;
        let password = read_string_arg(emu, ctx, "lpszPassword", cw, lpszPassword)?;

        let Some(wini) = get_wininet::<Shared<WininetInstance>>(emu, hInternet)? else { return Ok(0) };
        let params = SessionParams {
            server,
            port: nServerPort & 0xFFFF,
            user,
            password,
            service: dwService,
            flags: dwFlags,
            ctx: dwContext,
        };
        let sess = emu.netman.new_session(&wini, params);
        let hdl = sess.borrow().get_handle();
        Ok(hdl)
    }

    #[apihook("HttpOpenRequest", argc = 8, conv = arch::CALL_CONV_STDCALL)]
    fn HttpOpenRequest(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[
            hConnect,
            lpszVerb,
            lpszObjectName,
            lpszVersion,
            lpszReferrer,
            lplpszAcceptTypes,
            dwFlags,
            dwContext,
        ] = argv
        else {
            unreachable!()
        };

        let cw = ctx.get_char_width();
        let verb = read_string_arg(emu, ctx, "lpszVerb", cw, lpszVerb)?;
        let objname = read_string_arg(emu, ctx, "lpszObjectName", cw, lpszObjectName)?;
        let ver = read_string_arg(emu, ctx, "lpszVersion", cw, lpszVersion)?;
        let referrer = read_string_arg(emu, ctx, "lpszReferrer", cw, lpszReferrer)?;

        ctx.arg("dwFlags").set_display(decode(&INTERNET_FLAGS::TABLE, dwFlags));

        let Some(sess) = get_wininet::<Shared<WininetSession>>(emu, hConnect)? else { return Ok(0) };
        let params = RequestParams {
            verb,
            objname,
            ver,
            referrer,
            accept_types: Some(lplpszAcceptTypes),
            flags: dwFlags,
            ctx: dwContext,
        };
        let req = emu.netman.new_request(&sess, params);
        let hdl = req.borrow().get_handle();
        Ok(hdl)
    }

    #[apihook("InternetCrackUrl", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn InternetCrackUrl(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpszUrl, _dwUrlLength, _dwFlags, lpUrlComponents] = argv else { unreachable!() };

        let cw = ctx.get_char_width();
        if lpUrlComponents == 0 {
            return Ok(false);
        }
        let Some(url) = read_string_arg(emu, ctx, "lpszUrl", cw, lpszUrl)? else { return Ok(false) };
        crack_url(emu, &url, lpszUrl, lpUrlComponents, cw, false)
    }

    #[apihook("InternetSetOption", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn InternetSetOption(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("InternetGetConnectedState", argc = 2, conv = arch::CALL_CONV_STDCALL)]
    fn InternetGetConnectedState(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[lpdwFlags, _dwReserved] = argv else { unreachable!() };

        if lpdwFlags != 0 {
            api::write_dword(emu, lpdwFlags, inetdefs::INTERNET_CONNECTION_LAN)?;
            ctx.arg("lpdwFlags").set_display("INTERNET_CONNECTION_LAN");
        }

        Ok(true)
    }

    #[apihook("HttpSendRequest", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn HttpSendRequest(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hRequest, lpszHeaders, _dwHeadersLength, lpOptional, dwOptionalLength] = argv else {
            unreachable!()
        };

        let headers = read_string_arg(emu, ctx, "lpszHeaders", ctx.get_char_width(), lpszHeaders)?;

        let body = if lpOptional != 0 {
            emu.mem_read(lpOptional, dwOptionalLength as u32 as usize)?
        } else {
            Vec::new()
        };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hRequest)? else { return Ok(false) };
        NetworkManager::send_request(emu, &req, headers.as_deref(), &body);
        Ok(true)
    }

    #[apihook("InternetErrorDlg", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn InternetErrorDlg(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("InternetQueryOption", argc = 4)]
    fn InternetQueryOption(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hInternet, dwOption, lpBuffer, _lpdwBufferLength] = argv else { unreachable!() };
        ctx.arg("dwOption").set_display(decode(&INTERNET_OPTION::TABLE, dwOption));

        if dwOption == u64::from(INTERNET_OPTION::INTERNET_OPTION_SECURITY_FLAGS) && lpBuffer != 0 {
            api::write_dword(emu, lpBuffer, inetdefs::SECURITY_FLAG_SECURE)?;
            return Ok(true);
        }

        Ok(false)
    }

    #[apihook("InternetReadFile", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn InternetReadFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hFile, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead] = argv else { unreachable!() };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hFile)? else { return Ok(false) };
        read_response(emu, &req, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead)?;
        Ok(true)
    }

    #[apihook("HttpQueryInfo", argc = 5)]
    fn HttpQueryInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hRequest, dwInfoLevel, lpBuffer, lpdwBufferLength, _lpdwIndex] = argv else { unreachable!() };

        let header_id = dwInfoLevel & u64::from(inetdefs::HTTP_QUERY_HEADER_MASK);
        let as_number = dwInfoLevel & u64::from(inetdefs::HTTP_QUERY_FLAG_NUMBER) != 0;
        let mut info_str = decode(&HTTP_QUERY::TABLE, header_id);
        if as_number {
            info_str.push_str("|HTTP_QUERY_FLAG_NUMBER");
        }
        ctx.arg("dwInfoLevel").set_display(info_str);

        let text = if header_id == u64::from(HTTP_QUERY::HTTP_QUERY_STATUS_CODE) {
            inetdefs::HTTP_STATUS_OK.to_owned()
        } else {
            let Some(text) = get_header_text(emu, hRequest, header_id)? else { return Ok(false) };
            text
        };
        write_header_text(emu, &text, as_number, ctx.get_char_width(), lpBuffer, lpdwBufferLength)
    }

    #[apihook("InternetQueryDataAvailable", argc = 4)]
    fn InternetQueryDataAvailable(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        let &[hFile, lpdwNumberOfBytesAvailable, _dwFlags, _dwContext] = argv else { unreachable!() };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hFile)? else { return Ok(false) };
        let avail = req.borrow_mut().get_response_size()?;

        if lpdwNumberOfBytesAvailable == 0 {
            return Ok(false);
        }
        api::write_dword(emu, lpdwNumberOfBytesAvailable, avail as u32)?;
        Ok(true)
    }

    #[apihook("InternetCloseHandle", argc = 1)]
    fn InternetCloseHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hInternet] = argv else { unreachable!() };
        if !emu.netman.close_wininet_object(hInternet) {
            emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
            return Ok(false);
        }
        Ok(true)
    }

    #[apihook("InternetOpenUrl", argc = 6)]
    fn InternetOpenUrl(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hInternet, lpszUrl, lpszHeaders, _dwHeadersLength, dwFlags, dwContext] = argv else {
            unreachable!()
        };
        let cw = ctx.get_char_width();
        let Some(url) = read_string_arg(emu, ctx, "lpszUrl", cw, lpszUrl)? else { return Ok(0) };
        let headers = read_string_arg(emu, ctx, "lpszHeaders", cw, lpszHeaders)?.unwrap_or_default();

        ctx.arg("dwFlags").set_display(decode(&INTERNET_FLAGS::TABLE, dwFlags));

        let Some(wini) = get_wininet::<Shared<WininetInstance>>(emu, hInternet)? else { return Ok(0) };
        let parts = Url::parse(&url);
        let is_supported =
            ["http", "https", "ftp"].iter().any(|scheme| parts.scheme.eq_ignore_ascii_case(scheme));
        // INTERNET_INVALID_PORT_NUMBER, which is 0, stands for the default port.
        let port = parts.get_port().filter(|port| *port != 0).or(parts.get_default_port());
        let Some(port) = port.filter(|_| is_supported && !parts.host.is_empty()) else {
            emu.set_last_error(ERROR_INTERNET_UNRECOGNIZED_SCHEME)?;
            return Ok(0);
        };
        let (server, port) = (parts.host, port.into());
        let secure = parts.scheme.eq_ignore_ascii_case("https");
        let req =
            NetworkManager::open_url(emu, &wini, &url, server, port, &headers, dwFlags, dwContext, secure);
        let hdl = req.borrow().get_handle();
        Ok(hdl)
    }
}
