//! The API handlers of winhttp.dll.
use speakeasy_macros::api_handler;

use super::wininet::{
    crack_url, get_header_text, get_wininet, read_response, read_string_arg, write_header_text,
};
use crate::{
    errors::Result,
    shared::Shared,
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
            enums::{WINHTTP_ADDREQ_FLAG, WINHTTP_OPEN_REQUEST_FLAGS, WINHTTP_QUERY},
            lookup::decode,
            windows::windows as windefs,
            wininet as inetdefs,
        },
    },
};

/// Write a pointer-sized number and `count` NULL pointers after it.
fn write_ptr_and_zeros(emu: &mut WindowsEmulator, address: u64, value: u32, count: usize) -> Result<()> {
    let mut data = vec![0; emu.ptr_size * (count + 1)];
    data[..4].copy_from_slice(&value.to_le_bytes());
    api::mem_write(emu, address, &data)
}

/// Read an array of pointers to wide strings that ends with a NULL pointer.
fn read_string_array(emu: &mut WindowsEmulator, mut address: u64) -> Result<Vec<String>> {
    let mut strings = Vec::new();
    loop {
        let string = emu.read_ptr(address)?;
        if string == 0 {
            return Ok(strings);
        }
        strings.push(api::read_wide_string(emu, string)?);
        address = address.wrapping_add(emu.ptr_size as u64);
    }
}

pub struct WinHttp;

#[api_handler("winhttp")]
impl WinHttp {
    #[apihook("WinHttpOpen", argc = 5, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpOpen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[pszAgentW, dwAccessType, pszProxyW, pszProxyBypassW, dwFlags] = argv else { unreachable!() };

        let agent = read_string_arg(emu, ctx, "pszAgentW", 2, pszAgentW)?;
        let proxy = read_string_arg(emu, ctx, "pszProxyW", 2, pszProxyW)?;
        let bypass = read_string_arg(emu, ctx, "pszProxyBypassW", 2, pszProxyBypassW)?;

        let conn = emu.netman.new_wininet_inst(agent, dwAccessType, proxy, bypass, dwFlags);
        let hnd = conn.borrow().get_handle();
        Ok(hnd)
    }

    #[apihook("WinHttpConnect", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpConnect(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hSession, pswzServerName, nServerPort, _dwReserved] = argv else { unreachable!() };

        let Some(server) = read_string_arg(emu, ctx, "pswzServerName", 2, pswzServerName)? else {
            emu.set_last_error(windefs::ERROR_INVALID_PARAMETER)?;
            return Ok(0);
        };

        let Some(wini) = get_wininet::<Shared<WininetInstance>>(emu, hSession)? else { return Ok(0) };
        let params = SessionParams { server, port: nServerPort & 0xFFFF, ..Default::default() };
        let sess = emu.netman.new_session(&wini, params);
        let hdl = sess.borrow().get_handle();
        Ok(hdl)
    }

    #[apihook("WinHttpOpenRequest", argc = 7, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpOpenRequest(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hConnect, pwszVerb, pwszObjectName, pwszVersion, pwszReferrer, ppwszAcceptTypes, dwFlags] =
            argv
        else {
            unreachable!()
        };

        let verb = read_string_arg(emu, ctx, "pwszVerb", 2, pwszVerb)?;
        let objname = read_string_arg(emu, ctx, "pwszObjectName", 2, pwszObjectName)?;
        let ver = read_string_arg(emu, ctx, "pwszVersion", 2, pwszVersion)?;
        let referrer = read_string_arg(emu, ctx, "pwszReferrer", 2, pwszReferrer)?;
        if ppwszAcceptTypes != 0 {
            let accept_types = read_string_array(emu, ppwszAcceptTypes)?;
            ctx.arg("ppwszAcceptTypes").set_display(accept_types.join(", "));
        }

        ctx.arg("dwFlags").set_display(decode(&WINHTTP_OPEN_REQUEST_FLAGS::TABLE, dwFlags));

        let Some(sess) = get_wininet::<Shared<WininetSession>>(emu, hConnect)? else { return Ok(0) };
        let params = RequestParams {
            verb,
            objname,
            ver,
            referrer,
            accept_types: Some(ppwszAcceptTypes),
            flags: dwFlags,
            ctx: 0,
        };
        let req = emu.netman.new_request(&sess, params);
        let hdl = req.borrow().get_handle();
        Ok(hdl)
    }

    #[apihook("WinHttpGetIEProxyConfigForCurrentUser", argc = 1, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpGetIEProxyConfigForCurrentUser(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        let &[pProxyConfig] = argv else { unreachable!() };

        if pProxyConfig != 0 {
            write_ptr_and_zeros(emu, pProxyConfig, 1, 3)?;
        }

        Ok(true)
    }

    #[apihook("WinHttpGetProxyForUrl", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpGetProxyForUrl(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hSession, lpcwszUrl, _pAutoProxyOptions, pProxyInfo] = argv else { unreachable!() };

        read_string_arg(emu, ctx, "lpcwszUrl", 2, lpcwszUrl)?;

        if pProxyInfo != 0 {
            write_ptr_and_zeros(emu, pProxyInfo, inetdefs::WINHTTP_ACCESS_TYPE_NO_PROXY, 2)?;
        }

        Ok(true)
    }

    #[apihook("WinHttpSetOption", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpSetOption(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("WinHttpSendRequest", argc = 7, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpSendRequest(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[
            hRequest,
            lpszHeaders,
            _dwHeadersLength,
            lpOptional,
            dwOptionalLength,
            _dwTotalLength,
            _dwContext,
        ] = argv
        else {
            unreachable!()
        };

        let headers = read_string_arg(emu, ctx, "lpszHeaders", 2, lpszHeaders)?;

        let has_body = lpOptional != 0 && dwOptionalLength != 0;
        let body =
            if has_body { emu.mem_read(lpOptional, dwOptionalLength as u32 as usize)? } else { Vec::new() };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hRequest)? else { return Ok(false) };
        NetworkManager::send_request(emu, &req, headers.as_deref(), &body);
        Ok(true)
    }

    #[apihook("WinHttpReceiveResponse", argc = 2, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpReceiveResponse(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(true)
    }

    #[apihook("WinHttpReadData", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpReadData(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hRequest, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead] = argv else {
            unreachable!()
        };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hRequest)? else { return Ok(false) };
        read_response(emu, &req, lpBuffer, dwNumberOfBytesToRead, lpdwNumberOfBytesRead)?;
        Ok(true)
    }

    #[apihook("WinHttpQueryDataAvailable", argc = 2, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpQueryDataAvailable(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hRequest, lpdwNumberOfBytesAvailable] = argv else { unreachable!() };

        let Some(req) = get_wininet::<Shared<WininetRequest>>(emu, hRequest)? else { return Ok(false) };
        let avail = req.borrow_mut().get_response_size()?;

        if lpdwNumberOfBytesAvailable != 0 {
            api::write_dword(emu, lpdwNumberOfBytesAvailable, avail as u32)?;
        }

        Ok(true)
    }

    /// The flags and the URL length have no effect.
    #[apihook("WinHttpCrackUrl", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpCrackUrl(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pwszUrl, _dwUrlLength, _dwFlags, lpUrlComponents] = argv else { unreachable!() };

        if lpUrlComponents == 0 {
            return Ok(false);
        }
        let Some(url) = read_string_arg(emu, ctx, "pwszUrl", 2, pwszUrl)? else { return Ok(false) };
        crack_url(emu, &url, pwszUrl, lpUrlComponents, 2, true)
    }

    #[apihook("WinHttpAddRequestHeaders", argc = 4, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpAddRequestHeaders(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hRequest, lpszHeaders, dwHeadersLength, dwModifiers] = argv else { unreachable!() };

        let headers = emu.read_mem_string(lpszHeaders, 2, dwHeadersLength as usize)?;
        ctx.arg("lpszHeaders").set_display(headers);
        ctx.arg("dwModifiers").set_display(decode(&WINHTTP_ADDREQ_FLAG::TABLE, dwModifiers));

        Ok(true)
    }

    #[apihook("WinHttpQueryHeaders", argc = 6, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpQueryHeaders(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[hRequest, dwInfoLevel, _pwszName, lpBuffer, lpdwBufferLength, _lpdwIndex] = argv else {
            unreachable!()
        };

        let header_id = dwInfoLevel & u64::from(inetdefs::HTTP_QUERY_HEADER_MASK);
        let as_number = dwInfoLevel & u64::from(inetdefs::WINHTTP_QUERY_FLAG_NUMBER) != 0;
        let mut header_query = decode(&WINHTTP_QUERY::TABLE, header_id);
        if as_number {
            header_query.push_str("|WINHTTP_QUERY_FLAG_NUMBER");
        }
        ctx.arg("dwInfoLevel").set_display(header_query);

        let text = if header_id == u64::from(WINHTTP_QUERY::WINHTTP_QUERY_STATUS_CODE) {
            inetdefs::HTTP_STATUS_OK.to_owned()
        } else {
            let Some(text) = get_header_text(emu, hRequest, header_id)? else { return Ok(false) };
            text
        };
        write_header_text(emu, &text, as_number, 2, lpBuffer, lpdwBufferLength)
    }

    #[apihook("WinHttpCloseHandle", argc = 1, conv = arch::CALL_CONV_STDCALL)]
    fn WinHttpCloseHandle(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        let &[hInternet] = argv else { unreachable!() };
        if !emu.netman.close_wininet_object(hInternet) {
            emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
            return Ok(false);
        }
        Ok(true)
    }
}
