use md5::{Digest, Md5};
use serde_json::{Value, json};
use speakeasy::errors::Result;
use speakeasy::shared::Shared;
use speakeasy::windows::netman::{
    NetObject, NetworkManager, RequestParams, SessionParams, WininetInstance, WininetRequest, WininetSession,
    is_ip_address,
};
use speakeasy::windows::winemu::WindowsEmulator;

use crate::{Args, to_hex};

fn run_socket(emu: &mut WindowsEmulator, op: &str, args: &Args) -> Result<Value> {
    let Some(socket) = emu.netman.get_socket(args.number(0)) else { return Ok(Value::Null) };
    match op {
        "connect" => NetworkManager::connect(emu, &socket, args.text(1), args.number(2)),
        "bind" => NetworkManager::bind(emu, &socket, args.text(1), args.number(2)),
        "send" => NetworkManager::send(emu, &socket, &args.bytes(1)),
        "recv" => return Ok(json!(NetworkManager::recv(emu, &socket, args.signed(1) as u64, args.flag(2))?)),
        _ => {
            let socket = NetworkManager::accept(emu, &socket)?;
            let socket = socket.borrow();
            return Ok(json!([socket.fd, socket.connected_host, socket.connected_port]));
        }
    }
    Ok(Value::Null)
}

pub fn run(emu: &mut WindowsEmulator, op: &str, args: Args) -> Result<Value> {
    match op {
        "socket" => {
            let socket = emu.netman.new_socket(2, args.number(0), 6, 0)?;
            let socket = socket.borrow();
            return Ok(json!([socket.fd, socket.get_protocol().as_str()]));
        }
        "is_ip" => return Ok(json!(is_ip_address(args.text(0)))),
        "lookup" => return Ok(json!(NetworkManager::name_lookup(emu, args.text(0)))),
        "txt" => {
            return Ok(json!(emu.netman.get_dns_txt(args.text(0))?.map(|data| to_hex(&Md5::digest(data)))));
        }
        "instance" => {
            let instance = emu.netman.new_wininet_inst(args.optional_text(0), 1, None, None, 0);
            return Ok(json!(instance.borrow().get_handle()));
        }
        "close_socket" => return Ok(json!(emu.netman.close_socket(args.number(0)))),
        "connect" | "bind" | "accept" | "recv" | "send" => return run_socket(emu, op, &args),
        "close" => return Ok(json!(emu.netman.close_wininet_object(args.number(0)))),
        _ => {}
    }
    let handle = args.number(0);
    let other = json!(emu.netman.get_wininet::<NetObject>(handle).is_some());
    if op == "session" || op == "open_url" {
        let Some(instance) = emu.netman.get_wininet::<Shared<WininetInstance>>(handle) else {
            return Ok(other);
        };
        if op == "session" {
            let params = SessionParams {
                server: args.optional_text(1).unwrap_or_default(),
                port: args.number(2),
                service: 3,
                ..Default::default()
            };
            return Ok(json!(emu.netman.new_session(&instance, params).borrow().get_handle()));
        }
        let (url, server, port, flags) = (args.text(1), args.text(2), args.number(3), args.number(4));
        let request = NetworkManager::open_url(emu, &instance, url, server, port, "H: 1", flags, 0, true);
        return Ok(json!(request.borrow().get_handle()));
    }
    if op == "request" {
        let Some(session) = emu.netman.get_wininet::<Shared<WininetSession>>(handle) else {
            return Ok(other);
        };
        let params = RequestParams {
            verb: args.optional_text(1),
            objname: args.optional_text(2),
            ver: args.optional_text(3),
            flags: args.number(4),
            ..Default::default()
        };
        return Ok(json!(emu.netman.new_request(&session, params).borrow().get_handle()));
    }
    let Some(request) = emu.netman.get_wininet::<Shared<WininetRequest>>(handle) else { return Ok(other) };
    Ok(match op {
        "send_request" => {
            NetworkManager::send_request(emu, &request, args.optional_text(1).as_deref(), &args.bytes(2));
            Value::Null
        }
        "response" => json!(request.borrow_mut().read_response(args.signed(1) as u64)?),
        "headers" => json!(request.borrow_mut().get_response_headers()?),
        _ => json!(request.borrow_mut().get_response_size()?),
    })
}
