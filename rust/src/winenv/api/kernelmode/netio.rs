//! The API handlers of netio.sys, the network functions of the kernel.
use std::collections::HashMap;

use speakeasy_macros::api_handler;

use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext, ApiHandler},
            state::{ModuleState, get_state},
            usermode::ws2_32::read_sockaddr,
        },
        defs::{
            nt::{ddk, ntoskrnl as ntos},
            wsk,
        },
    },
};

const WSK_FLAG_DATAGRAM_SOCKET: u32 = 0x00000004;

/// A WSK socket.
#[derive(Debug)]
pub struct WskSocket {
    /// The object ID of the socket.
    pub id: u32,
    pub family: u64,
    pub sock_type: u64,
    pub protocol: u64,
    pub flags: u64,
    pub dispatch: wsk::WSK_PROVIDER_DATAGRAM_DISPATCH,
    pub dispatch_addr: u64,
    /// The address of a pointer to the dispatch table. The guest uses it as the WSK_SOCKET.
    pub dispatch_ptr: u64,
}

impl WskSocket {
    fn new(emu: &mut WindowsEmulator, family: u64, stype: u64, protocol: u64, flags: u64) -> Result<Self> {
        let id = emu.handle_allocator.allocate_kernel_object_id();
        let mut dispatch = wsk::WSK_PROVIDER_DATAGRAM_DISPATCH::new(emu.ptr_size);
        let ptr_size = emu.ptr_size as u64;
        let dispatch_ptr =
            emu.mem_alloc(dispatch.sizeof() as u64 + ptr_size, "api.struct.WSK_PROVIDER_DATAGRAM_DISPATCH")?;

        let dispatch_addr = dispatch_ptr + ptr_size;
        api::write_ptr(emu, dispatch_ptr, dispatch_addr)?;

        dispatch.Basic.WskControlSocket = emu.add_callback(Netio::NAME, "callback_WskControlSocket")?;
        dispatch.Basic.WskCloseSocket = emu.add_callback(Netio::NAME, "callback_WskCloseSocket")?;
        dispatch.WskBind = emu.add_callback(Netio::NAME, "callback_WskBind")?;
        dispatch.WskSendTo = emu.add_callback(Netio::NAME, "callback_WskSendTo")?;
        dispatch.WskReceiveFrom = emu.add_callback(Netio::NAME, "callback_WskReceiveFrom")?;
        dispatch.WskRelease = emu.add_callback(Netio::NAME, "callback_WskRelease")?;
        dispatch.WskGetLocalAddress = emu.add_callback(Netio::NAME, "callback_WskGetLocalAddress")?;

        emu.mem_write(dispatch_addr, &dispatch.get_bytes())?;

        Ok(Self { id, family, sock_type: stype, protocol, flags, dispatch, dispatch_addr, dispatch_ptr })
    }

    pub fn get_dispatch_ptr(&self) -> u64 {
        self.dispatch_ptr
    }
}

#[derive(Default)]
struct NetioState {
    /// The WSK_CLIENT_NPI address of each WSK_REGISTRATION address.
    wsk_registrations: HashMap<u64, u64>,
    wsk_sockets: HashMap<u64, WskSocket>,
    provider_npi: Option<wsk::WSK_PROVIDER_NPI>,
    prov_disp: Option<wsk::WSK_PROVIDER_DISPATCH>,
}

impl ModuleState for NetioState {
    fn new(_: &WindowsEmulator) -> Self {
        Self::default()
    }
}

/// Create the callbacks of the provider dispatch table, if they do not exist, and return the table.
pub(crate) fn init_provider_dispatch(emu: &mut WindowsEmulator) -> Result<wsk::WSK_PROVIDER_DISPATCH> {
    if let Some(prov_disp) = &get_state::<NetioState>(emu).prov_disp {
        return Ok(prov_disp.clone());
    }
    let mut prov_disp = wsk::WSK_PROVIDER_DISPATCH::new(emu.ptr_size);
    prov_disp.Version = 0x100;

    prov_disp.WskSocket = emu.add_callback(Netio::NAME, "callback_WskSocket")?;
    prov_disp.WskSocketConnect = emu.add_callback(Netio::NAME, "callback_WskSocketConnect")?;
    prov_disp.WskControlClient = emu.add_callback(Netio::NAME, "callback_WskControlClient")?;
    prov_disp.WskGetAddressInfo = emu.add_callback(Netio::NAME, "callback_WskGetAddressInfo")?;
    prov_disp.WskFreeAddressInfo = emu.add_callback(Netio::NAME, "callback_WskFreeAddressInfo")?;
    prov_disp.WskGetNameInfo = emu.add_callback(Netio::NAME, "callback_WskGetNameInfo")?;
    get_state::<NetioState>(emu).prov_disp = Some(prov_disp.clone());
    Ok(prov_disp)
}

pub struct Netio;

#[api_handler("netio")]
impl Netio {
    #[apihook("WskRegister", argc = 2)]
    fn WskRegister(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[WskClientNpi, WskRegistration] = argv else { unreachable!() };

        get_state::<NetioState>(emu).wsk_registrations.insert(WskRegistration, WskClientNpi);

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WskCaptureProviderNPI", argc = 3)]
    fn WskCaptureProviderNPI(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[WskRegistration, _WaitTimeout, WskProviderNpi] = argv else { unreachable!() };

        let state = get_state::<NetioState>(emu);
        let cli = state.wsk_registrations.get(&WskRegistration).copied().unwrap_or(0);
        if cli == 0 {
            return Ok(ddk::STATUS_NOINTERFACE);
        }
        let provider_npi = match state.provider_npi.clone() {
            Some(provider_npi) => provider_npi,
            None => {
                let prov_disp = init_provider_dispatch(emu)?;
                let mut wpn = wsk::WSK_PROVIDER_NPI::new(emu.ptr_size);
                wpn.Client = cli;
                let wpd_addr =
                    emu.mem_alloc(prov_disp.sizeof() as u64, "api.struct.WSK_PROVIDER_DISPATCH")?;
                wpn.Dispatch = wpd_addr;

                api::mem_write(emu, wpd_addr, &prov_disp.get_bytes())?;
                get_state::<NetioState>(emu).provider_npi = Some(wpn.clone());
                wpn
            }
        };
        api::mem_write(emu, WskProviderNpi, &provider_npi.get_bytes())?;

        Ok(ddk::STATUS_SUCCESS)
    }

    /// Only datagram sockets have a dispatch table. The other socket categories give STATUS_NOT_SUPPORTED.
    #[apihook("callback_WskSocket", argc = 11)]
    fn WskSocket(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[
            _Client,
            AddressFamily,
            SocketType,
            Protocol,
            Flags,
            _SocketContext,
            _Dispatch,
            _OwningProcess,
            _OwningThread,
            _SecurityDescriptor,
            Irp,
        ] = argv
        else {
            unreachable!()
        };
        if Irp == 0 {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        }
        if Flags as u32 != WSK_FLAG_DATAGRAM_SOCKET {
            return Ok(ddk::STATUS_NOT_SUPPORTED);
        }

        let mut irp = ntos::IRP::new(emu.ptr_size);
        emu.mem_cast(&mut irp, Irp)?;
        let sock = WskSocket::new(emu, AddressFamily, SocketType, Protocol, Flags)?;
        let addr = sock.get_dispatch_ptr();
        irp.IoStatus.Information = addr;
        api::write_cast(emu, Irp, &irp)?;

        get_state::<NetioState>(emu).wsk_sockets.insert(addr, sock);

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskSocketConnect", argc = 12)]
    fn WskSocketConnect(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskControlClient", argc = 8)]
    fn WskControlClient(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskGetAddressInfo", argc = 10)]
    fn WskGetAddressInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskFreeAddressInfo", argc = 2)]
    fn WskFreeAddressInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("callback_WskGetNameInfo", argc = 9)]
    fn WskGetNameInfo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskControlSocket", argc = 10)]
    fn WskControlSocket(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskCloseSocket", argc = 2)]
    fn WskCloseSocket(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskBind", argc = 4)]
    fn WskBind(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_Socket, LocalAddress, _Flags, _Irp] = argv else { unreachable!() };

        let (raddr, rport) = read_sockaddr(emu, LocalAddress)?;

        ctx.args.at(1).set_display(format!("{raddr}:{rport}"));

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskSendTo", argc = 7)]
    fn WskSendTo(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskReceiveFrom", argc = 8)]
    fn WskReceiveFrom(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskRelease", argc = 2)]
    fn WskRelease(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("callback_WskGetLocalAddress", argc = 3)]
    fn WskGetLocalAddress(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WskReleaseProviderNPI", argc = 1)]
    fn WskReleaseProviderNPI(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    /// The Nsi interface is undocumented. The handler takes no arguments and gives no objects.
    #[apihook("NsiEnumerateObjectsAllParametersEx", argc = 0)]
    fn NsiEnumerateObjectsAllParametersEx(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WskDeregister", argc = 1)]
    fn WskDeregister(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }
}
