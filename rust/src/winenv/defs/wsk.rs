use crate::{emu_struct, emu_struct::Ptr};

emu_struct! {
    pub struct WSK_PROVIDER_BASIC_DISPATCH {
        WskControlSocket: Ptr,
        WskCloseSocket: Ptr,
    }

    pub struct WSK_PROVIDER_DATAGRAM_DISPATCH {
        Basic: WSK_PROVIDER_BASIC_DISPATCH,
        WskBind: Ptr,
        WskSendTo: Ptr,
        WskReceiveFrom: Ptr,
        WskRelease: Ptr,
        WskGetLocalAddress: Ptr,
        WskSendMessages: Ptr,
    }

    pub struct WSK_CLIENT_DISPATCH {
        Version: u16,
        Reserved: u16,
        WskClientEvent: Ptr,
    }

    pub struct WSK_CLIENT_NPI {
        ClientContext: Ptr,
        Dispatch: Ptr,
    }

    pub struct WSK_PROVIDER_DISPATCH {
        Version: u16,
        Reserved: u16,
        WskSocket: Ptr,
        WskSocketConnect: Ptr,
        WskControlClient: Ptr,
        WskGetAddressInfo: Ptr,
        WskFreeAddressInfo: Ptr,
        WskGetNameInfo: Ptr,
    }

    pub struct WSK_PROVIDER_NPI {
        Client: Ptr,
        Dispatch: Ptr,
    }
}
