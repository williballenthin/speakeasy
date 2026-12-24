use crate::{emu_struct, emu_struct::Ptr};

emu_struct! {
    pub struct NDIS_OBJECT_HEADER {
        Type: u8,
        Revision: u8,
        Size: u16,
    }

    pub struct NDIS_GENERIC_OBJECT {
        Header: NDIS_OBJECT_HEADER,
        Caller: Ptr,
        CallersCaller: Ptr,
        DriverObject: Ptr,
    }

    pub struct NET_BUFFER_LIST_POOL_PARAMETERS {
        Header: NDIS_OBJECT_HEADER,
        ProtocolId: u8,
        fAllocateNetBuffer: u8,
        ContextSize: u16,
        PoolTag: u32,
        DataSize: u32,
    }

    pub struct NET_BUFFER_LIST {
        Next: Ptr,
        FirstNetBuffer: Ptr,
        Context: Ptr,
        ParentNetBufferList: Ptr,
        NdisPoolHandle: Ptr,
        NdisReserved: [Ptr; 2],
        ProtocolReserved: [Ptr; 4],
        MiniportReserved: [Ptr; 2],
        Scratch: Ptr,
        SourceHandle: Ptr,
        NblFlags: u32,
        ChildRefCount: u32,
        Flags: u32,
        NetBufferListInfo: [Ptr; 11],
    }

    pub struct NET_BUFFER_DATA {
        Next: Ptr,
        CurrentMdl: Ptr,
        CurrentMdlOffset: u32,
        NbDataLength: u32,
        MdlChain: Ptr,
        DataOffset: u32,
    }

    pub struct NET_BUFFER_HEADER {
        NetBufferData: NET_BUFFER_DATA,
        Link: Ptr,
    }

    pub struct NET_BUFFER {
        Link: Ptr,
        NetBufferHeader: NET_BUFFER_HEADER,
        ChecksumBias: Ptr,
        Reserved: Ptr,
        NdisPoolHandle: Ptr,
        NdisReserved: [Ptr; 2],
        ProtocolReserved: [Ptr; 6],
        MiniportReserved: [Ptr; 4],
        DataPhysicalAddress: u64,
        SharedMemoryInfo: Ptr,
    }
}
