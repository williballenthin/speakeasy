use crate::{emu_struct, emu_struct::Ptr};

pub const NERR_Success: u32 = 0;

pub const NetSetupUnknownStatus: u32 = 0;
pub const NetSetupUnjoined: u32 = 1;
pub const NetSetupWorkgroupName: u32 = 2;
pub const NetSetupDomainName: u32 = 3;

pub const SERVICE_WORKSTATION: &str = "LanmanWorkstation";
pub const SERVICE_SERVER: &str = "LanmanServer";

emu_struct! {
    pub struct WKSTA_INFO_100 {
        wki_platform_id: Ptr,
        wki_computername: Ptr,
        wki_langroup: Ptr,
        wki_ver_major: u32,
        wki_ver_minor: u32,
    }

    pub struct WKSTA_INFO_101 {
        wki_platform_id: Ptr,
        wki_computername: Ptr,
        wki_langroup: Ptr,
        wki_ver_major: u32,
        wki_ver_minor: u32,
        wki_lanroot: Ptr,
    }

    pub struct WKSTA_INFO_102 {
        wki_platform_id: Ptr,
        wki_computername: Ptr,
        wki_langroup: Ptr,
        wki_ver_major: u32,
        wki_ver_minor: u32,
        wki_lanroot: Ptr,
        wki_logged_on_users: Ptr,
    }

    pub struct STAT_WORKSTATION_0 {
        StatisticsStartTime: i64,
        BytesReceived: i64,
        SmbsReceived: i64,
        PagingReadBytesRequested: i64,
        NonPagingReadBytesRequested: i64,
        CacheReadBytesRequested: i64,
        NetworkReadBytesRequested: i64,
        BytesTransmitted: i64,
        SmbsTransmitted: i64,
        PagingWriteBytesRequested: i64,
        NonPagingWriteBytesRequested: i64,
        CacheWriteBytesRequested: i64,
        NetworkWriteBytesRequested: i64,
        InitiallyFailedOperations: u32,
        FailedCompletionOperations: u32,
        ReadOperations: u32,
        RandomReadOperations: u32,
        ReadSmbs: u32,
        LargeReadSmbs: u32,
        SmallReadSmbs: u32,
        WriteOperations: u32,
        RandomWriteOperations: u32,
        WriteSmbs: u32,
        LargeWriteSmbs: u32,
        SmallWriteSmbs: u32,
        RawReadsDenied: u32,
        RawWritesDenied: u32,
        NetworkErrors: u32,
        Sessions: u32,
        FailedSessions: u32,
        Reconnects: u32,
        CoreConnects: u32,
        Lanman20Connects: u32,
        Lanman21Connects: u32,
        LanmanNtConnects: u32,
        ServerDisconnects: u32,
        HungSessions: u32,
        UseCount: u32,
        FailedUseCount: u32,
        CurrentCommands: u32,
    }

    pub struct STAT_SERVER_0 {
        sts0_start: u32,
        sts0_fopens: u32,
        sts0_devopens: u32,
        sts0_jobsqueued: u32,
        sts0_sopens: u32,
        sts0_stimedout: u32,
        sts0_serrorout: u32,
        sts0_pwerrors: u32,
        sts0_permerrors: u32,
        sts0_syserrors: u32,
        sts0_bytessent_low: u32,
        sts0_bytessent_high: u32,
        sts0_bytesrcvd_low: u32,
        sts0_bytesrcvd_high: u32,
        sts0_avresponse: u32,
        sts0_reqbufneed: u32,
        sts0_bigbufneed: u32,
    }
}
