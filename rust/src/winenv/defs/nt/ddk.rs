pub const WINDOWS_CONSOLE: u32 = 3;

pub const THREAD_CREATE_FLAGS_CREATE_SUSPENDED: u32 = 0x00000001;

pub const RTL_IMAGE_NT_HEADER_EX_FLAG_NO_RANGE_CHECK: u32 = 0x00000001;

// IRQL Levels
pub const PASSIVE_LEVEL: u32 = 0; // Passive release level
pub const LOW_LEVEL: u32 = 0; // Lowest interrupt level
pub const APC_LEVEL: u32 = 1; // APC interrupt level
pub const DISPATCH_LEVEL: u32 = 2; // Dispatcher level
pub const CMCI_LEVEL: u32 = 5; // CMCI handler level
pub const PROFILE_LEVEL: u32 = 27; // timer used for profiling.
pub const CLOCK1_LEVEL: u32 = 28; // Interval clock 1 level - Not used on x86
pub const CLOCK2_LEVEL: u32 = 28; // Interval clock 2 level
pub const IPI_LEVEL: u32 = 29; // Interprocessor interrupt level
pub const POWER_LEVEL: u32 = 30; // Power failure level
pub const HIGH_LEVEL: u32 = 31; // Highest interrupt level

pub const STATUS_SUCCESS: u32 = 0;
pub const STATUS_PENDING: u32 = 0x103;
pub const STATUS_BREAKPOINT: u32 = 0x80000003;
pub const STATUS_SINGLE_STEP: u32 = 0x80000004;
pub const STATUS_UNSUCCESSFUL: u32 = 0xc0000001;
pub const STATUS_INVALID_INFO_CLASS: u32 = 0xc0000003;
pub const STATUS_INFO_LENGTH_MISMATCH: u32 = 0xc0000004;
pub const STATUS_ACCESS_VIOLATION: u32 = 0xc0000005;
pub const STATUS_INTEGER_DIVIDE_BY_ZERO: u32 = 0xc0000094;
pub const STATUS_INTEGER_OVERFLOW: u32 = 0xc0000095;
pub const STATUS_INVALID_HANDLE: u32 = 0xc0000008;
pub const STATUS_NO_MEMORY: u32 = 0xc0000017;
pub const STATUS_CONFLICTING_ADDRESSES: u32 = 0xc0000018;
pub const STATUS_NOT_MAPPED_VIEW: u32 = 0xc0000019;
pub const STATUS_ILLEGAL_INSTRUCTION: u32 = 0xc000001d;
pub const STATUS_INVALID_VIEW_SIZE: u32 = 0xc000001f;
pub const STATUS_PRIVILEGED_INSTRUCTION: u32 = 0xc0000096;
pub const STATUS_BUFFER_OVERFLOW: u32 = 0x80000005;
pub const STATUS_BUFFER_TOO_SMALL: u32 = 0xc0000023;
pub const STATUS_INVALID_CID: u32 = 0xc000000b;
pub const STATUS_INVALID_PARAMETER: u32 = 0xc000000d;
pub const STATUS_INVALID_PARAMETER_MIX: u32 = 0xc0000030;
pub const STATUS_PROCEDURE_NOT_FOUND: u32 = 0xc000007a;
pub const STATUS_INVALID_IMAGE_FORMAT: u32 = 0xc000007b;
pub const STATUS_NOT_SUPPORTED: u32 = 0xc00000bb;
pub const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc0000034;
pub const STATUS_OBJECT_NAME_COLLISION: u32 = 0xc0000035;
pub const STATUS_OBJECT_NAME_EXISTS: u32 = 0x40000000;
pub const STATUS_ACCESS_DENIED: u32 = 0xc0000022;
pub const STATUS_RESOURCE_DATA_NOT_FOUND: u32 = 0xc0000089;
pub const STATUS_NOT_FOUND: u32 = 0xc0000225;
pub const STATUS_MAPPED_ALIGNMENT: u32 = 0xc0000220;
pub const STATUS_DEBUGGER_INACTIVE: u32 = 0xc0000354;
pub const STATUS_BAD_COMPRESSION_BUFFER: u32 = 0xc0000242;
pub const STATUS_UNSUPPORTED_COMPRESSION: u32 = 0xc000025f;
pub const STATUS_INVALID_DEVICE_REQUEST: u32 = 0xc0000010;
pub const STATUS_END_OF_FILE: u32 = 0xc0000011;
pub const STATUS_OBJECT_TYPE_MISMATCH: u32 = 0xc0000024;
pub const STATUS_NOINTERFACE: u32 = 0xc00002b9;
pub const STATUS_PORT_NOT_SET: u32 = 0xc0000353;

// Device Flags
pub const DO_DIRECT_IO: u32 = 0x00000010;
pub const DO_BUFFERED_IO: u32 = 0x00000004;
pub const DO_EXCLUSIVE: u32 = 0x00000008;
pub const DO_DEVICE_INITIALIZING: u32 = 0x00000080;

pub const IRP_MJ_CREATE: u32 = 0x00;
pub const IRP_MJ_CREATE_NAMED_PIPE: u32 = 0x01;
pub const IRP_MJ_CLOSE: u32 = 0x02;
pub const IRP_MJ_READ: u32 = 0x03;
pub const IRP_MJ_WRITE: u32 = 0x04;
pub const IRP_MJ_QUERY_INFORMATION: u32 = 0x05;
pub const IRP_MJ_SET_INFORMATION: u32 = 0x06;
pub const IRP_MJ_QUERY_EA: u32 = 0x07;
pub const IRP_MJ_SET_EA: u32 = 0x08;
pub const IRP_MJ_FLUSH_BUFFERS: u32 = 0x09;
pub const IRP_MJ_QUERY_VOLUME_INFORMATION: u32 = 0x0a;
pub const IRP_MJ_SET_VOLUME_INFORMATION: u32 = 0x0b;
pub const IRP_MJ_DIRECTORY_CONTROL: u32 = 0x0c;
pub const IRP_MJ_FILE_SYSTEM_CONTROL: u32 = 0x0d;
pub const IRP_MJ_DEVICE_CONTROL: u32 = 0x0e;
pub const IRP_MJ_INTERNAL_DEVICE_CONTROL: u32 = 0x0f;
pub const IRP_MJ_SHUTDOWN: u32 = 0x10;
pub const IRP_MJ_LOCK_CONTROL: u32 = 0x11;
pub const IRP_MJ_CLEANUP: u32 = 0x12;
pub const IRP_MJ_CREATE_MAILSLOT: u32 = 0x13;
pub const IRP_MJ_QUERY_SECURITY: u32 = 0x14;
pub const IRP_MJ_SET_SECURITY: u32 = 0x15;
pub const IRP_MJ_POWER: u32 = 0x16;
pub const IRP_MJ_SYSTEM_CONTROL: u32 = 0x17;
pub const IRP_MJ_DEVICE_CHANGE: u32 = 0x18;
pub const IRP_MJ_QUERY_QUOTA: u32 = 0x19;
pub const IRP_MJ_SET_QUOTA: u32 = 0x1a;
pub const IRP_MJ_PNP: u32 = 0x1b;
pub const IRP_MJ_PNP_POWER: u32 = IRP_MJ_PNP;
pub const IRP_MJ_MAXIMUM_FUNCTION: u32 = 0x1b;

pub const IRP_BUFFERED_IO: u32 = 0x10;
pub const IRP_DEALLOCATE_BUFFER: u32 = 0x20;
pub const IRP_INPUT_OPERATION: u32 = 0x40;

pub const METHOD_BUFFERED: u32 = 0;
pub const METHOD_IN_DIRECT: u32 = 1;
pub const METHOD_OUT_DIRECT: u32 = 2;
pub const METHOD_NEITHER: u32 = 3;

pub const COMPRESSION_FORMAT_NONE: u32 = 0x0;
pub const COMPRESSION_FORMAT_DEFAULT: u32 = 0x1;
pub const COMPRESSION_FORMAT_LZNT1: u32 = 0x2;
pub const COMPRESSION_FORMAT_XPRESS: u32 = 0x3;
pub const COMPRESSION_ENGINE_STANDARD: u32 = 0x0;
pub const COMPRESSION_ENGINE_MAXIMUM: u32 = 0x100;

pub mod PROCESSINFOCLASS {
    pub const ProcessBasicInformation: u32 = 0;
    pub const ProcessDebugPort: u32 = 7;
    pub const ProcessWow64Information: u32 = 0x1a;
    pub const ProcessImageFileName: u32 = 0x1b;
    pub const ProcessBreakOnTermination: u32 = 0x1d;
    pub const ProcessDebugObjectHandle: u32 = 0x1e;
    pub const ProcessDebugFlags: u32 = 0x1f;
    pub const ProcessProtectionInformation: u32 = 0x3d;
}

pub mod THREADINFOCLASS {
    pub const ThreadHideFromDebugger: u32 = 0x11;
}

pub mod SYSTEM_INFORMATION_CLASS {
    pub const SystemBasicInformation: u32 = 0x00;
    pub const SystemProcessorInformation: u32 = 0x01;
    pub const SystemPerformanceInformation: u32 = 0x02;
    pub const SystemTimeOfDayInformation: u32 = 0x03;
    pub const SystemPathInformation: u32 = 0x04;
    pub const SystemProcessInformation: u32 = 0x05;
    pub const SystemCallCountInformation: u32 = 0x06;
    pub const SystemDeviceInformation: u32 = 0x07;
    pub const SystemProcessorPerformanceInformation: u32 = 0x08;
    pub const SystemFlagsInformation: u32 = 0x09;
    pub const SystemCallTimeInformation: u32 = 0x0a;
    pub const SystemModuleInformation: u32 = 0x0b;
    pub const SystemKernelDebuggerInformation: u32 = 0x23;
    pub const SystemCodeIntegrityInformation: u32 = 0x67;
}

pub mod FILE_INFORMATION_CLASS {
    pub const FileDirectoryInformation: u32 = 1;
    pub const FileFullDirectoryInformation: u32 = 2;
    pub const FileBothDirectoryInformation: u32 = 3;
    pub const FileBasicInformation: u32 = 4;
    pub const FileStandardInformation: u32 = 5;
    pub const FileInternalInformation: u32 = 6;
    pub const FileEaInformation: u32 = 7;
    pub const FileAccessInformation: u32 = 8;
    pub const FileNameInformation: u32 = 9;
    pub const FileRenameInformation: u32 = 10;
    pub const FileLinkInformation: u32 = 11;
}

pub mod POOL_TYPE {
    pub const NonPagedPool: u32 = 0;
    pub const PagedPool: u32 = 1;
    pub const NonPagedPoolMustSucceed: u32 = 2;
    pub const DontUseThisType: u32 = 3;
    pub const NonPagedPoolCacheAligned: u32 = 4;
    pub const PagedPoolCacheAligned: u32 = 5;
    pub const NonPagedPoolCacheAlignedMustS: u32 = 6;
    pub const MaxPoolType: u32 = 7;
    pub const NonPagedPoolSession: u32 = 32;
    pub const PagedPoolSession: u32 = 33;
    pub const NonPagedPoolMustSucceedSession: u32 = 34;
    pub const DontUseThisTypeSession: u32 = 35;
    pub const NonPagedPoolCacheAlignedSession: u32 = 36;
    pub const PagedPoolCacheAlignedSession: u32 = 37;
    pub const NonPagedPoolCacheAlignedMustSSession: u32 = 38;
    pub const NonPagedPoolNx: u32 = 512;
}

pub mod MODE {
    pub const KernelMode: u32 = 0;
    pub const UserMode: u32 = 1;
    pub const MaximumMode: u32 = 2;
}

pub const IMAGE_DOS_SIGNATURE: &[u8] = b"MZ";
pub const PE32_BIT: u32 = 0x0100;
pub const PE32_PLUS_BIT: u32 = 0x0200;
