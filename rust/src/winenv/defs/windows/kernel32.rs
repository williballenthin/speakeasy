use crate::{
    emu_struct,
    emu_struct::{Array, Ptr},
    winenv::defs::lookup::constants,
};

pub const MAX_PATH: usize = 260;
pub const MAX_MODULE_NAME32: usize = 255;

pub const GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: u32 = 0x00000004;

pub const FORMAT_MESSAGE_MAX_WIDTH_MASK: u32 = 0x000000ff;
pub const FORMAT_MESSAGE_ALLOCATE_BUFFER: u32 = 0x00000100;
pub const FORMAT_MESSAGE_IGNORE_INSERTS: u32 = 0x00000200;
pub const FORMAT_MESSAGE_FROM_STRING: u32 = 0x00000400;
pub const FORMAT_MESSAGE_FROM_HMODULE: u32 = 0x00000800;
pub const FORMAT_MESSAGE_FROM_SYSTEM: u32 = 0x00001000;
pub const FORMAT_MESSAGE_ARGUMENT_ARRAY: u32 = 0x00002000;

pub const SYSTEM_MESSAGES: &[(u32, &str)] = &[
    (0, "The operation completed successfully.\r\n"),
    (1, "Incorrect function.\r\n"),
    (2, "The system cannot find the file specified.\r\n"),
    (3, "The system cannot find the path specified.\r\n"),
    (4, "The system cannot open the file.\r\n"),
    (5, "Access is denied.\r\n"),
    (6, "The handle is invalid.\r\n"),
    (8, "Not enough memory resources are available to process this command.\r\n"),
    (32, "The process cannot access the file because it is being used by another process.\r\n"),
    (87, "The parameter is incorrect.\r\n"),
    (122, "The data area passed to a system call is too small.\r\n"),
    (126, "The specified module could not be found.\r\n"),
    (127, "The specified procedure could not be found.\r\n"),
    (183, "Cannot create a file when that file already exists.\r\n"),
    (1450, "Insufficient system resources exist to complete the requested service.\r\n"),
    (0x80004005, "Unspecified error\r\n"),
    (0x80040154, "Class not registered\r\n"),
];

pub const INIT_ONCE_CHECK_ONLY: u32 = 0x00000001;
pub const INIT_ONCE_ASYNC: u32 = 0x00000002;
pub const INIT_ONCE_INIT_FAILED: u32 = 0x00000004;

pub const PROCESSOR_ARCHITECTURE_AMD64: u32 = 9;
pub const PROCESSOR_ARCHITECTURE_INTEL: u32 = 0;

pub const PROCESSOR_INTEL_PENTIUM: u32 = 586;
pub const PROCESSOR_AMD_X8664: u32 = 8664;

pub const LCID_INSTALLED: u32 = 0x1;
pub const LCID_SUPPORTED: u32 = 0x2;

pub const LOCALE_WINDOWS: u32 = 0x1;
pub const LOCALE_SPECIFICDATA: u32 = 0x20;

pub const LOCALE_NOUSEROVERRIDE: u32 = 0x80000000;
pub const LOCALE_USE_CP_ACP: u32 = 0x40000000;
pub const LOCALE_RETURN_NUMBER: u32 = 0x20000000;

constants! {
    /// The predefined locale identifiers.
    ///
    /// The SDK defines them with the MAKELCID macro, so win32json has no constants for them.
    pub enum LCID {
        LOCALE_INVARIANT = 0x7f,
        LOCALE_USER_DEFAULT = 0x400,
        LOCALE_SYSTEM_DEFAULT = 0x800,
        LOCALE_CUSTOM_DEFAULT = 0xc00,
        LOCALE_CUSTOM_UNSPECIFIED = 0x1000,
        LOCALE_CUSTOM_UI_DEFAULT = 0x1400,
    }
}

pub const THREAD_PRIORITY_NORMAL: u32 = 0;

emu_struct! {
    pub struct PROCESSENTRY32(width: usize) {
        dwSize: u32,
        cntUsage: u32,
        th32ProcessID: u32,
        th32DefaultHeapID: Ptr,
        th32ModuleID: u32,
        cntThreads: u32,
        th32ParentProcessID: u32,
        pcPriClassBase: u32,
        dwFlags: u32,
        szExeFile: Array<u8> = MAX_PATH * width,
    }

    pub struct THREADENTRY32 {
        dwSize: u32,
        cntUsage: u32,
        th32ThreadID: u32,
        th32OwnerProcessID: u32,
        tpBasePri: u32,
        tpDeltaPri: u32,
        dwFlags: u32,
    }

    pub struct MODULEENTRY32(width: usize) {
        dwSize: u32,
        th32ModuleID: u32,
        th32ProcessID: u32,
        GlblcntUsage: u32,
        ProccntUsage: u32,
        modBaseAddr: Ptr,
        modBaseSize: u32,
        hModule: Ptr,
        szModule: Array<u8> = (MAX_MODULE_NAME32 + 1) * width,
        szExePath: Array<u8> = MAX_PATH * width,
    }

    pub struct PROCESS_INFORMATION {
        hProcess: Ptr,
        hThread: Ptr,
        dwProcessId: u32,
        dwThreadId: u32,
    }

    pub struct MEMORY_BASIC_INFORMATION {
        BaseAddress: Ptr,
        AllocationBase: Ptr,
        AllocationProtect: u32,
        RegionSize: Ptr,
        State: u32,
        Protect: u32,
        Type: u32,
    }

    pub struct FILETIME {
        dwLowDateTime: u32,
        dwHighDateTime: u32,
    }

    pub struct WIN32_FIND_DATA(width: usize) {
        dwFileAttributes: u32,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        nFileSizeHigh: u32,
        nFileSizeLow: u32,
        dwReserved0: u32,
        dwReserved1: u32,
        cFileName: Array<u8> = 260 * width,
        cAlternateFileName: Array<u8> = 14 * width,
    }

    pub struct BY_HANDLE_FILE_INFORMATION {
        dwFileAttributes: u32,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        dwVolumeSerialNumber: u32,
        nFileSizeHigh: u32,
        nFileSizeLow: u32,
        nNumberOfLinks: u32,
        nFileIndexHigh: u32,
        nFileIndexLow: u32,
    }

    pub struct WIN32_FILE_ATTRIBUTE_DATA {
        dwFileAttributes: u32,
        ftCreationTime: FILETIME,
        ftLastAccessTime: FILETIME,
        ftLastWriteTime: FILETIME,
        nFileSizeHigh: u32,
        nFileSizeLow: u32,
    }

    pub struct SYSTEM_INFO {
        wProcessorArchitecture: u16,
        dwPageSize: u32,
        lpMinimumApplicationAddress: Ptr,
        lpMaximumApplicationAddress: Ptr,
        dwActiveProcessorMask: Ptr,
        dwNumberOfProcessors: u32,
        dwProcessorType: u32,
        dwAllocationGranularity: u32,
        wProcessorLevel: u16,
        wProcessorRevision: u16,
    }

    pub struct SYSTEMTIME {
        wYear: u16,
        wMonth: u16,
        wDayOfWeek: u16,
        wDay: u16,
        wHour: u16,
        wMinute: u16,
        wSecond: u16,
        wMilliseconds: u16,
    }

    pub struct STARTUPINFO {
        cb: u32,
        lpReserved: Ptr,
        lpDesktop: Ptr,
        lpTitle: Ptr,
        dwX: u32,
        dwY: u32,
        dwXSize: u32,
        dwYSize: u32,
        dwXCountChars: u32,
        dwYCountChars: u32,
        dwFillAttribute: u32,
        dwFlags: u32,
        wShowWindow: u16,
        cbReserved2: u16,
        lpReserved2: Ptr,
        hStdInput: Ptr,
        hStdOutput: Ptr,
        hStdError: Ptr,
    }

    pub struct OSVERSIONINFO(width: usize) {
        dwOSVersionInfoSize: u32,
        dwMajorVersion: u32,
        dwMinorVersion: u32,
        dwBuildNumber: u32,
        dwPlatformId: u32,
        szCSDVersion: Array<u8> = 128 * width,
    }

    pub struct OSVERSIONINFOEX(width: usize) {
        dwOSVersionInfoSize: u32,
        dwMajorVersion: u32,
        dwMinorVersion: u32,
        dwBuildNumber: u32,
        dwPlatformId: u32,
        szCSDVersion: Array<u8> = 128 * width,
        wServicePackMajor: u16,
        wServicePackMinor: u16,
        wSuiteMask: u16,
        wProductType: u8,
        wReserved: u8,
    }
}
