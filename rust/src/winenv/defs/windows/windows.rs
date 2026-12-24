use crate::{
    bail, emu_struct,
    emu_struct::{Array, Ptr},
    errors::Result,
};

pub const NULL: u32 = 0;

pub const ERROR_SUCCESS: u32 = 0;
pub const ERROR_INVALID_FUNCTION: u32 = 1;
pub const ERROR_FILE_NOT_FOUND: u32 = 2;
pub const ERROR_PATH_NOT_FOUND: u32 = 3;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_INVALID_HANDLE: u32 = 6;
pub const ERROR_NOT_ENOUGH_MEMORY: u32 = 8;
pub const ERROR_INVALID_DATA: u32 = 13;
pub const ERROR_NO_MORE_FILES: u32 = 18;
pub const ERROR_BAD_LENGTH: u32 = 24;
pub const ERROR_GEN_FAILURE: u32 = 31;
pub const ERROR_NOT_SUPPORTED: u32 = 50;
pub const ERROR_FILE_EXISTS: u32 = 80;
pub const ERROR_INVALID_PARAMETER: u32 = 87;
pub const ERROR_BUFFER_OVERFLOW: u32 = 111;
pub const ERROR_NEGATIVE_SEEK: u32 = 131;
pub const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
pub const ERROR_INVALID_SID: u32 = 1337;
pub const ERROR_INVALID_LEVEL: u32 = 124;
pub const ERROR_MOD_NOT_FOUND: u32 = 126;
pub const ERROR_PROC_NOT_FOUND: u32 = 127;
pub const ERROR_ALREADY_EXISTS: u32 = 183;
pub const ERROR_BAD_EXE_FORMAT: u32 = 193;
pub const ERROR_ENVVAR_NOT_FOUND: u32 = 203;
pub const ERROR_MORE_DATA: u32 = 234;
pub const ERROR_NO_MORE_ITEMS: u32 = 259;
pub const ERROR_MR_MID_NOT_FOUND: u32 = 317;
pub const ERROR_INVALID_ADDRESS: u32 = 487;
pub const ERROR_NOACCESS: u32 = 998;
pub const ERROR_INVALID_FLAGS: u32 = 1004;
pub const ERROR_INVALID_WINDOW_HANDLE: u32 = 1400;
pub const ERROR_INVALID_GW_COMMAND: u32 = 1418;
pub const ERROR_INVALID_THREAD_ID: u32 = 1444;
pub const ERROR_TIMEOUT: u32 = 1460;
pub const ERROR_RESOURCE_DATA_NOT_FOUND: u32 = 1812;
pub const ERROR_RESOURCE_TYPE_NOT_FOUND: u32 = 1813;
pub const ERROR_RESOURCE_NAME_NOT_FOUND: u32 = 1814;
pub const ERROR_RESOURCE_ENUM_USER_STOP: u32 = 15106;

pub const S_OK: u32 = 0;
pub const E_OUTOFMEMORY: u32 = 0x8007000e;
pub const E_FILE_NOT_FOUND: u32 = 0x80070002;
pub const E_INVALIDARG: u32 = 0x80070057;

pub const IMAGE_FILE_MACHINE_UNKNOWN: u32 = 0;
pub const IMAGE_FILE_MACHINE_I386: u32 = 0x14c;
pub const IMAGE_FILE_MACHINE_AMD64: u32 = 0x8664;

pub const MEM_COMMIT: u32 = 0x1000;
pub const MEM_FREE: u32 = 0x10000;
pub const MEM_RESERVE: u32 = 0x2000;
pub const MEM_RESET: u32 = 0x80000;
pub const MEM_RESET_UNDO: u32 = 0x1000000;
pub const MEM_IMAGE: u32 = 0x1000000;
pub const MEM_MAPPED: u32 = 0x40000;
pub const MEM_PRIVATE: u32 = 0x20000;

pub const HEAP_REALLOC_IN_PLACE_ONLY: u32 = 0x10;

pub const EXCEPTION_MAXIMUM_PARAMETERS: usize = 15;

pub const FILE_BEGIN: u32 = 0;
pub const FILE_CURRENT: u32 = 1;
pub const FILE_END: u32 = 2;

// (HANDLE)(LONG_PTR)-1. The guest sees a pointer-sized value with all bits set.
pub const INVALID_HANDLE_VALUE: u64 = u64::MAX;
pub const HFILE_ERROR: u32 = 0xffffffff;
pub const INVALID_SET_FILE_POINTER: u32 = 0xffffffff;
pub const INVALID_FILE_SIZE: u32 = 0xffffffff;

// Verdicts of exception filters and vectored handlers. A guest function returns them as a LONG.
pub const EXCEPTION_CONTINUE_SEARCH: i32 = 0;
pub const EXCEPTION_EXECUTE_HANDLER: i32 = 1;
pub const EXCEPTION_CONTINUE_EXECUTION: i32 = -1;
pub const ExceptionContinueExecution: u32 = 0;
pub const ExceptionContinueSearch: u32 = 1;
pub const ExceptionNestedException: u32 = 2;
pub const ExceptionCollidedUnwind: u32 = 3;

pub const FILE_ATTRIBUTE_DIRECTORY: u32 = 0x10;
pub const FILE_ATTRIBUTE_ARCHIVE: u32 = 0x20;
pub const FILE_ATTRIBUTE_NORMAL: u32 = 0x80;
pub const INVALID_FILE_ATTRIBUTES: u32 = 0xffffffff;

pub const WAIT_TIMEOUT: u32 = 0x102;
pub const WAIT_OBJECT_0: u32 = 0x0;
pub const WAIT_FAILED: u32 = 0xffffffff;

pub const STILL_ACTIVE: u32 = 0x103;

// The performance counter frequency of Windows 10 and later
pub const PERF_FREQUENCY: u32 = 10_000_000;

pub const CREATE_EVENT_MANUAL_RESET: u32 = 0x00000001;
pub const CREATE_EVENT_INITIAL_SET: u32 = 0x00000002;

pub const VER_PLATFORM_WIN32_NT: u32 = 2;
pub const VER_NT_WORKSTATION: u32 = 1;

pub const SE_GROUP_INTEGRITY: u32 = 0x20;

emu_struct! {
    pub struct GUID {
        Data1: u32,
        Data2: u16,
        Data3: u16,
        Data4: [u8; 8],
    }

    pub struct SID(sub_authority_count: usize) {
        Revision: u8,
        SubAuthorityCount: u8,
        IdentifierAuthority: [u8; 6],
        SubAuthority: Array<u32> = sub_authority_count,
    }

    pub struct KSYSTEM_TIME {
        LowPart: u32,
        High1Time: u32,
        High2Time: u32,
    }

    pub struct M128A {
        Low: u64,
        High: u64,
    }

    pub struct EXCEPTION_REGISTRATION {
        Next: Ptr,
        Handler: Ptr,
        ScopeTable: Ptr,
        TryLevel: Ptr,
    }

    pub struct UNICODE_STRING {
        Length: u16,
        MaximumLength: u16,
        Buffer: Ptr,
    }

    pub struct EXCEPTION_POINTERS {
        ExceptionRecord: Ptr,
        ContextRecord: Ptr,
    }

    /// See http://www.openrce.org/articles/full_view/21
    pub struct EH4_SCOPETABLE {
        GSCookieOffset: u32,
        GSCookieXOROffset: u32,
        EHCookieOffset: u32,
        EHCookieXOROffset: u32,
    }

    pub struct EH4_SCOPETABLE_RECORD {
        EnclosingLevel: u32,
        FilterFunc: Ptr,
        HandlerAddress: Ptr,
    }

    pub struct EXCEPTION_RECORD {
        ExceptionCode: u32,
        ExceptionFlags: u32,
        ExceptionRecord: Ptr,
        ExceptionAddress: Ptr,
        NumberParameters: u32,
        ExceptionInformation: [Ptr; EXCEPTION_MAXIMUM_PARAMETERS],
    }

    pub struct FLOATING_SAVE_AREA {
        ControlWord: u32,
        StatusWord: u32,
        TagWord: u32,
        ErrorOffset: u32,
        ErrorSelector: u32,
        DataOffset: u32,
        DataSelector: u32,
        RegisterArea: [u8; 80],
        Spare0: u32,
    }

    pub struct CONTEXT {
        ContextFlags: u32,
        Dr0: u32,
        Dr1: u32,
        Dr2: u32,
        Dr3: u32,
        Dr6: u32,
        Dr7: u32,
        FloatSave: FLOATING_SAVE_AREA,
        SegGs: u32,
        SegFs: u32,
        SegEs: u32,
        SegDs: u32,
        Edi: u32,
        Esi: u32,
        Ebx: u32,
        Edx: u32,
        Ecx: u32,
        Eax: u32,
        Ebp: u32,
        Eip: u32,
        SegCs: u32,
        EFlags: u32,
        Esp: u32,
        SegSs: u32,
        ExtendedRegisters: [u8; 512],
    }

    pub struct CONTEXT64 {
        P1Home: u64,
        P2Home: u64,
        P3Home: u64,
        P4Home: u64,
        P5Home: u64,
        P6Home: u64,

        ContextFlags: u32,
        MxCsr: u32,

        SegCs: u16,
        SegDs: u16,
        SegEs: u16,
        SegFs: u16,
        SegGs: u16,
        SegSs: u16,
        EFlags: u32,

        Dr0: u64,
        Dr1: u64,
        Dr2: u64,
        Dr3: u64,
        Dr6: u64,
        Dr7: u64,

        Rax: u64,
        Rcx: u64,
        Rdx: u64,
        Rbx: u64,
        Rsp: u64,
        Rbp: u64,
        Rsi: u64,
        Rdi: u64,
        R8: u64,
        R9: u64,
        R10: u64,
        R11: u64,
        R12: u64,
        R13: u64,
        R14: u64,
        R15: u64,
        Rip: u64,

        Header: [M128A; 2],
        Legacy: [M128A; 8],
        Xmm0: M128A,
        Xmm1: M128A,
        Xmm2: M128A,
        Xmm3: M128A,
        Xmm4: M128A,
        Xmm5: M128A,
        Xmm6: M128A,
        Xmm7: M128A,
        Xmm8: M128A,
        Xmm9: M128A,
        Xmm10: M128A,
        Xmm11: M128A,
        Xmm12: M128A,
        Xmm13: M128A,
        Xmm14: M128A,
        Xmm15: M128A,
        // The rest of the 512-byte FltSave area that Header, Legacy and Xmm0-15 overlay
        FltSaveReserved: [u8; 96],

        VectorRegister: [M128A; 26],
        VectorControl: u64,
        DebugControl: u64,
        LastBranchToRip: u64,
        LastBranchFromRip: u64,
        LastExceptionToRip: u64,
        LastExceptionFromRip: u64,
    }
}

/// Build the SID of a string such as `S-1-5-18`.
pub fn convert_sid_str_to_struct(ptr_size: usize, sid_str: &str) -> Result<SID> {
    let mut sid_elements: Vec<&str> = sid_str.split('-').collect();
    let Some(prefix) = sid_elements.iter().position(|element| *element == "S") else {
        bail!(Value, "list.remove(x): x not in list");
    };
    sid_elements.remove(prefix);
    let Some(sub_authority_count) = sid_elements.len().checked_sub(2) else {
        bail!(Value, "Array length must be >= 0");
    };

    let mut sid_struct = SID::new(ptr_size, sub_authority_count);
    sid_struct.Revision = parse_sid_number(sid_elements[0])? as u8;
    sid_struct.SubAuthorityCount = sub_authority_count as u8;
    let authority = parse_sid_number(sid_elements[1])?;
    if authority >> 48 != 0 {
        bail!(Value, "int too big to convert");
    }
    sid_struct.IdentifierAuthority = authority.to_be_bytes()[10..].to_vec();
    for (sub_authority, element) in sid_struct.SubAuthority.iter_mut().zip(&sid_elements[2..]) {
        *sub_authority = parse_sid_number(element)? as u32;
    }

    Ok(sid_struct)
}

fn parse_sid_number(text: &str) -> Result<u128> {
    let digits = text.trim();
    let digits = digits.strip_prefix('+').unwrap_or(digits);
    let is_number =
        digits.split('_').all(|group| !group.is_empty() && group.bytes().all(|b| b.is_ascii_digit()));
    match digits.replace('_', "").parse() {
        Ok(number) if is_number => Ok(number),
        _ => bail!(Value, "invalid literal for int() with base 10: '{text}'"),
    }
}
