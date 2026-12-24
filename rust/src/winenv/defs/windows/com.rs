use crate::{bail, emu_struct::Ptr, errors::Result, winenv::defs::lookup::get_value};

pub const S_FALSE: u32 = 1;
pub const E_NOINTERFACE: u32 = 0x80004002;
pub const E_POINTER: u32 = 0x80004003;
pub const CLASS_E_CLASSNOTAVAILABLE: u32 = 0x80040111;
pub const REGDB_E_CLASSNOTREG: u32 = 0x80040154;
pub const MK_E_SYNTAX: u32 = 0x800401e4;
pub const CO_E_CLASSSTRING: u32 = 0x800401f3;
pub const RPC_E_CHANGED_MODE: u32 = 0x80010106;
pub const WBEM_E_NOT_FOUND: u32 = 0x80041002;

pub const COINIT_APARTMENTTHREADED: u32 = 0x2;

pub const CLSID_WbemLocator: &str = "{4590F811-1D3A-11D0-891F-00AA004B2E24}";
pub const CLSID_IWbemContext: &str = "{674B6698-EE92-11D0-AD71-00C04FD8FDFF}";

pub const PROGID_CLSIDS: &[(&str, &str)] = &[
    ("adodb.stream", "{00000566-0000-0010-8000-00AA006D2EA4}"),
    ("microsoft.xmlhttp", "{ED8C108E-4349-11D2-91A4-00C04F7969E8}"),
    ("msxml2.xmlhttp", "{F6D90F16-9C73-11D3-B32E-00C04F990BB4}"),
    ("msxml2.xmlhttp.3.0", "{F5078F35-C551-11D3-89B9-0000F81FE221}"),
    ("msxml2.xmlhttp.6.0", "{88D96A0A-F192-11D4-A65F-0040963251E5}"),
    ("schedule.service", "{0F87369F-A4E5-4CFC-BD3E-73E6154572DD}"),
    ("scripting.filesystemobject", "{0D43FE01-F093-11CF-8940-00A0C9054228}"),
    ("shell.application", "{13709620-C279-11CE-A49E-444553540000}"),
    ("wbemscripting.swbemlocator", "{76A64158-CB41-11D1-8B02-00600806D9B6}"),
    ("winhttp.winhttprequest.5.1", "{2087C2F4-2CEF-4953-A8AB-66779B670495}"),
    ("wscript.shell", "{72C24DD5-D70A-438B-8A42-98424B88AFB8}"),
];

pub const IID_IUnknown: &str = "{00000000-0000-0000-C000-000000000046}";
pub const IID_IWbemLocator: &str = "{DC12A687-737F-11CF-884D-00AA004B2E24}";
pub const IID_IWbemContext: &str = "{44ACA674-E8FC-11D0-A07C-00C04FB68820}";

const CLSIDS: &[(&str, &str)] =
    &[("CLSID_WbemLocator", CLSID_WbemLocator), ("CLSID_IWbemContext", CLSID_IWbemContext)];
const IIDS: &[(&str, &str)] = &[
    ("IID_IUnknown", IID_IUnknown),
    ("IID_IWbemLocator", IID_IWbemLocator),
    ("IID_IWbemContext", IID_IWbemContext),
];

/// A field of a COM interface.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InterfaceField {
    /// The slots of the interface that this one inherits.
    Interface(&'static str),
    /// One slot of the vtable.
    Method(&'static str),
}

/// Declare the vtable structs of COM interfaces, and `IFACE_TYPES` with the fields of each one.
macro_rules! interfaces {
    ($(
        pub struct $name:ident {
            $($field:ident: $type:ident),* $(,)?
        }
    )*) => {
        $crate::emu_struct! {
            $(pub struct $name { $($field: $type),* })*
        }

        pub const IFACE_TYPES: &[(&str, &[InterfaceField])] =
            &[$((stringify!($name), &[$(interfaces!(@field $field $type)),*])),*];
    };
    (@field $field:ident Ptr) => { InterfaceField::Method(stringify!($field)) };
    (@field $field:ident $type:ident) => { InterfaceField::Interface(stringify!($type)) };
}

interfaces! {
    pub struct IUnknown {
        QueryInterface: Ptr,
        AddRef: Ptr,
        Release: Ptr,
    }

    pub struct IMalloc {
        IUnknown: IUnknown,
        Alloc: Ptr,
        Realloc: Ptr,
        Free: Ptr,
        GetSize: Ptr,
        DidAlloc: Ptr,
        HeapMinimize: Ptr,
    }

    pub struct IWbemLocator {
        IUnknown: IUnknown,
        ConnectServer: Ptr,
    }

    pub struct IWbemServices {
        IUnknown: IUnknown,
        OpenNamespace: Ptr,
        CancelAsyncCall: Ptr,
        QueryObjectSink: Ptr,
        GetObject: Ptr,
        GetObjectAsync: Ptr,
        PutClass: Ptr,
        PutClassAsync: Ptr,
        DeleteClass: Ptr,
        DeleteClassAsync: Ptr,
        CreateClassEnum: Ptr,
        CreateClassEnumAsync: Ptr,
        PutInstance: Ptr,
        PutInstanceAsync: Ptr,
        DeleteInstance: Ptr,
        DeleteInstanceAsync: Ptr,
        CreateInstanceEnum: Ptr,
        CreateInstanceEnumAsync: Ptr,
        ExecQuery: Ptr,
        ExecQueryAsync: Ptr,
        ExecNotificationQuery: Ptr,
        ExecNotificationQueryAsync: Ptr,
        ExecMethod: Ptr,
        ExecMethodAsync: Ptr,
    }

    pub struct IWbemContext {
        IUnknown: IUnknown,
        Clone: Ptr,
        GetNames: Ptr,
        BeginEnumeration: Ptr,
        Next: Ptr,
        EndEnumeration: Ptr,
        SetValue: Ptr,
        GetValue: Ptr,
        DeleteValue: Ptr,
        DeleteAll: Ptr,
    }
}

/// The vtable of an interface in guest memory.
#[derive(Clone, Debug)]
pub struct ComInterface {
    pub iface: &'static [InterfaceField],
    pub address: u64,
    pub name: String,
}

impl ComInterface {
    pub fn new(iface: &'static [InterfaceField], name: &str) -> Self {
        Self { iface, address: 0, name: name.to_string() }
    }
}

/// Get the size of the vtable of an interface.
pub fn get_vtable_size(iface: &[InterfaceField], ptr_size: usize) -> usize {
    iface
        .iter()
        .map(|field| match field {
            InterfaceField::Interface(name) => {
                get_vtable_size(get_value(IFACE_TYPES, name).unwrap_or_default(), ptr_size)
            }
            InterfaceField::Method(_) => ptr_size,
        })
        .sum()
}

fn get_define_str(define: &str, names: &[(&'static str, &str)]) -> Option<&'static str> {
    names.iter().find(|(_, value)| *value == define).map(|(name, _)| *name)
}

pub fn get_clsid(define: &str) -> Option<&'static str> {
    get_define_str(define, CLSIDS)
}

pub fn get_iid(define: &str) -> Option<&'static str> {
    get_define_str(define, IIDS)
}

/// Get the text of the 16 bytes of a GUID, for example `{00000000-0000-0000-C000-000000000046}`.
pub fn convert_guid_bytes_to_str(guid_bytes: &[u8]) -> Result<String> {
    let Ok(guid) = <[u8; 16]>::try_from(guid_bytes) else {
        bail!(Value, "bytes_le is not a 16-char string");
    };
    let data1 = u32::from_le_bytes([guid[0], guid[1], guid[2], guid[3]]);
    let data2 = u16::from_le_bytes([guid[4], guid[5]]);
    let data3 = u16::from_le_bytes([guid[6], guid[7]]);
    let node: String = guid[10..].iter().map(|byte| format!("{byte:02X}")).collect();
    Ok(format!("{{{data1:08X}-{data2:04X}-{data3:04X}-{:02X}{:02X}-{node}}}", guid[8], guid[9]))
}
