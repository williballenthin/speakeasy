//! Compare the layout of each struct with the layout that `defs/generate.py` recorded.
use serde::Deserialize;
use speakeasy::{
    emu_struct::{EmuStruct, overwrite},
    winenv::defs,
};

/// Name, offset and size.
type Field = (String, usize, usize);

#[derive(Deserialize)]
struct Layout {
    module: String,
    name: String,
    ptr_size: usize,
    /// The constructor parameters after the pointer size.
    arguments: Vec<usize>,
    size: usize,
    fields: Vec<Field>,
}

/// Get the size and the fields of a struct.
fn describe(value: impl EmuStruct) -> (usize, Vec<Field>) {
    let fields = value.fields();
    (value.sizeof(), fields.iter().map(|field| (field.name.to_string(), field.offset, field.size)).collect())
}

/// Create the struct of a layout and describe it. The structs after `;` have one constructor parameter.
macro_rules! describe_struct {
    ($layout:expr, $($module:literal => $path:path { $($name:ident)* $(; $($sized:ident)*)? })*) => {
        match ($layout.module.as_str(), $layout.name.trim_start_matches('_')) {
            $(
                $(($module, stringify!($name)) => {
                    use $path as module;
                    describe(module::$name::new($layout.ptr_size))
                })*
                $($(($module, stringify!($sized)) => {
                    use $path as module;
                    describe(module::$sized::new($layout.ptr_size, $layout.arguments[0]))
                })*)?
            )*
            (module, name) => panic!("{module}.{name} has no Rust struct"),
        }
    };
}

fn describe_rust_struct(layout: &Layout) -> (usize, Vec<Field>) {
    describe_struct! { layout,
        "ndis.ndis" => defs::ndis::ndis {
            NDIS_OBJECT_HEADER NDIS_GENERIC_OBJECT NET_BUFFER_LIST_POOL_PARAMETERS NET_BUFFER_LIST
            NET_BUFFER_DATA NET_BUFFER_HEADER NET_BUFFER
        }
        "nt.ntoskrnl" => defs::nt::ntoskrnl {
            KSYSTEM_TIME TIME_FIELDS SSDT UNICODE_STRING DeviceIoControl IO_PARAMETERS_OTHERS STRING
            SYSTEM_MODULE SYSTEM_BASIC_INFORMATION SYSTEM_TIMEOFDAY_INFORMATION SYSTEM_PROCESS_INFORMATION
            SYSTEM_THREAD_INFORMATION CLIENT_ID MDL KIDTENTRY KIDTENTRY64 ETHREAD EPROCESS DISPATCHER_HEADER
            KEVENT KMUTANT KSEMAPHORE RTL_OSVERSIONINFOW RTL_OSVERSIONINFOEXW IDT KAPC OBJECT_ATTRIBUTES
            FILE_STANDARD_INFORMATION DESCRIPTOR_TABLE DRIVER_OBJECT KDEVICE_QUEUE KDPC WAIT_CONTEXT_BLOCK
            DEVICE_OBJECT_QUEUE DEVICE_OBJECT FILE_OBJECT IO_PARAMETERS IO_STACK_LOCATION IRP_OVERLAY IRP
            IO_STATUS_BLOCK KDEVICE_QUEUE_ENTRY TAIL_OVERLAY_QUEUE TAIL_OVERLAY IRP_TAIL LIST_ENTRY NT_TIB
            TEB PEB PEB_LDR_DATA LDR_DATA_TABLE_ENTRY LARGE_INTEGER CURDIR RTL_USER_PROCESS_PARAMETERS
        }
        "registry.reg" => defs::registry::reg {
            KEY_VALUE_PARTIAL_INFORMATION KEY_VALUE_BASIC_INFORMATION KEY_VALUE_FULL_INFORMATION
        }
        "usb" => defs::usb {
            USB_DEVICE_DESCRIPTOR USB_CONFIGURATION_DESCRIPTOR USB_INTERFACE_DESCRIPTOR
            USB_ENDPOINT_DESCRIPTOR USBD_VERSION_INFORMATION
        }
        "wdf" => defs::wdf {
            WDF_VERSION WDF_BIND_INFO WDF_USB_DEVICE_INFORMATION WDF_DRIVER_CONFIG WDF_COMPONENT_GLOBALS
            WDF_TYPED_CONTEXT_WORKER WDF_USB_PIPE_INFORMATION WDF_PNPPOWER_EVENT_CALLBACKS
            InterfaceDescriptor Interface InterfaceUrb InterfaceTypes
            WDF_USB_INTERFACE_SELECT_SETTING_PARAMS Descriptor Urb SingleInterface MultiInterface Types
            WDF_USB_DEVICE_SELECT_CONFIG_PARAMS WDF_IO_QUEUE_CONFIG WDFFUNCTIONS
        }
        "wfp.fwpmtypes" => defs::wfp::fwpmtypes {
            GUID FWPM_DISPLAY_DATA0 FWP_VALUE0 FWP_BYTE_BLOB FWPM_SUBLAYER0 FWPS_CALLOUT1 FWPM_CALLOUT0
            FWPM_FILTER_CONDITION0 FWPM_ACTION0 FWPM_FILTER0_CONTEXT FWPM_FILTER0
        }
        "windows.advapi32" => defs::windows::advapi32 {
            SERVICE_TABLE_ENTRY
        }
        "windows.com" => defs::windows::com {
            IUnknown IMalloc IWbemLocator IWbemServices IWbemContext
        }
        "windows.gdi32" => defs::windows::gdi32 {
            ; LOGFONT ENUMLOGFONTEX NEWTEXTMETRICEX
        }
        "windows.iphlpapi" => defs::windows::iphlpapi {
            IP_ADAPTER_INFO IP_ADDR_STRING
        }
        "windows.kernel32" => defs::windows::kernel32 {
            THREADENTRY32 PROCESS_INFORMATION MEMORY_BASIC_INFORMATION FILETIME BY_HANDLE_FILE_INFORMATION
            WIN32_FILE_ATTRIBUTE_DATA SYSTEM_INFO SYSTEMTIME STARTUPINFO
            ; PROCESSENTRY32 MODULEENTRY32 WIN32_FIND_DATA OSVERSIONINFO OSVERSIONINFOEX
        }
        "windows.netapi32" => defs::windows::netapi32 {
            WKSTA_INFO_100 WKSTA_INFO_101 WKSTA_INFO_102 STAT_WORKSTATION_0 STAT_SERVER_0
        }
        "windows.shell32" => defs::windows::shell32 {
            SHELLEXECUTEINFOA
        }
        "windows.user32" => defs::windows::user32 {
            MSG CREATESTRUCT LVCOLUMN KBDLLHOOKSTRUCT USEROBJECTFLAGS WNDCLASS WNDCLASSEX
            ; DISPLAY_DEVICE
        }
        "windows.windef" => defs::windows::windef {
            POINT RECT MONITORINFO
        }
        "windows.windows" => defs::windows::windows {
            GUID KSYSTEM_TIME M128A EXCEPTION_REGISTRATION UNICODE_STRING EXCEPTION_POINTERS EH4_SCOPETABLE
            EH4_SCOPETABLE_RECORD EXCEPTION_RECORD FLOATING_SAVE_AREA CONTEXT CONTEXT64
            ; SID
        }
        "wininet" => defs::wininet {
            URL_COMPONENTS
        }
        "winsock.ws2_32" => defs::winsock::ws2_32 {
            WSAData sockaddr sockaddr_in hostent addrinfo
        }
        "wsk" => defs::wsk {
            WSK_PROVIDER_BASIC_DISPATCH WSK_PROVIDER_DATAGRAM_DISPATCH WSK_CLIENT_DISPATCH WSK_CLIENT_NPI
            WSK_PROVIDER_DISPATCH WSK_PROVIDER_NPI
        }
    }
}

#[test]
fn each_struct_has_its_recorded_layout() {
    let layouts: Vec<Layout> = serde_json::from_str(include_str!("defs/layout.json")).unwrap();
    assert!(!layouts.is_empty());
    for mut layout in layouts {
        let (size, mut fields) = describe_rust_struct(&layout);
        // A field of size 0 takes no place in the struct, for example an array that only one pointer size has.
        fields.retain(|field| field.2 != 0);
        layout.fields.retain(|field| field.2 != 0);
        if layout.name == "DESCRIPTOR_TABLE" && layout.ptr_size == 8 {
            layout.fields[0].0 = "Table64".to_string();
        }
        let case = (&layout.module, &layout.name, layout.ptr_size, &layout.arguments);
        assert_eq!((size, fields), (layout.size, layout.fields), "{case:?}");
    }
}

#[test]
fn wsadata_has_its_strings_last_on_x64() {
    use defs::winsock::ws2_32::WSAData;

    for (ptr_size, description, max_sockets) in [(4, 4, 390), (8, 16, 4)] {
        let mut data = WSAData::new(ptr_size);
        data.iMaxSockets = 0x1234;
        overwrite(&mut data.szDescription, b"WinSock 2.0");
        let bytes = data.get_bytes();
        assert_eq!(&bytes[description..description + 12], b"WinSock 2.0\0");
        assert_eq!(bytes[max_sockets..max_sockets + 2], [0x34, 0x12]);
        assert_eq!(WSAData::from_bytes(ptr_size, &bytes), data);
    }
}
