//! The API handlers of wdfldr.sys, the loader of the Windows Driver Framework.
use std::collections::HashMap;

use speakeasy_macros::api_handler;

use crate::{
    bail,
    emu_struct::EmuStruct,
    errors::Result,
    shared::Shared,
    windows::{handles::HandleTable, regman::RegistryManager, winemu::WindowsEmulator},
    winenv::{
        api::{
            api::{self, ApiContext, ApiHandler},
            state::{ModuleState, get_state},
            usermode::rpcrt4::format_guid,
        },
        arch,
        defs::{
            enums::REG_VALUE_TYPE,
            nt::{ddk, ntoskrnl as ntos},
            usb as usbdefs, wdf,
        },
    },
};

const WDF_FUNCTION_TABLE_NUM_ENTRIES_V1_13: u32 = 438;

#[derive(Debug)]
pub struct WdfDriver {
    pub driver_object_addr: u64,
    pub driver_object: ntos::DRIVER_OBJECT,
    pub reg_path: String,
    /// The configurations of the I/O queues, by handle.
    pub queues: HashMap<u64, Shared<wdf::WDF_IO_QUEUE_CONFIG>>,
}

#[derive(Debug)]
pub struct WdfDevice {
    pub device_object_addr: u64,
    pub device_object: ntos::DEVICE_OBJECT,
}

#[derive(Debug, Default)]
pub struct WdfUsbDevice {
    pub num_interfaces: u32,
    pub config_desc: Option<Vec<u8>>,
}

#[derive(Debug, Default)]
pub struct WdfUsbInterface {
    pub config_desc: Option<Vec<u8>>,
    pub iface_index: u8,
    pub setting_index: u8,
}

#[derive(Debug)]
pub struct WdfUsbPipe {
    pub interface: Shared<WdfUsbInterface>,
    pub index: u8,
}

macro_rules! wdf_objects {
    ($($variant:ident => $type:ty),* $(,)?) => {
        /// An object of a WDF handle.
        #[derive(Clone, Debug)]
        pub enum WdfObject {
            $($variant(Shared<$type>),)*
        }

        $(
            impl TryFrom<WdfObject> for Shared<$type> {
                type Error = ();

                fn try_from(object: WdfObject) -> std::result::Result<Self, ()> {
                    if let WdfObject::$variant(object) = object { Ok(object) } else { Err(()) }
                }
            }
        )*
    };
}

wdf_objects! {
    Driver => WdfDriver,
    Device => WdfDevice,
    Queue => wdf::WDF_IO_QUEUE_CONFIG,
    UsbDevice => WdfUsbDevice,
    UsbInterface => WdfUsbInterface,
    UsbPipe => WdfUsbPipe,
}

struct WdfldrState {
    pnp_device: Option<u64>,
    /// The drivers, by the address of their WDF_DRIVER_GLOBALS.
    wdf_drivers: HashMap<u64, Shared<WdfDriver>>,
    /// WDF objects are not kernel objects, so their handles are in a table of the module.
    handles: HandleTable<WdfObject>,
    /// The context of each pair of an object handle and a context type.
    typed_contexts: HashMap<(u64, u64), u64>,
    func_table_ptr: Option<u64>,
    component_globals: Option<u64>,
}

impl ModuleState for WdfldrState {
    fn new(emu: &WindowsEmulator) -> Self {
        Self {
            pnp_device: None,
            wdf_drivers: HashMap::new(),
            handles: HandleTable::new(emu.handle_allocator.clone()),
            typed_contexts: HashMap::new(),
            func_table_ptr: None,
            component_globals: None,
        }
    }
}

fn get_wdf_state(emu: &mut WindowsEmulator) -> &mut WdfldrState {
    get_state(emu)
}

fn get_driver(emu: &mut WindowsEmulator, driver_globals: u64) -> Option<Shared<WdfDriver>> {
    get_wdf_state(emu).wdf_drivers.get(&driver_globals).cloned()
}

fn get_object<T>(emu: &mut WindowsEmulator, handle: u64) -> Option<Shared<T>>
where
    Shared<T>: TryFrom<WdfObject>,
{
    get_wdf_state(emu).handles.get_as(handle)
}

/// Create a callback for each function of the function table, write the table to `address`, and return its bytes.
fn set_func_table(emu: &mut WindowsEmulator, address: u64) -> Result<Vec<u8>> {
    let func_table = wdf::WDFFUNCTIONS::new(emu.ptr_size);
    let mut table = func_table.get_bytes();
    for field in func_table.fields() {
        if let Some(name) = field.name.strip_prefix("pfn") {
            let callback = emu.add_callback(Wdfldr::NAME, name)?;
            let end = field.offset + field.size;
            table[field.offset..end].copy_from_slice(&callback.to_le_bytes()[..field.size]);
        }
    }
    api::mem_write(emu, address, &table)?;
    Ok(table)
}

type UsbInterface = (usbdefs::USB_INTERFACE_DESCRIPTOR, Vec<usbdefs::USB_ENDPOINT_DESCRIPTOR>);

/// Remove a USB descriptor from the start of `data`.
///
/// # Errors
/// `Value`: if the data is smaller than the descriptor.
fn take_descriptor<T: EmuStruct>(mut descriptor: T, get_length: fn(&T) -> u8, data: &mut &[u8]) -> Result<T> {
    if data.len() < descriptor.sizeof() {
        bail!(
            Value,
            "Buffer size too small ({} instead of at least {} bytes)",
            data.len(),
            descriptor.sizeof()
        );
    }
    descriptor.cast(data);
    *data = &data[usize::from(get_length(&descriptor)).min(data.len())..];
    Ok(descriptor)
}

/// Get the interfaces and their endpoints from a USB configuration descriptor.
///
/// # Errors
/// `Value`: if the descriptor ends before its last interface or endpoint.
fn parse_usb_config(data: Option<&[u8]>) -> Result<Vec<UsbInterface>> {
    let mut interfaces = Vec::new();
    let Some(mut data) = data.filter(|data| !data.is_empty()) else { return Ok(interfaces) };

    let config = take_descriptor(usbdefs::USB_CONFIGURATION_DESCRIPTOR::new(0), |d| d.bLength, &mut data)?;

    for _ in 0..config.bNumInterfaces {
        let interface = take_descriptor(usbdefs::USB_INTERFACE_DESCRIPTOR::new(0), |d| d.bLength, &mut data)?;

        let mut endpoints = Vec::new();
        for _ in 0..interface.bNumEndpoints {
            endpoints.push(take_descriptor(
                usbdefs::USB_ENDPOINT_DESCRIPTOR::new(0),
                |d| d.bLength,
                &mut data,
            )?);
        }

        interfaces.push((interface, endpoints));
    }

    Ok(interfaces)
}

/// Get the interfaces of the configuration that have the number of a WDF interface, and their endpoints.
fn get_matching_interfaces(interface: &Shared<WdfUsbInterface>) -> Result<Vec<UsbInterface>> {
    let interface = interface.borrow();
    let mut interfaces = parse_usb_config(interface.config_desc.as_deref())?;
    interfaces.retain(|(descriptor, _)| descriptor.bInterfaceNumber == interface.iface_index);
    Ok(interfaces)
}

fn get_pipe_type(endpoint: &usbdefs::USB_ENDPOINT_DESCRIPTOR) -> u32 {
    match u32::from(endpoint.bmAttributes) & usbdefs::USB_ENDPOINT_TYPE_MASK {
        usbdefs::USB_ENDPOINT_TYPE_CONTROL => wdf::WDF_USB_PIPE_TYPE::WdfUsbPipeTypeControl,
        usbdefs::USB_ENDPOINT_TYPE_ISOCHRONOUS => wdf::WDF_USB_PIPE_TYPE::WdfUsbPipeTypeIsochronous,
        usbdefs::USB_ENDPOINT_TYPE_BULK => wdf::WDF_USB_PIPE_TYPE::WdfUsbPipeTypeBulk,
        _ => wdf::WDF_USB_PIPE_TYPE::WdfUsbPipeTypeInterrupt,
    }
}

fn write_pipe_information(
    emu: &mut WindowsEmulator,
    address: u64,
    endpoint: &usbdefs::USB_ENDPOINT_DESCRIPTOR,
) -> Result<()> {
    let mut info = wdf::WDF_USB_PIPE_INFORMATION::new(emu.ptr_size);
    emu.mem_cast(&mut info, address)?;
    info.Size = info.sizeof() as u32;
    info.MaximumPacketSize = endpoint.wMaxPacketSize.into();
    info.EndpointAddress = endpoint.bEndpointAddress;
    info.Interval = endpoint.bInterval;
    info.PipeType = get_pipe_type(endpoint);
    api::write_cast(emu, address, &info)
}

pub struct Wdfldr;

#[api_handler("wdfldr")]
impl Wdfldr {
    #[apihook("WdfVersionBind", argc = 4)]
    fn WdfVersionBind(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_DriverObject, _RegistryPath, BindInfo, ComponentGlobals] = argv else { unreachable!() };

        let mut wbi = wdf::WDF_BIND_INFO::new(emu.ptr_size);
        emu.mem_cast(&mut wbi, BindInfo)?;

        let func_table_ptr = match get_wdf_state(emu).func_table_ptr {
            Some(address) => address,
            None => {
                let size = wdf::WDFFUNCTIONS::new(emu.ptr_size).sizeof();
                let address = emu.mem_alloc(size as u64, "api.struct.WDFFUNCTIONS")?;
                get_wdf_state(emu).func_table_ptr = Some(address);
                address
            }
        };

        let component_globals = match get_wdf_state(emu).component_globals {
            Some(address) => address,
            None => {
                let size = wdf::WDF_COMPONENT_GLOBALS::new(emu.ptr_size).sizeof();
                let address = emu.mem_alloc(size as u64, "api.struct.WDF_COMPONENT_GLOBALS")?;
                get_wdf_state(emu).component_globals = Some(address);
                address
            }
        };
        api::write_ptr(emu, ComponentGlobals, component_globals)?;

        let mut table = set_func_table(emu, func_table_ptr)?;

        // KMDF 1.13 and older drivers keep the function table as an array in their own image
        if wbi.FuncCount <= WDF_FUNCTION_TABLE_NUM_ENTRIES_V1_13 {
            table.resize(wbi.FuncCount as usize * emu.ptr_size, 0);
            api::mem_write(emu, wbi.FuncTable, &table)?;
        } else {
            api::write_ptr(emu, wbi.FuncTable, func_table_ptr)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfDriverCreate", argc = 6)]
    fn WdfDriverCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DriverGlobals, DriverObject, RegistryPath, _DriverAttributes, DriverConfig, Driver] = argv
        else {
            unreachable!()
        };

        let reg_path = api::read_unicode_string(emu, RegistryPath)?;
        let mut driver_object = ntos::DRIVER_OBJECT::new(emu.ptr_size);
        emu.mem_cast(&mut driver_object, DriverObject)?;
        let driver = Shared::new(WdfDriver {
            driver_object_addr: DriverObject,
            driver_object,
            reg_path,
            queues: HashMap::new(),
        });

        let state = get_wdf_state(emu);
        state.wdf_drivers.insert(DriverGlobals, driver.clone());

        // WdfGetDriver reads the handle from WDF_DRIVER_GLOBALS.Driver
        let handle = state.handles.new_handle(WdfObject::Driver(driver));
        for out in [DriverGlobals, Driver] {
            if out != 0 {
                api::write_ptr(emu, out, handle)?;
            }
        }

        if DriverConfig != 0 {
            let mut config = wdf::WDF_DRIVER_CONFIG::new(emu.ptr_size);
            emu.mem_cast(&mut config, DriverConfig)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfDeviceInitSetPnpPowerEventCallbacks", argc = 3)]
    fn WdfDeviceInitSetPnpPowerEventCallbacks(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfDeviceInitSetRequestAttributes", argc = 3)]
    fn WdfDeviceInitSetRequestAttributes(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfDeviceInitSetFileObjectConfig", argc = 4)]
    fn WdfDeviceInitSetFileObjectConfig(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfDeviceInitSetIoType", argc = 3)]
    fn WdfDeviceInitSetIoType(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfDeviceCreate", argc = 4)]
    fn WdfDeviceCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DriverGlobals, _DeviceInit, _DeviceAttributes, Device] = argv else { unreachable!() };

        if Device != 0 {
            let device_object = ntos::DEVICE_OBJECT::new(emu.ptr_size);
            let size = device_object.sizeof() as u64;
            let dev = Shared::new(WdfDevice { device_object_addr: 0, device_object });
            let handle = get_wdf_state(emu).handles.new_handle(WdfObject::Device(dev.clone()));
            api::write_ptr(emu, Device, handle)?;

            let address = emu.mem_alloc(size, "api.struct.DEVICE_OBJECT")?;
            dev.borrow_mut().device_object_addr = address;

            if let Some(driver) = get_driver(emu, DriverGlobals) {
                dev.borrow_mut().device_object.DriverObject = driver.borrow().driver_object_addr;
                let data = dev.borrow().device_object.get_bytes();
                api::mem_write(emu, address, &data)?;
            }
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfObjectGetTypedContextWorker", argc = 3, conv = arch::CALL_CONV_FASTCALL)]
    fn WdfObjectGetTypedContextWorker(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_DriverGlobals, Handle, TypeInfo] = argv else { unreachable!() };
        if TypeInfo == 0 {
            return Ok(0);
        }

        let ps = emu.ptr_size as u64;
        let unique = match emu.read_ptr(TypeInfo.wrapping_add(3 * ps))? {
            0 => TypeInfo,
            unique => unique,
        };
        let key = (Handle, unique);
        if let Some(context) = get_wdf_state(emu).typed_contexts.get(&key) {
            return Ok(*context);
        }
        let size = match emu.read_ptr(unique.wrapping_add(2 * ps))? {
            0 => ps,
            size => size,
        };
        let context = emu.mem_alloc(size, "api.struct.WDF_OBJECT_CONTEXT")?;
        get_wdf_state(emu).typed_contexts.insert(key, context);
        Ok(context)
    }

    #[apihook("WdfDriverOpenParametersRegistryKey", argc = 5)]
    fn WdfDriverOpenParametersRegistryKey(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[DriverGlobals, _Driver, _DesiredAccess, _KeyAttributes, Key] = argv else { unreachable!() };

        let reg_path = get_driver(emu, DriverGlobals).map(|driver| driver.borrow().reg_path.clone());
        let hnd = match reg_path.filter(|path| !path.is_empty()) {
            Some(path) => api::reg_open_key(emu, &format!("{path}\\Parameters"), false, 0, 0)?.unwrap_or(0),
            None => 0,
        };

        if Key != 0 {
            api::write_ptr(emu, Key, hnd)?;
        }

        Ok(if hnd != 0 { ddk::STATUS_SUCCESS } else { ddk::STATUS_OBJECT_NAME_NOT_FOUND })
    }

    #[apihook("WdfRegistryQueryULong", argc = 4)]
    fn WdfRegistryQueryULong(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_DriverGlobals, Key, ValueName, Value] = argv else { unreachable!() };

        let Some(wkey) = RegistryManager::get_key(emu, Key) else { return Ok(ddk::STATUS_INVALID_HANDLE) };
        let val_name = api::read_unicode_string(emu, ValueName)?;
        ctx.args.at(2).set_display(&val_name);
        let value = wkey.borrow().get_value(&val_name);
        let Some(value) = value else { return Ok(ddk::STATUS_OBJECT_NAME_NOT_FOUND) };
        if value.borrow().get_type() != REG_VALUE_TYPE::REG_DWORD {
            return Ok(ddk::STATUS_OBJECT_TYPE_MISMATCH);
        }
        let data = value.borrow().get_bytes(2);
        api::mem_write(emu, Value, &data)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfRegistryClose", argc = 2)]
    fn WdfRegistryClose(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfDeviceSetPnpCapabilities", argc = 3)]
    fn WdfDeviceSetPnpCapabilities(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("WdfIoQueueReadyNotify", argc = 4)]
    fn WdfIoQueueReadyNotify(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfDeviceCreateDeviceInterface", argc = 4)]
    fn WdfDeviceCreateDeviceInterface(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_DriverGlobals, _Device, InterfaceClassGUID, ReferenceString] = argv else { unreachable!() };

        if InterfaceClassGUID != 0 {
            let guid = emu.mem_read_array(InterfaceClassGUID)?;
            ctx.args.at(2).set_display(format_guid(guid));
        }

        if ReferenceString != 0 {
            let reference = api::read_unicode_string(emu, ReferenceString)?;
            ctx.args.at(3).set_display(reference);
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfIoQueueCreate", argc = 5)]
    fn WdfIoQueueCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[DriverGlobals, _Device, Config, _QueueAttributes, Queue] = argv else { unreachable!() };

        let mut queue_config = wdf::WDF_IO_QUEUE_CONFIG::new(emu.ptr_size);
        emu.mem_cast(&mut queue_config, Config)?;
        let queue_config = Shared::new(queue_config);

        let Some(driver) = get_driver(emu, DriverGlobals) else {
            return Ok(ddk::STATUS_INVALID_PARAMETER);
        };

        let hnd = get_wdf_state(emu).handles.new_handle(WdfObject::Queue(queue_config.clone()));
        driver.borrow_mut().queues.insert(hnd, queue_config);

        if Queue != 0 {
            api::write_ptr(emu, Queue, hnd)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfDeviceWdmGetAttachedDevice", argc = 2)]
    fn WdfDeviceWdmGetAttachedDevice(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        if let Some(address) = get_wdf_state(emu).pnp_device {
            return Ok(address);
        }
        let size = ntos::DEVICE_OBJECT::new(emu.ptr_size).sizeof();
        let address = emu.mem_alloc(size as u64, "api.struct.DEVICE_OBJECT")?;
        get_wdf_state(emu).pnp_device = Some(address);
        Ok(address)
    }

    #[apihook("WdfUsbTargetDeviceCreateWithParameters", argc = 5)]
    fn WdfUsbTargetDeviceCreateWithParameters(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_DriverGlobals, _Device, _Config, _Attributes, UsbDevice] = argv else { unreachable!() };

        let usb = Shared::new(WdfUsbDevice::default());
        let handle = get_wdf_state(emu).handles.new_handle(WdfObject::UsbDevice(usb));

        api::write_ptr(emu, UsbDevice, handle)?;

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfDeviceWdmGetDeviceObject", argc = 2)]
    fn WdfDeviceWdmGetDeviceObject(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_DriverGlobals, Device] = argv else { unreachable!() };

        let dev = get_object::<WdfDevice>(emu, Device);
        Ok(dev.map_or(0, |dev| dev.borrow().device_object_addr))
    }

    #[apihook("WdfUsbTargetDeviceGetDeviceDescriptor", argc = 3)]
    fn WdfUsbTargetDeviceGetDeviceDescriptor(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        let &[_DriverGlobals, UsbDevice, UsbDeviceDescriptor] = argv else { unreachable!() };

        if get_object::<WdfUsbDevice>(emu, UsbDevice).is_some() {
            let dd = usbdefs::USB_DEVICE_DESCRIPTOR::new(0);
            api::mem_write(emu, UsbDeviceDescriptor, &dd.get_bytes())?;
        }
        Ok(())
    }

    #[apihook("WdfMemoryCreate", argc = 7)]
    fn WdfMemoryCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_DriverGlobals, _Attributes, _PoolType, _PoolTag, BufferSize, Memory, Buffer] = argv else {
            unreachable!()
        };

        let ptr = emu.mem_alloc(BufferSize, "api.struct.WDFMEMORY")?;

        for out in [Memory, Buffer] {
            if out != 0 {
                api::write_ptr(emu, out, ptr)?;
            }
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfUsbTargetDeviceSelectConfig", argc = 4)]
    fn WdfUsbTargetDeviceSelectConfig(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        use wdf::WdfUsbTargetDeviceSelectConfigType::*;
        let &[_DriverGlobals, UsbDevice, _PipeAttributes, Params] = argv else { unreachable!() };

        let mut cfg_params = wdf::WDF_USB_DEVICE_SELECT_CONFIG_PARAMS::new(emu.ptr_size);
        emu.mem_cast(&mut cfg_params, Params)?;

        let Some(dev) = get_object::<WdfUsbDevice>(emu, UsbDevice) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };

        let mut configured_interface = None;
        match cfg_params.Type {
            WdfUsbTargetDeviceSelectConfigTypeSingleInterface => {
                dev.borrow_mut().num_interfaces = 1;
                let config_desc = dev.borrow().config_desc.clone();
                let uf = Shared::new(WdfUsbInterface { config_desc, ..Default::default() });
                let hnd = get_wdf_state(emu).handles.new_handle(WdfObject::UsbInterface(uf));
                configured_interface = Some(hnd);
            }
            WdfUsbTargetDeviceSelectConfigTypeMultiInterface => {
                let interfaces = cfg_params.Types.get_multi_interface();
                dev.borrow_mut().num_interfaces = interfaces.NumberInterfaces.into();
            }
            WdfUsbTargetDeviceSelectConfigTypeInterfacesDescriptor => {
                dev.borrow_mut().num_interfaces = cfg_params.Types.get_descriptor().NumInterfaceDescriptors;
            }
            _ => {}
        }

        api::write_cast(emu, Params, &cfg_params)?;
        if let Some(interface) = configured_interface {
            let offset = cfg_params.offset_of("Types")
                + cfg_params.Types.get_single_interface().offset_of("ConfiguredUsbInterface");
            api::write_ptr(emu, Params.wrapping_add(offset as u64), interface)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    /// The handler gives no descriptor of its own. A hook of the user can write the descriptor to the buffer.
    #[apihook("WdfUsbTargetDeviceRetrieveConfigDescriptor", argc = 4)]
    fn WdfUsbTargetDeviceRetrieveConfigDescriptor(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_DriverGlobals, UsbDevice, ConfigDescriptor, ConfigDescriptorLength] = argv else {
            unreachable!()
        };

        let buf_len = u16::from_le_bytes(emu.mem_read_array(ConfigDescriptorLength)?);
        let mut cd = usbdefs::USB_CONFIGURATION_DESCRIPTOR::new(0);
        let descriptor_size = (cd.sizeof() as u16).to_le_bytes();
        if ConfigDescriptor == 0 {
            let dev = get_object::<WdfUsbDevice>(emu, UsbDevice);
            let config_desc = dev.and_then(|dev| dev.borrow().config_desc.clone());
            let size =
                config_desc.filter(|data| !data.is_empty()).map(|data| (data.len() as u16).to_le_bytes());
            api::mem_write(emu, ConfigDescriptorLength, &size.unwrap_or(descriptor_size))?;
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        }

        emu.mem_cast(&mut cd, ConfigDescriptor)?;
        let Some(dev) = get_object::<WdfUsbDevice>(emu, UsbDevice) else {
            api::mem_write(emu, ConfigDescriptorLength, &descriptor_size)?;
            return Ok(ddk::STATUS_BUFFER_TOO_SMALL);
        };
        if cd.bLength == 0 {
            api::mem_write(emu, ConfigDescriptorLength, &descriptor_size)?;
            api::write_cast(emu, ConfigDescriptor, &cd)?;
        }

        dev.borrow_mut().config_desc = Some(emu.mem_read(ConfigDescriptor, buf_len.into())?);

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfUsbInterfaceSelectSetting", argc = 4)]
    fn WdfUsbInterfaceSelectSetting(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        use wdf::WdfUsbTargetDeviceSelectSettingType::WdfUsbInterfaceSelectSettingTypeSetting;
        let &[_DriverGlobals, UsbInterface, _PipesAttributes, Params] = argv else { unreachable!() };

        let Some(uif) = get_object::<WdfUsbInterface>(emu, UsbInterface) else {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        };
        let mut ifparams = wdf::WDF_USB_INTERFACE_SELECT_SETTING_PARAMS::new(emu.ptr_size);
        emu.mem_cast(&mut ifparams, Params)?;

        if ifparams.Type == WdfUsbInterfaceSelectSettingTypeSetting {
            uif.borrow_mut().setting_index = ifparams.Types.get_interface().SettingIndex;
        }
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfUsbTargetDeviceGetNumInterfaces", argc = 2)]
    fn WdfUsbTargetDeviceGetNumInterfaces(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_DriverGlobals, UsbDevice] = argv else { unreachable!() };

        let dev = get_object::<WdfUsbDevice>(emu, UsbDevice);
        Ok(dev.map_or(0, |dev| dev.borrow().num_interfaces))
    }

    #[apihook("WdfUsbInterfaceGetNumConfiguredPipes", argc = 2)]
    fn WdfUsbInterfaceGetNumConfiguredPipes(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<usize> {
        let &[_DriverGlobals, UsbInterface] = argv else { unreachable!() };

        let Some(uif) = get_object::<WdfUsbInterface>(emu, UsbInterface) else { return Ok(0) };
        let interfaces = get_matching_interfaces(&uif)?;
        Ok(interfaces.first().map_or(0, |(_, endpoints)| endpoints.len()))
    }

    #[apihook("WdfUsbInterfaceGetNumSettings", argc = 2)]
    fn WdfUsbInterfaceGetNumSettings(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<usize> {
        let &[_DriverGlobals, UsbInterface] = argv else { unreachable!() };

        let Some(uif) = get_object::<WdfUsbInterface>(emu, UsbInterface) else { return Ok(0) };
        Ok(get_matching_interfaces(&uif)?.len())
    }

    #[apihook("WdfUsbTargetDeviceRetrieveInformation", argc = 3)]
    fn WdfUsbTargetDeviceRetrieveInformation(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[_DriverGlobals, UsbDevice, Information] = argv else { unreachable!() };

        if get_object::<WdfUsbDevice>(emu, UsbDevice).is_none() {
            return Ok(ddk::STATUS_INVALID_HANDLE);
        }
        let mut info = wdf::WDF_USB_DEVICE_INFORMATION::new(emu.ptr_size);
        emu.mem_cast(&mut info, Information)?;
        info.Size = info.sizeof() as u32;
        info.UsbdVersionInformation.USBDI_Version = 0x600;
        api::write_cast(emu, Information, &info)?;
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("WdfUsbInterfaceGetConfiguredPipe", argc = 4)]
    fn WdfUsbInterfaceGetConfiguredPipe(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_DriverGlobals, UsbInterface, PipeIndex, PipeInfo] = argv else { unreachable!() };
        let index = PipeIndex as u8;

        let Some(uif) = get_object::<WdfUsbInterface>(emu, UsbInterface) else { return Ok(0) };

        for (_, endpoints) in get_matching_interfaces(&uif)? {
            let Some(endpoint) = endpoints.get(usize::from(index)) else { return Ok(0) };
            if PipeInfo != 0 {
                write_pipe_information(emu, PipeInfo, endpoint)?;
            }
        }

        let pipe = Shared::new(WdfUsbPipe { interface: uif, index });
        Ok(get_wdf_state(emu).handles.new_handle(WdfObject::UsbPipe(pipe)))
    }

    #[apihook("WdfUsbTargetPipeGetInformation", argc = 3)]
    fn WdfUsbTargetPipeGetInformation(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        let &[_DriverGlobals, Pipe, PipeInformation] = argv else { unreachable!() };

        let Some(pipe) = get_object::<WdfUsbPipe>(emu, Pipe) else { return Ok(()) };
        let pipe = pipe.borrow();
        let interfaces = get_matching_interfaces(&pipe.interface)?;

        if PipeInformation != 0 {
            for (_, endpoints) in &interfaces {
                let Some(endpoint) = endpoints.get(usize::from(pipe.index)) else { break };
                write_pipe_information(emu, PipeInformation, endpoint)?;
            }
        }
        Ok(())
    }

    #[apihook("WdfUsbInterfaceGetInterfaceNumber", argc = 2)]
    fn WdfUsbInterfaceGetInterfaceNumber(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u8> {
        let &[_DriverGlobals, UsbInterface] = argv else { unreachable!() };

        let uif = get_object::<WdfUsbInterface>(emu, UsbInterface);
        Ok(uif.map_or(0, |uif| uif.borrow().iface_index))
    }
}
