//! The API handlers of fwpkclnt.sys, the driver of the Windows Filtering Platform, for example for packet filters.
use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;
use speakeasy_macros::api_handler;

use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    rng::swap_uuid_byte_order,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        defs::{nt::ddk, wfp::fwpmtypes as fwp},
    },
};

const FWP_E_NOT_FOUND: u32 = 0x80320008;
const FWP_E_CALLOUT_NOT_FOUND: u32 = 0x80320001;
const FWP_E_SUBLAYER_NOT_FOUND: u32 = 0x80320007;

/// The bytes of a GUID structure in memory.
type Guid = [u8; 16];

/// A sublayer of the filter engine.
#[derive(Debug)]
pub struct SubLayer {
    pub name: String,
    pub desc: String,
    pub weight: u16,
    pub provkey: Guid,
}

/// A callout driver function set.
#[derive(Debug)]
pub struct Callout {
    pub key: Guid,
    pub flags: u32,
    pub classify_fn: u64,
    pub notify_fn: u64,
    pub delete_fn: u64,
    pub name: String,
    pub desc: String,
}

/// A filter of the filter engine.
#[derive(Debug)]
pub struct Filter {
    pub name: String,
    pub desc: String,
    pub key: Guid,
}

#[derive(Default)]
struct FwpkclntState {
    sessions: HashSet<u64>,
    injections: HashSet<u64>,
    sublayers: HashMap<Guid, SubLayer>,
    callouts: IndexMap<u64, Callout>,
    filters: HashMap<u64, Filter>,
}

impl ModuleState for FwpkclntState {
    fn new(_: &WindowsEmulator) -> Self {
        Self::default()
    }
}

fn new_session(emu: &mut WindowsEmulator) -> u64 {
    let handle = emu.handle_allocator.allocate_handle();
    get_state::<FwpkclntState>(emu).sessions.insert(handle);
    handle
}

fn new_injection(emu: &mut WindowsEmulator) -> u64 {
    let handle = emu.handle_allocator.allocate_handle();
    get_state::<FwpkclntState>(emu).injections.insert(handle);
    handle
}

fn new_filter(emu: &mut WindowsEmulator, name: String, desc: String, key: Guid) -> u64 {
    let handle = emu.handle_allocator.allocate_handle();
    get_state::<FwpkclntState>(emu).filters.insert(handle, Filter { name, desc, key });
    handle
}

/// Get a key of the caller, or a random key if all bytes of the key are zero.
fn get_or_create_key(emu: &mut WindowsEmulator, key: Guid) -> Result<Guid> {
    if key == Guid::default() { emu.rng.uuid4().map(swap_uuid_byte_order) } else { Ok(key) }
}

fn get_guid_bytes(guid: &fwp::GUID) -> Guid {
    guid.get_bytes().try_into().expect("a GUID has 16 bytes")
}

/// Read the name and the description of FWPM_DISPLAY_DATA0. A NULL pointer gives an empty text.
fn read_display_data(
    emu: &mut WindowsEmulator,
    display_data: &fwp::FWPM_DISPLAY_DATA0,
) -> Result<(String, String)> {
    let mut read = |address: u64| {
        if address != 0 { api::read_wide_string(emu, address) } else { Ok(String::new()) }
    };
    Ok((read(display_data.name)?, read(display_data.description)?))
}

pub struct Fwpkclnt;

#[api_handler("fwpkclnt")]
impl Fwpkclnt {
    #[apihook("FwpmEngineOpen0", argc = 5)]
    fn FwpmEngineOpen0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_serverName, _authnService, _authIdentity, _session, engineHandle] = argv else {
            unreachable!()
        };

        let hnd = new_session(emu);

        api::write_ptr(emu, engineHandle, hnd)?;

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpsInjectionHandleCreate0", argc = 3)]
    fn FwpsInjectionHandleCreate0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_addressFamily, _flags, injectionHandle] = argv else { unreachable!() };

        let hnd = new_injection(emu);

        api::write_ptr(emu, injectionHandle, hnd)?;

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpmSubLayerAdd0", argc = 3)]
    fn FwpmSubLayerAdd0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_engineHandle, subLayer, _sd] = argv else { unreachable!() };

        let mut layer = fwp::FWPM_SUBLAYER0::new(emu.ptr_size);
        emu.mem_cast(&mut layer, subLayer)?;
        let (name, desc) = read_display_data(emu, &layer.displayData)?;

        let subkey = get_or_create_key(emu, get_guid_bytes(&layer.subLayerKey))?;

        let provkey =
            if layer.providerKey != 0 { emu.mem_read_array(layer.providerKey)? } else { Guid::default() };
        let provkey = get_or_create_key(emu, provkey)?;

        let layer = SubLayer { name, desc, weight: 0, provkey };
        get_state::<FwpkclntState>(emu).sublayers.insert(subkey, layer);

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpsCalloutRegister1", argc = 3)]
    fn FwpsCalloutRegister1(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_deviceObject, callout, calloutId] = argv else { unreachable!() };

        let cid = emu.handle_allocator.allocate_handle();

        let mut fwps_callout = fwp::FWPS_CALLOUT1::new(emu.ptr_size);
        emu.mem_cast(&mut fwps_callout, callout)?;

        let key = get_or_create_key(emu, get_guid_bytes(&fwps_callout.calloutKey))?;

        let co = Callout {
            key,
            flags: fwps_callout.flags,
            classify_fn: fwps_callout.classifyFn,
            notify_fn: fwps_callout.notifyFn,
            delete_fn: fwps_callout.flowDeleteFn,
            name: String::new(),
            desc: String::new(),
        };

        get_state::<FwpkclntState>(emu).callouts.insert(cid, co);

        if calloutId != 0 {
            api::write_dword(emu, calloutId, cid as u32)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpmCalloutAdd0", argc = 4)]
    fn FwpmCalloutAdd0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_engineHandle, callout, _sd, id] = argv else { unreachable!() };

        let mut fwpm_callout = fwp::FWPM_CALLOUT0::new(emu.ptr_size);
        emu.mem_cast(&mut fwpm_callout, callout)?;
        let (name, desc) = read_display_data(emu, &fwpm_callout.displayData)?;

        let co_key = get_or_create_key(emu, get_guid_bytes(&fwpm_callout.calloutKey))?;

        let mut cid = 0;
        for (handle, co) in &mut get_state::<FwpkclntState>(emu).callouts {
            if co.key == co_key {
                cid = *handle;
                co.name.clone_from(&name);
                co.desc.clone_from(&desc);
            }
        }

        if id != 0 {
            api::write_dword(emu, id, cid as u32)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpmFilterAdd0", argc = 4)]
    fn FwpmFilterAdd0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_engineHandle, filter, _sd, id] = argv else { unreachable!() };

        let mut filt = fwp::FWPM_FILTER0::new(emu.ptr_size);
        emu.mem_cast(&mut filt, filter)?;
        let (name, desc) = read_display_data(emu, &filt.displayData)?;

        let flt_key = get_or_create_key(emu, get_guid_bytes(&filt.filterKey))?;

        let fid = new_filter(emu, name, desc, flt_key);
        if id != 0 {
            api::write_qword(emu, id, fid)?;
        }

        Ok(ddk::STATUS_SUCCESS)
    }

    // The id is a value of 64 bits: two stack slots on x86, one register on x64.
    #[apihook("FwpmFilterDeleteById0", argc = 3)]
    fn FwpmFilterDeleteById0(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpmCalloutDeleteById0", argc = 2)]
    fn FwpmCalloutDeleteById0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_engineHandle, id] = argv else { unreachable!() };

        let is_known = get_state::<FwpkclntState>(emu).callouts.contains_key(&id);
        Ok(if is_known { ddk::STATUS_SUCCESS } else { FWP_E_CALLOUT_NOT_FOUND })
    }

    #[apihook("FwpsCalloutUnregisterById0", argc = 1)]
    fn FwpsCalloutUnregisterById0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[calloutId] = argv else { unreachable!() };

        let is_known = get_state::<FwpkclntState>(emu).callouts.contains_key(&calloutId);
        Ok(if is_known { ddk::STATUS_SUCCESS } else { FWP_E_CALLOUT_NOT_FOUND })
    }

    #[apihook("FwpmSubLayerDeleteByKey0", argc = 2)]
    fn FwpmSubLayerDeleteByKey0(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_engineHandle, key] = argv else { unreachable!() };

        let guid: Guid = emu.mem_read_array(key)?;

        let layer = get_state::<FwpkclntState>(emu).sublayers.remove(&guid);
        Ok(if layer.is_some() { ddk::STATUS_SUCCESS } else { FWP_E_SUBLAYER_NOT_FOUND })
    }

    #[apihook("FwpmEngineClose0", argc = 1)]
    fn FwpmEngineClose0(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("FwpsInjectionHandleDestroy0", argc = 1)]
    fn FwpsInjectionHandleDestroy0(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[injectionHandle] = argv else { unreachable!() };

        let is_known = get_state::<FwpkclntState>(emu).injections.contains(&injectionHandle);
        Ok(if is_known { ddk::STATUS_SUCCESS } else { FWP_E_NOT_FOUND })
    }
}
