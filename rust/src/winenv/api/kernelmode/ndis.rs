//! The API handlers of ndis.sys, the Network Driver Interface Specification for network cards.
use std::collections::{HashMap, HashSet};

use speakeasy_macros::api_handler;

use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        defs::{ndis::ndis, nt::ddk},
    },
};

const NDIS_STATUS_FAILURE: u32 = 0xC0000001;
const NDIS_STATUS_SUCCESS: u32 = 0x00000000;

#[derive(Default)]
struct NdisState {
    wrappers: HashSet<u64>,
    /// The characteristics of the miniport drivers, by handle.
    drivers: HashMap<u64, Vec<u8>>,
    /// The characteristics of the protocols, by handle.
    protocols: HashMap<u64, Vec<u8>>,
}

impl ModuleState for NdisState {
    fn new(_: &WindowsEmulator) -> Self {
        Self::default()
    }
}

/// Get the text of a pool tag, or its hex number if its bytes are not UTF-8.
fn convert_pool_tag(tag: u64) -> String {
    if tag == 0 {
        return "0x00".to_owned();
    }
    let bytes = u32::try_from(tag).ok().map(|tag| tag.to_le_bytes().to_vec());
    bytes.and_then(|bytes| String::from_utf8(bytes).ok()).unwrap_or_else(|| format!("0x{tag:x}"))
}

pub struct Ndis;

#[api_handler("ndis")]
impl Ndis {
    #[apihook("NdisGetVersion", argc = 0)]
    fn NdisGetVersion(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let osver = &emu.config.system.os_ver;
        let (major, minor) = (osver.major.unwrap_or(0), osver.minor.unwrap_or(0));

        let ndis_major = if major >= 6 { 6 } else { 5 };
        let ndis_minor = if major >= 10 { 0x51 } else { u32::from(minor >= 1) };

        Ok((ndis_major << 16) | ndis_minor)
    }

    #[apihook("NdisGetRoutineAddress", argc = 1)]
    fn NdisGetRoutineAddress(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[NdisRoutineName] = argv else { unreachable!() };
        let name = api::read_unicode_string(emu, NdisRoutineName)?;

        let addr = emu.get_proc("ndis", &name.as_str().into())?;
        ctx.args.at(0).set_display(name);
        Ok(addr)
    }

    #[apihook("NdisMRegisterMiniportDriver", argc = 5)]
    fn NdisMRegisterMiniportDriver(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[
            _DriverObject,
            _RegistryPath,
            _MiniportDriverContext,
            _MiniportDriverCharacteristics,
            NdisMiniportDriverHandle,
        ] = argv
        else {
            unreachable!()
        };

        if NdisMiniportDriverHandle != 0 {
            let hnd = emu.handle_allocator.allocate_handle();
            api::write_ptr(emu, NdisMiniportDriverHandle, hnd)?;
        }
        Ok(NDIS_STATUS_SUCCESS)
    }

    #[apihook("NdisInitializeWrapper", argc = 4)]
    fn NdisInitializeWrapper(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[NdisWrapperHandle, _SystemSpecific1, _SystemSpecific2, _SystemSpecific3] = argv else {
            unreachable!()
        };

        let hnd = emu.handle_allocator.allocate_handle();
        get_state::<NdisState>(emu).wrappers.insert(hnd);
        api::write_ptr(emu, NdisWrapperHandle, hnd)
    }

    #[apihook("NdisTerminateWrapper", argc = 2)]
    fn NdisTerminateWrapper(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisInitializeReadWriteLock", argc = 1)]
    fn NdisInitializeReadWriteLock(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisMRegisterUnloadHandler", argc = 2)]
    fn NdisMRegisterUnloadHandler(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisRegisterProtocol", argc = 4)]
    fn NdisRegisterProtocol(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[Status, NdisProtocolHandle, ProtocolCharacteristics, CharacteristicsLength] = argv else {
            unreachable!()
        };
        let hnd = emu.handle_allocator.allocate_handle();
        let pchr = emu.mem_read(ProtocolCharacteristics, CharacteristicsLength as usize)?;

        get_state::<NdisState>(emu).protocols.insert(hnd, pchr);

        if Status != 0 {
            api::write_dword(emu, Status, NDIS_STATUS_SUCCESS)?;
        }

        if NdisProtocolHandle != 0 {
            api::write_ptr(emu, NdisProtocolHandle, hnd)?;
        }
        Ok(())
    }

    #[apihook("NdisIMRegisterLayeredMiniport", argc = 4)]
    fn NdisIMRegisterLayeredMiniport(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let &[NdisWrapperHandle, MiniportCharacteristics, CharacteristicsLength, DriverHandle] = argv else {
            unreachable!()
        };
        let is_wrapper = get_state::<NdisState>(emu).wrappers.contains(&NdisWrapperHandle);

        let dhnd = emu.handle_allocator.allocate_handle();
        let mpc = emu.mem_read(MiniportCharacteristics, CharacteristicsLength as usize)?;
        get_state::<NdisState>(emu).drivers.insert(dhnd, mpc);

        if DriverHandle != 0 {
            api::write_ptr(emu, DriverHandle, dhnd)?;
        }

        Ok(if is_wrapper { NDIS_STATUS_SUCCESS } else { NDIS_STATUS_FAILURE })
    }

    #[apihook("NdisIMAssociateMiniport", argc = 2)]
    fn NdisIMAssociateMiniport(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisAllocateGenericObject", argc = 3)]
    fn NdisAllocateGenericObject(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[DriverObject, Tag, Size] = argv else { unreachable!() };

        let stag = convert_pool_tag(Tag);
        ctx.args.at(1).set_display(&stag);

        let mut go = ndis::NDIS_GENERIC_OBJECT::new(emu.ptr_size);
        go.DriverObject = DriverObject;

        let total = Size.saturating_add(go.sizeof() as u64);
        let ptr = emu.mem_alloc(total, &format!("api.struct.NDIS_GENERIC_OBJECT.{stag}"))?;
        api::mem_write(emu, ptr, &go.get_bytes())?;

        Ok(ptr)
    }

    #[apihook("NdisAllocateMemoryWithTag", argc = 3)]
    fn NdisAllocateMemoryWithTag(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[VirtualAddress, Length, Tag] = argv else { unreachable!() };

        let stag = convert_pool_tag(Tag);
        ctx.args.at(2).set_display(&stag);

        let ptr = emu.mem_alloc(Length, &format!("api.ndis_pool.{stag}"))?;
        api::write_ptr(emu, VirtualAddress, ptr)?;

        Ok(ddk::STATUS_SUCCESS)
    }

    #[apihook("NdisAllocateNetBufferListPool", argc = 2)]
    fn NdisAllocateNetBufferListPool(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_NdisHandle, Parameters] = argv else { unreachable!() };

        let mut params = ndis::NET_BUFFER_LIST_POOL_PARAMETERS::new(emu.ptr_size);
        emu.mem_cast(&mut params, Parameters)?;

        let mut nbl = ndis::NET_BUFFER_LIST::new(emu.ptr_size);

        if params.fAllocateNetBuffer != 0 {
            let net_buf = ndis::NET_BUFFER::new(emu.ptr_size);
            let nb_ptr = emu.mem_alloc(net_buf.sizeof() as u64, "api.struct.NET_BUFFER")?;
            nbl.FirstNetBuffer = nb_ptr;

            api::mem_write(emu, nb_ptr, &net_buf.get_bytes())?;
        }

        let nbl_ptr = emu.mem_alloc(nbl.sizeof() as u64, "api.struct.NET_BUFFER_LIST")?;
        api::mem_write(emu, nbl_ptr, &nbl.get_bytes())?;

        Ok(nbl_ptr)
    }

    #[apihook("NdisFreeNetBufferListPool", argc = 1)]
    fn NdisFreeNetBufferListPool(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisFreeMemory", argc = 3)]
    fn NdisFreeMemory(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("NdisFreeGenericObject", argc = 1)]
    fn NdisFreeGenericObject(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }
}
