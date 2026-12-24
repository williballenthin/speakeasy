//! The API handlers of ole32.dll.
use std::collections::HashMap;

use crate::{
    bail,
    errors::Result,
    rng::swap_uuid_byte_order,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        codepage::encode_utf16,
        defs::{
            enums::{RPC_C_AUTHN_LEVEL, RPC_C_IMP_LEVEL},
            lookup::{decode, get_value},
            windows::{com as comdefs, windows as windefs},
        },
    },
};

/// The COM initialization of a thread.
#[derive(Clone, Copy)]
struct ComInit {
    count: u32,
    /// The concurrency model, as the COINIT_APARTMENTTHREADED flag.
    model: u64,
}

struct Ole32State {
    /// The COM initialization of each thread, by the object ID of the thread.
    com_init: HashMap<u32, ComInit>,
}

impl ModuleState for Ole32State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { com_init: HashMap::new() }
    }
}

fn get_thread_id(emu: &WindowsEmulator) -> Result<u32> {
    let Some(thread) = emu.get_current_thread() else { bail!(Value, "no thread runs") };
    let id = thread.borrow().id;
    Ok(id)
}

fn co_initialize(emu: &mut WindowsEmulator, model: u64) -> Result<u32> {
    let tid = get_thread_id(emu)?;
    let com_init = &mut get_state::<Ole32State>(emu).com_init;
    let init = com_init.entry(tid).or_insert(ComInit { count: 0, model });
    if init.model != model {
        return Ok(comdefs::RPC_E_CHANGED_MODE);
    }
    init.count += 1;
    Ok(if init.count > 1 { comdefs::S_FALSE } else { windefs::S_OK })
}

fn co_uninitialize(emu: &mut WindowsEmulator) -> Result<()> {
    let tid = get_thread_id(emu)?;
    let com_init = &mut get_state::<Ole32State>(emu).com_init;
    if let Some(init) = com_init.get_mut(&tid) {
        init.count -= 1;
        if init.count == 0 {
            com_init.remove(&tid);
        }
    }
    Ok(())
}

/// Read a GUID as text, for example `{00000000-0000-0000-C000-000000000046}`.
fn read_guid(emu: &mut WindowsEmulator, address: u64) -> Result<String> {
    comdefs::convert_guid_bytes_to_str(&emu.mem_read_array::<16>(address)?)
}

/// Get the bytes of a GUID in memory from its text.
fn get_guid_bytes(guid: &str) -> Result<[u8; 16]> {
    let digits: String = guid.chars().filter(char::is_ascii_hexdigit).collect();
    let Ok(value) = u128::from_str_radix(&digits, 16) else {
        bail!(Value, "badly formed hexadecimal UUID string");
    };
    Ok(swap_uuid_byte_order(value.to_be_bytes()))
}

fn write_null(emu: &mut WindowsEmulator, address: u64) -> Result<()> {
    api::write_ptr(emu, address, 0)
}

/// Allocate a block of the COM task allocator. A size of 0 gives a block too.
pub fn co_task_mem_alloc(emu: &mut WindowsEmulator, size: u64) -> Result<u64> {
    emu.heap_alloc(size.max(1), "CoTaskMemAlloc")
}

/// Change the size of a block of the COM task allocator. A size of 0 frees the block.
pub fn co_task_mem_realloc(emu: &mut WindowsEmulator, address: u64, size: u64) -> Result<u64> {
    if address != 0 && size == 0 {
        api::heap_free(emu, address)?;
        return Ok(0);
    }
    let new = co_task_mem_alloc(emu, size)?;
    if address != 0 {
        let Some(old) = api::heap_size(emu, address) else {
            api::heap_free(emu, new)?;
            return Ok(0);
        };
        let data = emu.mem_read(address, old.min(size) as usize)?;
        api::mem_write(emu, new, &data)?;
        api::heap_free(emu, address)?;
    }
    Ok(new)
}

pub struct Ole32;

#[speakeasy_macros::api_handler("ole32")]
impl Ole32 {
    #[apihook("OleInitialize", argc = 1)]
    fn OleInitialize(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        co_initialize(emu, comdefs::COINIT_APARTMENTTHREADED.into())
    }

    #[apihook("OleUninitialize", argc = 0)]
    fn OleUninitialize(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        co_uninitialize(emu)
    }

    #[apihook("CoInitialize", argc = 1)]
    fn CoInitialize(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        co_initialize(emu, comdefs::COINIT_APARTMENTTHREADED.into())
    }

    #[apihook("CoInitializeEx", argc = 2)]
    fn CoInitializeEx(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_pvReserved, dwCoInit] = argv else { unreachable!() };
        co_initialize(emu, dwCoInit & u64::from(comdefs::COINIT_APARTMENTTHREADED))
    }

    #[apihook("CoUninitialize", argc = 0)]
    fn CoUninitialize(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        co_uninitialize(emu)
    }

    #[apihook("CoInitializeSecurity", argc = 9)]
    fn CoInitializeSecurity(_emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        ctx.arg("dwAuthnLevel").set_display(decode(&RPC_C_AUTHN_LEVEL::TABLE, argv[4]));
        ctx.arg("dwImpLevel").set_display(decode(&RPC_C_IMP_LEVEL::TABLE, argv[5]));
        Ok(windefs::S_OK)
    }

    #[apihook("CoCreateInstance", argc = 5)]
    fn CoCreateInstance(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[rclsid, _pUnkOuter, _dwClsContext, riid, ppv] = argv else { unreachable!() };

        let clsid = read_guid(emu, rclsid)?;
        let rv = if let Some(clsid_name) = comdefs::get_clsid(&clsid) {
            ctx.arg("rclsid").set_display(clsid_name);
            let iid = read_guid(emu, riid)?;
            if let Some(iid_name) = comdefs::get_iid(&iid) {
                ctx.arg("riid").set_display(iid_name);
                if ppv != 0 {
                    let ci = emu.get_com_interface(&iid_name.replace("IID_", ""))?;
                    let pv = emu.mem_alloc(emu.ptr_size as u64, &format!("emu.COM.pv_{iid_name}"))?;
                    api::write_ptr(emu, pv, ci.address)?;
                    api::write_ptr(emu, ppv, pv)?;
                }
                return Ok(windefs::S_OK);
            }
            log::info!("Unsupported COM IID {iid}");
            comdefs::E_NOINTERFACE
        } else {
            log::info!("Unsupported COM CLSID {clsid}");
            comdefs::REGDB_E_CLASSNOTREG
        };

        if ppv != 0 {
            write_null(emu, ppv)?;
        }
        Ok(rv)
    }

    /// The emulator has no monikers, so every name fails to parse.
    #[apihook("CoGetObject", argc = 4)]
    fn CoGetObject(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pszName, _pBindOptions, _riid, ppv] = argv else { unreachable!() };
        if pszName != 0 {
            ctx.arg("pszName").set_display(api::read_wide_string(emu, pszName)?);
        }
        if ppv != 0 {
            write_null(emu, ppv)?;
        }
        Ok(comdefs::MK_E_SYNTAX)
    }

    #[apihook("CoSetProxyBlanket", argc = 8)]
    fn CoSetProxyBlanket(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::S_OK)
    }

    #[apihook("StringFromCLSID", argc = 2)]
    fn StringFromCLSID(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[rclsid, lplpsz] = argv else { unreachable!() };
        let u = read_guid(emu, rclsid)?;
        ctx.arg("lplpsz").set_display(&u);
        let u = encode_utf16(&(u + "\0"));

        let ptr = emu.mem_alloc(u.len() as u64, "api.StringFromCLSID")?;
        api::mem_write(emu, ptr, &u)?;

        if lplpsz != 0 {
            api::write_ptr(emu, lplpsz, ptr)?;
        }
        Ok(windefs::S_OK)
    }

    #[apihook("CLSIDFromProgID", argc = 2)]
    fn CLSIDFromProgID(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lpszProgID, lpclsid] = argv else { unreachable!() };

        let progid = if lpszProgID != 0 { api::read_wide_string(emu, lpszProgID)? } else { String::new() };
        let Some(clsid) = get_value(comdefs::PROGID_CLSIDS, &*progid.to_lowercase()) else {
            api::mem_write(emu, lpclsid, &[0; 16])?;
            return Ok(comdefs::CO_E_CLASSSTRING);
        };

        api::mem_write(emu, lpclsid, &get_guid_bytes(clsid)?)?;
        ctx.arg("lpclsid").set_display(clsid);
        Ok(windefs::S_OK)
    }

    #[apihook("CLSIDFromProgIDEx", argc = 2)]
    fn CLSIDFromProgIDEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::CLSIDFromProgID(emu, argv, ctx)
    }

    #[apihook("StringFromGUID2", argc = 3)]
    fn StringFromGUID2(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<usize> {
        let &[rguid, lpsz, cchMax] = argv else { unreachable!() };
        let u = read_guid(emu, rguid)?;
        let size = u.len() + 1;
        if cchMax < size as u64 {
            return Ok(0);
        }
        api::write_wide_string(emu, &u, lpsz)?;
        ctx.arg("lpsz").set_display(&u);
        Ok(size)
    }

    #[apihook("CoTaskMemAlloc", argc = 1)]
    fn CoTaskMemAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        co_task_mem_alloc(emu, argv[0])
    }

    #[apihook("CoTaskMemRealloc", argc = 2)]
    fn CoTaskMemRealloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[pv, cb] = argv else { unreachable!() };
        co_task_mem_realloc(emu, pv, cb)
    }

    #[apihook("CoTaskMemFree", argc = 1)]
    fn CoTaskMemFree(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[pv] = argv else { unreachable!() };
        if pv != 0 {
            api::heap_free(emu, pv)?;
        }
        Ok(())
    }

    #[apihook("CoCreateGuid", argc = 1)]
    fn CoCreateGuid(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pguid] = argv else { unreachable!() };
        if pguid == 0 {
            return Ok(windefs::E_INVALIDARG);
        }
        let guid = swap_uuid_byte_order(emu.rng.uuid4()?);
        api::mem_write(emu, pguid, &guid)?;
        Ok(windefs::S_OK)
    }
}
