//! The API handlers of rpcrt4.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    rng::swap_uuid_byte_order,
    windows::{regman::RegData, winemu::WindowsEmulator},
    winenv::{
        api::api::{self, ApiContext},
        defs::{
            enums::REG_VALUE_TYPE::REG_SZ,
            windows::{com as comdefs, windows as windefs},
        },
    },
};

/// Get the text of a GUID structure in memory, such as `00000000-0000-0000-c000-000000000046`.
pub(crate) fn format_guid(guid: [u8; 16]) -> String {
    let digits: String = swap_uuid_byte_order(guid).iter().map(|byte| format!("{byte:02x}")).collect();
    [&digits[..8], &digits[8..12], &digits[12..16], &digits[16..20], &digits[20..]].join("-")
}

fn read_guid_string(emu: &mut WindowsEmulator, addr: u64) -> Result<String> {
    let guid = emu.mem_read_array(addr)?;
    Ok(format!("{{{}}}", format_guid(guid).to_uppercase()))
}

struct ProxyInterface {
    iid: String,
    name: String,
    method_count: u32,
}

/// Read the interfaces of a NULL terminated list of ProxyFileInfo structures.
fn get_proxy_interfaces(emu: &mut WindowsEmulator, mut proxy_file_list: u64) -> Result<Vec<ProxyInterface>> {
    let ptr_size = emu.ptr_size as u64;
    let mut interfaces = Vec::new();
    loop {
        let info = emu.read_ptr(proxy_file_list)?;
        if info == 0 {
            return Ok(interfaces);
        }
        let stubs = emu.read_ptr(info.wrapping_add(ptr_size))?;
        let names = emu.read_ptr(info.wrapping_add(ptr_size * 2))?;
        let table_size = u16::from_le_bytes(emu.mem_read_array(info.wrapping_add(ptr_size * 5))?);
        for i in 0..u64::from(table_size) {
            let stub = emu.read_ptr(stubs.wrapping_add(i * ptr_size))?;
            let iid = emu.read_ptr(stub)?;
            let iid = read_guid_string(emu, iid)?;
            let method_count = emu.read_u32(stub.wrapping_add(ptr_size * 2))?;
            let name_ptr = if names != 0 { emu.read_ptr(names.wrapping_add(i * ptr_size))? } else { 0 };
            let name = if name_ptr != 0 { emu.read_mem_string(name_ptr, 1, 0)? } else { String::new() };
            interfaces.push(ProxyInterface { iid, name, method_count });
        }
        proxy_file_list = proxy_file_list.wrapping_add(ptr_size);
    }
}

/// Create a registry key if it does not exist, and add a string value to it.
fn create_string_value(emu: &mut WindowsEmulator, path: &str, name: &str, data: &str) -> Result<()> {
    let key = emu.regman.create_key(path)?;
    key.borrow_mut().create_value(name, REG_SZ, RegData::Str(data.to_owned()))?;
    Ok(())
}

pub struct RPCRT4;

#[api_handler("rpcrt4")]
impl RPCRT4 {
    #[apihook("UuidCreate", argc = 1)]
    fn UuidCreate(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Uuid] = argv else { unreachable!() };

        if Uuid == 0 {
            return Ok(1);
        }

        let uuid = emu.rng.uuid4()?;
        api::mem_write(emu, Uuid, &swap_uuid_byte_order(uuid))?;

        Ok(0)
    }

    #[apihook("UuidToStringA", argc = 2)]
    fn UuidToStringA(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[Uuid, StringUuid] = argv else { unreachable!() };

        if Uuid == 0 || StringUuid == 0 {
            return Ok(1);
        }

        let string = format!("{}\0", format_guid(emu.mem_read_array(Uuid)?));

        let buf = emu.mem_alloc(string.len() as u64, "api.UuidToStringA")?;
        api::mem_write(emu, buf, string.as_bytes())?;
        api::write_ptr(emu, StringUuid, buf)?;

        Ok(0)
    }

    #[apihook("NdrDllRegisterProxy", argc = 3)]
    fn NdrDllRegisterProxy(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hDll, pProxyFileList, pclsid] = argv else { unreachable!() };

        let interfaces = get_proxy_interfaces(emu, pProxyFileList)?;
        let clsid = if pclsid != 0 {
            read_guid_string(emu, pclsid)?
        } else if let Some(interface) = interfaces.first() {
            interface.iid.clone()
        } else {
            return Ok(windefs::S_OK);
        };

        for ProxyInterface { iid, name, method_count } in &interfaces {
            let path = format!("HKEY_CLASSES_ROOT\\Interface\\{iid}");
            emu.regman.create_key(&path)?;
            if !name.is_empty() {
                create_string_value(emu, &path, "", name)?;
            }
            create_string_value(emu, &format!("{path}\\NumMethods"), "", &method_count.to_string())?;
            create_string_value(emu, &format!("{path}\\ProxyStubClsid32"), "", &clsid)?;
        }

        let path = format!("HKEY_CLASSES_ROOT\\CLSID\\{clsid}");
        create_string_value(emu, &path, "", "PSFactoryBuffer")?;
        if let Some(module) = emu.get_mod_from_addr(hDll) {
            let server = format!("{path}\\InprocServer32");
            let emu_path = module.borrow().emu_path.clone();
            create_string_value(emu, &server, "", &emu_path)?;
            create_string_value(emu, &server, "ThreadingModel", "Both")?;
        }

        Ok(windefs::S_OK)
    }

    #[apihook("NdrDllUnregisterProxy", argc = 3)]
    fn NdrDllUnregisterProxy(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(windefs::S_OK)
    }

    #[apihook("NdrDllGetClassObject", argc = 6)]
    fn NdrDllGetClassObject(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_rclsid, _riid, ppv, _pProxyFileList, _pclsid, _pPSFactoryBuffer] = argv else {
            unreachable!()
        };

        if ppv != 0 {
            api::write_ptr(emu, ppv, 0)?;
        }
        Ok(comdefs::CLASS_E_CLASSNOTAVAILABLE)
    }

    #[apihook("NdrDllCanUnloadNow", argc = 1)]
    fn NdrDllCanUnloadNow(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pPSFactoryBuffer] = argv else { unreachable!() };

        let ref_count = emu.read_u32(pPSFactoryBuffer.wrapping_add(emu.ptr_size as u64))?;
        Ok(if ref_count != 0 { comdefs::S_FALSE } else { windefs::S_OK })
    }
}
