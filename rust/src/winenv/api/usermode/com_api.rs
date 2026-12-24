//! The methods of the COM interfaces.
//!
//! The first argument of each method is the interface pointer (this).
use super::ole32::{co_task_mem_alloc, co_task_mem_realloc};
use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::{com as comdefs, windows as windefs},
    },
};

pub struct ComApi;

#[speakeasy_macros::api_handler("com_api")]
impl ComApi {
    #[apihook("IUnknown.QueryInterface", argc = 3)]
    fn IUnknown_QueryInterface(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[ptr, riid, ppvObject] = argv else { unreachable!() };
        if ppvObject == 0 {
            return Ok(comdefs::E_POINTER);
        }

        let iid = comdefs::convert_guid_bytes_to_str(emu.mem_read_array(riid)?);
        if let Some(iid_name) = comdefs::get_iid(&iid) {
            ctx.args.at(1).set_display(iid_name);
            api::write_ptr(emu, ppvObject, ptr)?;
            return Ok(windefs::S_OK);
        }

        api::write_ptr(emu, ppvObject, 0)?;
        Ok(comdefs::E_NOINTERFACE)
    }

    /// The emulator does not count references.
    #[apihook("IUnknown.AddRef", argc = 1)]
    fn IUnknown_AddRef(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(1)
    }

    #[apihook("IUnknown.Release", argc = 1)]
    fn IUnknown_Release(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }

    #[apihook("IMalloc.Alloc", argc = 2)]
    fn IMalloc_Alloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_ptr, cb] = argv else { unreachable!() };
        co_task_mem_alloc(emu, cb)
    }

    #[apihook("IMalloc.Realloc", argc = 3)]
    fn IMalloc_Realloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_ptr, pv, cb] = argv else { unreachable!() };
        co_task_mem_realloc(emu, pv, cb)
    }

    #[apihook("IMalloc.Free", argc = 2)]
    fn IMalloc_Free(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[_ptr, pv] = argv else { unreachable!() };
        if pv != 0 {
            api::heap_free(emu, pv)?;
        }
        Ok(())
    }

    #[apihook("IMalloc.GetSize", argc = 2)]
    fn IMalloc_GetSize(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[_ptr, pv] = argv else { unreachable!() };
        let size = if pv != 0 { api::heap_size(emu, pv) } else { None };
        Ok(size.unwrap_or(u64::MAX >> (64 - 8 * emu.ptr_size)))
    }

    #[apihook("IMalloc.DidAlloc", argc = 2)]
    fn IMalloc_DidAlloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_ptr, pv] = argv else { unreachable!() };
        if pv == 0 {
            return Ok(u32::MAX);
        }
        Ok(api::heap_size(emu, pv).is_some().into())
    }

    #[apihook("IMalloc.HeapMinimize", argc = 1)]
    fn IMalloc_HeapMinimize(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("IWbemLocator.ConnectServer", argc = 9)]
    fn IWbemLocator_ConnectServer(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let (strNetworkResource, ppNamespace) = (argv[1], argv[8]);
        ctx.args.at(1).set_display(api::read_wide_string(emu, strNetworkResource)?);

        if ppNamespace != 0 {
            let ci = emu.get_com_interface("IWbemServices")?;
            let pNamespace = emu.mem_alloc(emu.ptr_size as u64, "emu.COM.ppNamespace_IWbemServices")?;
            api::write_ptr(emu, pNamespace, ci.address)?;
            api::write_ptr(emu, ppNamespace, pNamespace)?;
        }

        Ok(windefs::S_OK)
    }

    #[apihook("IWbemServices.GetObject", argc = 6)]
    fn IWbemServices_GetObject(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_ptr, strObjectPath, _lFlags, _pCtx, ppObject, ppCallResult] = argv else { unreachable!() };
        if strObjectPath != 0 {
            ctx.args.at(1).set_display(api::read_wide_string(emu, strObjectPath)?);
        }
        for out in [ppObject, ppCallResult] {
            if out != 0 {
                api::write_ptr(emu, out, 0)?;
            }
        }
        Ok(comdefs::WBEM_E_NOT_FOUND)
    }

    /// The emulator has no WMI data, so each query fails.
    #[apihook("IWbemServices.ExecQuery", argc = 6)]
    fn IWbemServices_ExecQuery(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<i64> {
        let &[_ptr, strQueryLanguage, strQuery, _lFlags, _pCtx, _ppEnum] = argv else { unreachable!() };
        ctx.args.at(1).set_display(api::read_wide_string(emu, strQueryLanguage)?);
        ctx.args.at(2).set_display(api::read_wide_string(emu, strQuery)?);
        Ok(-1)
    }
}
