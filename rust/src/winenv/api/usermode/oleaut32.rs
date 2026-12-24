//! The API handlers of oleaut32.dll.
use crate::{
    errors::{EmuError, Result},
    memmgr::MapOptions,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        codepage::{decode_utf16, encode_utf16},
    },
};

/// Allocate a BSTR with `size` bytes of characters from `source`. A NULL source gives zeros.
///
/// Returns 0 if the size does not fit in the length prefix or if there is not enough memory.
fn alloc_bstr(emu: &mut WindowsEmulator, source: u64, size: u64) -> Result<u64> {
    let Ok(prefix) = u32::try_from(size) else { return Ok(0) };
    let address = match emu.mem_map(size + 6, MapOptions::default()) {
        Err(EmuError::OutOfMemory(_)) => return Ok(0),
        result => result?,
    };
    let characters = if source != 0 { emu.mem_read(source, size as usize)? } else { vec![0; size as usize] };
    api::mem_write(emu, address, &[&prefix.to_le_bytes(), characters.as_slice(), &[0, 0]].concat())?;
    Ok(address + 4)
}

/// Show the characters of a new BSTR as the argument `arg`.
fn show_characters(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    arg: &str,
    bstr: u64,
    size: u64,
) -> Result<()> {
    if bstr != 0 {
        ctx.arg(arg).set_display(decode_utf16(&emu.mem_read(bstr, size as usize)?));
    }
    Ok(())
}

fn read_bstr_size(emu: &mut WindowsEmulator, bstr: u64) -> Result<u32> {
    if bstr == 0 { Ok(0) } else { emu.read_u32(bstr.wrapping_sub(4)) }
}

pub struct OleAut32;

#[speakeasy_macros::api_handler("oleaut32")]
impl OleAut32 {
    #[apihook("SysAllocString", argc = 1, ordinal = 2)]
    fn SysAllocString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[psz] = argv else { unreachable!() };
        if psz == 0 {
            return Ok(0);
        }
        let alloc_str = api::read_wide_string(emu, psz)?;
        ctx.arg("psz").set_display(&alloc_str);
        alloc_bstr(emu, psz, encode_utf16(&alloc_str).len() as u64)
    }

    #[apihook("SysAllocStringLen", argc = 2, ordinal = 4)]
    fn SysAllocStringLen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strIn, ui] = argv else { unreachable!() };
        let size = u64::from(ui as u32) * 2;
        let bstr = alloc_bstr(emu, strIn, size)?;
        if strIn != 0 {
            show_characters(emu, ctx, "strIn", bstr, size)?;
        }
        Ok(bstr)
    }

    #[apihook("SysAllocStringByteLen", argc = 2, ordinal = 150)]
    fn SysAllocStringByteLen(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[psz, len] = argv else { unreachable!() };
        alloc_bstr(emu, psz, u64::from(len as u32))
    }

    #[apihook("SysReAllocStringLen", argc = 3, ordinal = 5)]
    fn SysReAllocStringLen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pbstr, psz, len] = argv else { unreachable!() };
        if pbstr == 0 {
            return Ok(false);
        }
        let size = u64::from(len as u32) * 2;
        let bstr = alloc_bstr(emu, psz, size)?;
        if bstr == 0 {
            return Ok(false);
        }
        if psz != 0 {
            show_characters(emu, ctx, "psz", bstr, size)?;
        }
        api::write_ptr(emu, pbstr, bstr)?;
        Ok(true)
    }

    #[apihook("SysFreeString", argc = 1, ordinal = 6)]
    fn SysFreeString(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<()> {
        let &[bstrString] = argv else { unreachable!() };
        if bstrString != 0 {
            ctx.arg("bstrString").set_display(api::read_wide_string(emu, bstrString)?);
        }
        Ok(())
    }

    #[apihook("SysStringLen", argc = 1, ordinal = 7)]
    fn SysStringLen(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(read_bstr_size(emu, argv[0])? / 2)
    }

    #[apihook("SysStringByteLen", argc = 1, ordinal = 149)]
    fn SysStringByteLen(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        read_bstr_size(emu, argv[0])
    }

    #[apihook("VariantInit", argc = 1, ordinal = 8)]
    fn VariantInit(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        let &[pvarg] = argv else { unreachable!() };
        if pvarg != 0 {
            let size = if emu.ptr_size == 8 { 0x18 } else { 0x10 };
            api::mem_write(emu, pvarg, &vec![0; size])?;
        }
        Ok(())
    }
}
