//! The API handlers of oleaut32.dll.
use crate::{
    bail,
    errors::Result,
    memmgr::MapOptions,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        codepage::{decode_utf16, encode_utf16},
    },
};

/// Allocate a BSTR for `size` bytes of characters, and return the address of its length prefix.
fn alloc_bstr(emu: &mut WindowsEmulator, size: u64) -> Result<u64> {
    emu.mem_map(size.saturating_add(6), MapOptions::default())
}

/// Write the length prefix of a BSTR, its characters and its terminator. Without characters, write only the prefix.
///
/// # Errors
/// `Value`: if the size does not fit in the prefix.
fn write_bstr(emu: &mut WindowsEmulator, address: u64, size: u64, characters: Option<&[u8]>) -> Result<()> {
    let Ok(size) = u32::try_from(size) else { bail!(Value, "argument out of range") };
    let mut data = size.to_le_bytes().to_vec();
    if let Some(characters) = characters {
        data.extend_from_slice(characters);
        data.extend_from_slice(&[0, 0]);
    }
    api::mem_write(emu, address, &data)
}

/// Read the characters for a BSTR and show them as the argument `arg`.
fn read_characters(
    emu: &mut WindowsEmulator,
    address: u64,
    size: u64,
    ctx: &ApiContext,
    arg: &str,
) -> Result<Vec<u8>> {
    let ws = emu.mem_read(address, size as usize)?;
    ctx.arg(arg).set_display(decode_utf16(&ws));
    Ok(ws)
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
        let ws = encode_utf16(&alloc_str);
        let size = ws.len() as u64;
        let bstr = alloc_bstr(emu, size)?;
        write_bstr(emu, bstr, size, Some(&ws))?;
        Ok(bstr + 4)
    }

    #[apihook("SysAllocStringLen", argc = 2, ordinal = 4)]
    fn SysAllocStringLen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[strIn, ui] = argv else { unreachable!() };
        let size = ui.saturating_mul(2);
        let bstr = alloc_bstr(emu, size)?;
        let ws = if strIn != 0 { Some(read_characters(emu, strIn, size, ctx, "strIn")?) } else { None };
        write_bstr(emu, bstr, size, ws.as_deref())?;
        Ok(bstr + 4)
    }

    #[apihook("SysAllocStringByteLen", argc = 2, ordinal = 150)]
    fn SysAllocStringByteLen(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[psz, len] = argv else { unreachable!() };
        let data = if psz != 0 { Some(emu.mem_read(psz, len as usize)?) } else { None };
        let bstr = alloc_bstr(emu, len)?;
        let data = data.unwrap_or_else(|| vec![0; len as usize]);
        write_bstr(emu, bstr, len, Some(&data))?;
        Ok(bstr + 4)
    }

    #[apihook("SysReAllocStringLen", argc = 3, ordinal = 5)]
    fn SysReAllocStringLen(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pbstr, psz, len] = argv else { unreachable!() };
        if pbstr == 0 {
            return Ok(0);
        }
        let size = len.saturating_mul(2);
        let ws = if psz != 0 { Some(read_characters(emu, psz, size, ctx, "psz")?) } else { None };
        let bstr = alloc_bstr(emu, size)?;
        let ws = ws.unwrap_or_else(|| vec![0; size as usize]);
        write_bstr(emu, bstr, size, Some(&ws))?;
        api::write_ptr(emu, pbstr, bstr + 4)?;
        Ok(1)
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
