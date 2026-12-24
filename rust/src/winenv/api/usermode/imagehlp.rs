//! The API handlers of imagehlp.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::api::{self, ApiContext},
};

pub struct Imagehlp;

#[api_handler("imagehlp")]
impl Imagehlp {
    // PIMAGE_NT_HEADERS CheckSumMappedFile(PVOID BaseAddress, DWORD FileLength, PDWORD HeaderSum, PDWORD CheckSum);
    #[apihook("CheckSumMappedFile", argc = 4)]
    fn CheckSumMappedFile(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let &[BaseAddress, FileLength, HeaderSum, CheckSum] = argv else { unreachable!() };
        let mut data = emu.mem_read(BaseAddress, FileLength as usize)?;
        data.resize(data.len().next_multiple_of(2), 0);
        let mut calc: i64 = data.as_chunks().0.iter().map(|word| i64::from(u16::from_le_bytes(*word))).sum();
        while calc >> 16 != 0 {
            calc = (calc & 0xFFFF) + (calc >> 16);
        }

        if emu.mem_read_array(BaseAddress)? != *b"MZ" {
            return Ok(0);
        }
        let e_lfanew = emu.read_u32(BaseAddress.wrapping_add(0x3C))?;
        let nt = BaseAddress.wrapping_add(e_lfanew.into());
        if emu.mem_read_array(nt)? != *b"PE\0\0" {
            return Ok(0);
        }
        let stored = emu.read_u32(nt.wrapping_add(24 + 64))?;
        api::write_dword(emu, HeaderSum, stored)?;

        // Remove the stored checksum from the one's complement sum, as Windows does
        for word in [i64::from(stored & 0xFFFF), i64::from(stored >> 16)] {
            if calc & 0xFFFF >= word {
                calc -= word;
            } else {
                calc = ((calc - word) & 0xFFFF) - 1;
            }
        }
        api::write_dword(emu, CheckSum, (calc as u64).wrapping_add(FileLength) as u32)?;
        Ok(nt)
    }
}
