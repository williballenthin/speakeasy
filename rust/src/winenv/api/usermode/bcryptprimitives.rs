//! The API handlers of bcryptprimitives.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Bcryptprimitives;

#[api_handler("bcryptprimitives")]
impl Bcryptprimitives {
    // BOOL ProcessPrng(PBYTE pbData, SIZE_T cbData);
    #[apihook("ProcessPrng", argc = 2)]
    fn ProcessPrng(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[pbData, cbData] = argv else { unreachable!() };
        let data = emu.rng.randbytes(cbData)?;
        emu.mem_write(pbData, &data)?;
        Ok(1)
    }
}
