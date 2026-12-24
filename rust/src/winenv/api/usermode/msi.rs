//! The API handlers of msi.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Msi;

#[api_handler("msi")]
impl Msi {
    // UINT MsiDatabaseMergeA(MSIHANDLE hDatabase, MSIHANDLE hDatabaseMerge, LPCSTR szTableName);
    #[apihook("MsiDatabaseMergeA", argc = 3, ordinal = 29)]
    fn MsiDatabaseMergeA(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(0)
    }
}
