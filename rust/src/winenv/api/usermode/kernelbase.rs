//! The API handlers of kernelbase.dll.
use speakeasy_macros::api_handler;

use crate::{errors::Result, windows::winemu::WindowsEmulator, winenv::api::api::ApiContext};

pub struct Kernelbase;

#[api_handler("kernelbase")]
impl Kernelbase {
    #[apihook("LogStagedFeatureUsage", argc = 3)]
    fn LogStagedFeatureUsage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }
}
