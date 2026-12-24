//! The API handlers of usbd.sys, the USB stack driver.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{api::api::ApiContext, defs::nt::ddk},
};

pub struct Usbd;

#[api_handler("usbd")]
impl Usbd {
    // USBD_STATUS USBD_ValidateConfigurationDescriptor(PUSB_CONFIGURATION_DESCRIPTOR ConfigDesc, ULONG BufferLength,
    //     USHORT Level, PUCHAR *Offset, ULONG Tag);
    #[apihook("USBD_ValidateConfigurationDescriptor", argc = 5)]
    fn USBD_ValidateConfigurationDescriptor(
        _emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        Ok(ddk::STATUS_SUCCESS)
    }
}
