//! The API handlers of setupapi.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{api::api::ApiContext, defs::windows::windows as windefs},
};

pub struct SetupApi;

#[api_handler("setupapi")]
impl SetupApi {
    // BOOL SetupDiEnumDeviceInfo(HDEVINFO DeviceInfoSet, DWORD MemberIndex, PSP_DEVINFO_DATA DeviceInfoData);
    #[apihook("SetupDiEnumDeviceInfo", argc = 3)]
    fn SetupDiEnumDeviceInfo(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        emu.set_last_error(windefs::ERROR_NO_MORE_ITEMS)?;
        Ok(false)
    }

    // BOOL SetupDiEnumDeviceInterfaces(HDEVINFO DeviceInfoSet, PSP_DEVINFO_DATA DeviceInfoData,
    //     const GUID *InterfaceClassGuid, DWORD MemberIndex, PSP_DEVICE_INTERFACE_DATA DeviceInterfaceData);
    #[apihook("SetupDiEnumDeviceInterfaces", argc = 5)]
    fn SetupDiEnumDeviceInterfaces(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<bool> {
        emu.set_last_error(windefs::ERROR_NO_MORE_ITEMS)?;
        Ok(false)
    }
}
