//! The API handlers of secur32.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::api::{self, ApiContext},
        arch,
        defs::{
            enums::EXTENDED_NAME_FORMAT,
            lookup::decode,
            windows::{secur32 as sec32defs, windows as windefs},
        },
    },
};

pub struct Secur32;

#[api_handler("secur32")]
impl Secur32 {
    /// The user has a SAM name and a display name, which is the user name. The other formats need a directory service.
    #[apihook("GetUserNameEx", argc = 3, conv = arch::CALL_CONV_STDCALL)]
    fn GetUserNameEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[NameFormat, lpNameBuffer, nSize] = argv else { unreachable!() };

        ctx.arg("NameFormat").set_display(decode(&EXTENDED_NAME_FORMAT::TABLE, NameFormat));

        let user_name = &emu.config.user.name;
        let user_name = match NameFormat as u32 {
            EXTENDED_NAME_FORMAT::NameSamCompatible => {
                format!("{}\\{user_name}", emu.config.system.domain.as_deref().unwrap_or_default())
            }
            EXTENDED_NAME_FORMAT::NameDisplay => user_name.clone(),
            _ => {
                emu.set_last_error(windefs::ERROR_NONE_MAPPED)?;
                return Ok(false);
            }
        };
        let user_name_len = user_name.chars().count() as u32;

        ctx.arg("lpNameBuffer").set_display(&user_name);
        ctx.arg("nSize").set_display(format!("{user_name_len:#x}"));

        let size = emu.read_u32(nSize)?;
        if lpNameBuffer == 0 || size < user_name_len + 1 {
            api::write_dword(emu, nSize, user_name_len + 1)?;
            emu.set_last_error(windefs::ERROR_MORE_DATA)?;
            return Ok(false);
        }

        emu.write_mem_string(&user_name, lpNameBuffer, ctx.get_char_width())?;
        api::write_dword(emu, nSize, user_name_len)?;

        Ok(true)
    }

    #[apihook("EncryptMessage", argc = 4)]
    fn EncryptMessage(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(sec32defs::SEC_E_INVALID_HANDLE)
    }
}
