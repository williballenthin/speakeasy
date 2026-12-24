//! The access token information that GetTokenInformation and NtQueryInformationToken return.
//!
//! On Windows, GetTokenInformation calls NtQueryInformationToken, so the advapi32 and the ntoskrnl handlers use the
//! same function. Each token has the user of the configuration.
use crate::{
    bail,
    emu_struct::EmuStruct,
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::api,
    winenv::defs::{enums::TOKEN_INFORMATION_CLASS, nt::ddk, windows::windows as windefs},
};

/// Write the token information of `info_class` to `buf`, as NtQueryInformationToken does.
///
/// Return the NTSTATUS and the ReturnLength. TokenUser and TokenIntegrityLevel return STATUS_BUFFER_TOO_SMALL for a
/// short buffer. TokenElevation needs exactly 4 bytes and returns STATUS_INFO_LENGTH_MISMATCH for other lengths. Other
/// classes need 4 bytes and leave the buffer unchanged.
pub fn query_token_information(
    emu: &mut WindowsEmulator,
    info_class: u64,
    buf: u64,
    length: u64,
) -> Result<(u32, u32)> {
    let info_class = u32::try_from(info_class).unwrap_or(u32::MAX);
    if info_class == TOKEN_INFORMATION_CLASS::TokenElevation {
        if length != 4 {
            return Ok((ddk::STATUS_INFO_LENGTH_MISMATCH, 4));
        }
        if buf == 0 {
            return Ok((ddk::STATUS_ACCESS_VIOLATION, 4));
        }
        let elevation = u32::from(emu.config.user.admin);
        api::mem_write(emu, buf, &elevation.to_le_bytes())?;
        return Ok((ddk::STATUS_SUCCESS, 4));
    }

    if matches!(info_class, TOKEN_INFORMATION_CLASS::TokenUser | TOKEN_INFORMATION_CLASS::TokenIntegrityLevel)
    {
        let ptr_size = emu.get_ptr_size();
        let user = &emu.config.user;
        let (str_sid, attributes) = if info_class == TOKEN_INFORMATION_CLASS::TokenUser {
            (user.sid.as_str(), 0)
        } else {
            (if user.admin { "S-1-16-12288" } else { "S-1-16-8192" }, windefs::SE_GROUP_INTEGRITY)
        };
        let sid = windefs::convert_sid_str_to_struct(ptr_size, str_sid)?.get_bytes();
        let size = 2 * ptr_size + sid.len();
        if buf == 0 || length < size as u64 {
            return Ok((ddk::STATUS_BUFFER_TOO_SMALL, size as u32));
        }
        let Some(sid_address) =
            buf.checked_add(2 * ptr_size as u64).filter(|address| ptr_size == 8 || *address >> 32 == 0)
        else {
            bail!(Value, "int too big to convert");
        };
        let mut label = sid_address.to_le_bytes()[..ptr_size].to_vec();
        label.extend_from_slice(&u64::from(attributes).to_le_bytes()[..ptr_size]);
        label.extend_from_slice(&sid);
        api::mem_write(emu, buf, &label)?;
        return Ok((ddk::STATUS_SUCCESS, size as u32));
    }

    let status = if length >= 4 { ddk::STATUS_SUCCESS } else { ddk::STATUS_BUFFER_TOO_SMALL };
    Ok((status, 4))
}
