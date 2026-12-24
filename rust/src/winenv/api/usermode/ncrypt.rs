//! The API handlers of ncrypt.dll.
use base64::{Engine, prelude::BASE64_STANDARD};
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::{
        cryptman::{CryptObject, KeyImport},
        winemu::WindowsEmulator,
    },
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::{advapi32 as adv32defs, windows as windefs},
    },
};

/// Get the SECURITY_STATUS of a call that closes a handle.
fn get_close_status(is_closed: bool) -> u32 {
    if is_closed { windefs::ERROR_SUCCESS } else { adv32defs::NTE_INVALID_HANDLE }
}

pub struct Ncrypt;

#[api_handler("ncrypt")]
impl Ncrypt {
    // SECURITY_STATUS NCryptOpenStorageProvider(NCRYPT_PROV_HANDLE *phProvider, LPCWSTR pszProviderName, DWORD dwFlags);
    #[apihook("NCryptOpenStorageProvider", argc = 3)]
    fn NCryptOpenStorageProvider(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[phProvider, pszProviderName, dwFlags] = argv else { unreachable!() };
        let mut prov_str = String::new();
        if pszProviderName != 0 {
            prov_str = api::read_wide_string(emu, pszProviderName)?;
            ctx.arg("pszProviderName").set_display(&prov_str);
        }

        let hnd = emu.cryptman.crypt_open(None, Some(prov_str), None, Some(dwFlags));
        api::write_ptr(emu, phProvider, hnd)?;

        Ok(windefs::ERROR_SUCCESS)
    }

    // SECURITY_STATUS NCryptImportKey(NCRYPT_PROV_HANDLE hProvider, NCRYPT_KEY_HANDLE hImportKey, LPCWSTR pszBlobType,
    //     NCryptBufferDesc *pParameterList, NCRYPT_KEY_HANDLE *phKey, PBYTE pbData, DWORD cbData, DWORD dwFlags);
    #[apihook("NCryptImportKey", argc = 8)]
    fn NCryptImportKey(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[hProvider, hImportKey, pszBlobType, pParameterList, phKey, pbData, cbData, dwFlags] = argv
        else {
            unreachable!()
        };
        let blob_type = api::read_wide_string(emu, pszBlobType)?;
        ctx.arg("pszBlobType").set_display(&blob_type);

        let cbData = cbData as u32;
        let blob = emu.mem_read(pbData, cbData as usize)?;
        ctx.arg("pbData").set_display(BASE64_STANDARD.encode(&blob));

        if hProvider != 0 && phKey != 0 {
            let Some(prov_ctx) = emu.cryptman.get_context(hProvider) else {
                return Ok(adv32defs::NTE_INVALID_HANDLE);
            };
            let params = KeyImport {
                blob_type: Some(blob_type),
                blob: Some(blob),
                blob_len: Some(cbData.into()),
                hnd_import_key: Some(hImportKey),
                param_list: Some(pParameterList),
                flags: Some(dwFlags),
            };
            let hnd = emu.cryptman.import_key(&prov_ctx, params);
            api::write_ptr(emu, phKey, hnd)?;
        }

        Ok(windefs::ERROR_SUCCESS)
    }

    // SECURITY_STATUS NCryptDeleteKey(NCRYPT_KEY_HANDLE hKey, DWORD dwFlags);
    #[apihook("NCryptDeleteKey", argc = 2)]
    fn NCryptDeleteKey(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        Ok(get_close_status(emu.cryptman.delete_key(argv[0])))
    }

    // SECURITY_STATUS NCryptFreeObject(NCRYPT_HANDLE hObject);
    /// The object is a provider or a key.
    #[apihook("NCryptFreeObject", argc = 1)]
    fn NCryptFreeObject(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let hObject = argv[0];
        let is_provider = matches!(emu.cryptman.handles.get(hObject), Some(CryptObject::Context(_)));
        let is_closed =
            if is_provider { emu.cryptman.crypt_close(hObject) } else { emu.cryptman.delete_key(hObject) };
        Ok(get_close_status(is_closed))
    }
}
