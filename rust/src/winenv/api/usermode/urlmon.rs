//! The API handlers of urlmon.dll.
use speakeasy_macros::api_handler;

use super::wininet::read_string_arg;
use crate::{
    errors::Result,
    util::url::Url,
    windows::{fileman::FileManager, netman::NetworkManager, winemu::WindowsEmulator},
    winenv::{api::api::ApiContext, defs::windows::windows as windefs},
};

/// Read the URL of a download, look up the name of its host, and return the path of the URL, or `None` for a NULL
/// pointer.
fn read_url(emu: &mut WindowsEmulator, ctx: &ApiContext, szURL: u64) -> Result<Option<String>> {
    let Some(url) = read_string_arg(emu, ctx, "szURL", ctx.get_char_width(), szURL)? else {
        return Ok(None);
    };
    let Url { host, path, .. } = Url::parse(&url);
    if !host.is_empty() {
        NetworkManager::name_lookup(emu, &host.trim_matches(['[', ']']).to_lowercase());
    }
    Ok(Some(path.to_owned()))
}

pub struct Urlmon;

#[api_handler("urlmon")]
impl Urlmon {
    #[apihook("URLDownloadToFile", argc = 5)]
    fn URLDownloadToFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_pCaller, szURL, szFileName, _dwReserved, _lpfnCB] = argv else { unreachable!() };

        if read_url(emu, ctx, szURL)?.is_none() {
            return Ok(windefs::E_INVALIDARG);
        }

        if let Some(name) = read_string_arg(emu, ctx, "szFileName", ctx.get_char_width(), szFileName)? {
            FileManager::record_download(emu, &name)?;
        }

        Ok(windefs::ERROR_SUCCESS)
    }

    #[apihook("URLDownloadToCacheFile", argc = 6)]
    fn URLDownloadToCacheFile(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_lpUnkcaller, szURL, szFileName, cchFileName, _dwReserved, _pBSC] = argv else {
            unreachable!()
        };

        let Some(path) = read_url(emu, ctx, szURL)? else { return Ok(windefs::E_INVALIDARG) };
        let tail = path.rsplit('/').next().filter(|tail| !tail.is_empty()).unwrap_or("urlcache.bin");
        let cache_name = format!("C:\\Windows\\Temp\\{tail}");

        if szFileName != 0 {
            let required = cache_name.chars().count() as u64 + 1;
            ctx.arg("szFileName").set_display(&cache_name);
            if cchFileName < required {
                return Ok(windefs::E_OUTOFMEMORY);
            }
            emu.write_mem_string(&cache_name, szFileName, ctx.get_char_width())?;
            FileManager::record_download(emu, &cache_name)?;
        }

        Ok(windefs::ERROR_SUCCESS)
    }
}
