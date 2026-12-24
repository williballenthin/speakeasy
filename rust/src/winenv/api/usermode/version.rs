//! The API handlers of version.dll.
//!
//! The version resource of a file is the RT_VERSION resource of the loaded module with that path or file name, or else of
//! the emulated PE file with that path. Other files report that they have no version resource.
use speakeasy_macros::api_handler;

use crate::{
    bail,
    errors::Result,
    pe::{Pe, PeError},
    pyutil::ntpath,
    windows::{fileman::FileManager, loaders::ResourceId, winemu::WindowsEmulator},
    winenv::{
        api::api::{self, ApiContext},
        codepage::{decode_utf16, encode_ansi},
        defs::windows::windows as windefs,
    },
};

const RT_VERSION: u32 = 16;
const VS_VERSION_SIGNATURE: &[u8] = b"FE2X";
const IMAGE_DIRECTORY_ENTRY_RESOURCE: usize = 2;

fn align4(offset: usize) -> usize {
    (offset + 3) & !3
}

fn read_word(data: &[u8], offset: usize) -> Option<usize> {
    let bytes = data.get(offset..offset + 2)?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]).into())
}

/// A node of a VS_VERSIONINFO block.
struct VersionNode {
    end: usize,
    key: String,
    value: VersionValue,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VersionValue {
    pub offset: usize,
    /// The wValueLength field.
    pub length: usize,
    pub is_text: bool,
}

impl VersionValue {
    fn get_end(&self) -> usize {
        self.offset + self.length * if self.is_text { 2 } else { 1 }
    }
}

/// Decode the VS_VERSIONINFO node at `offset`. Return `None` if the node header is outside the block.
fn get_version_node(block: &[u8], offset: usize) -> Option<VersionNode> {
    let length = read_word(block, offset)?;
    let value_length = read_word(block, offset + 2)?;
    let value_type = read_word(block, offset + 4)?;
    let end = (offset + length).min(block.len());
    let mut key_end = offset + 6;
    while key_end + 2 <= end && block[key_end..key_end + 2] != [0, 0] {
        key_end += 2;
    }
    Some(VersionNode {
        end,
        key: decode_utf16(&block[offset + 6..key_end]),
        value: VersionValue { offset: align4(key_end + 2), length: value_length, is_text: value_type == 1 },
    })
}

/// Find a value in a VS_VERSIONINFO block by its backslash separated path. Keys match without regard to case.
pub fn get_version_value(block: &[u8], sub_block: &str) -> Option<VersionValue> {
    let VersionNode { mut end, mut value, .. } = get_version_node(block, 0)?;
    for part in sub_block.split('\\').filter(|part| !part.is_empty()) {
        let key = part.to_lowercase();
        let mut child = align4(value.get_end());
        loop {
            if child >= end {
                return None;
            }
            let node = get_version_node(block, child)?;
            if node.end <= child {
                return None;
            }
            value = node.value;
            if node.key.to_lowercase() == key {
                end = node.end;
                break;
            }
            child = align4(node.end);
        }
    }
    Some(value)
}

fn get_module_resource(emu: &mut WindowsEmulator, path: &str) -> Result<Option<Vec<u8>>> {
    let lowered = path.to_lowercase();
    let resource = emu.modules.iter().find_map(|module| {
        let module = module.borrow();
        let emu_path = module.emu_path.to_lowercase();
        if lowered != emu_path
            && lowered != ntpath::basename(&emu_path)
            && lowered != module.name.to_lowercase()
        {
            return None;
        }
        let resources = &module.get_pe_metadata()?.resources;
        let resource = resources.iter().find(|resource| resource.type_id == ResourceId::Id(RT_VERSION))?;
        Some((module.base.wrapping_add(resource.data_rva.into()), resource.size))
    });
    resource.map(|(address, size)| emu.mem_read(address, size as usize)).transpose()
}

fn get_file_resource(emu: &mut WindowsEmulator, path: &str) -> Result<Option<Vec<u8>>> {
    let Some(file) = FileManager::get_file_from_path(emu, path) else { return Ok(None) };
    let data = file.borrow_mut().get_contents()?;
    let parsed = Pe::new(data, true).and_then(|mut pe| {
        pe.parse_data_directories(Some(&[IMAGE_DIRECTORY_ENTRY_RESOURCE]))?;
        Ok(pe)
    });
    let pe = match parsed {
        Err(PeError::Format(_)) => return Ok(None),
        parsed => parsed?,
    };
    let types = pe.DIRECTORY_ENTRY_RESOURCE.iter().flat_map(|directory| &directory.entries);
    for resource_type in types.filter(|entry| entry.id == Some(RT_VERSION)) {
        let Some(directory) = &resource_type.directory else { continue };
        for resource in &directory.entries {
            let Some(language) = resource.directory.as_ref().and_then(|languages| languages.entries.first())
            else {
                continue;
            };
            let Some(data) = &language.data else {
                bail!(Value, "'ResourceDirEntryData' object has no attribute 'data'")
            };
            return Ok(Some(pe.get_data(data.OffsetToData.into(), data.Size.into())?.to_vec()));
        }
    }
    Ok(None)
}

/// Get the RT_VERSION resource of the file with the name at `filename`, or return `None` and set the last error.
fn get_version_resource(
    emu: &mut WindowsEmulator,
    filename: u64,
    arg: usize,
    ctx: &ApiContext,
) -> Result<Option<Vec<u8>>> {
    let mut resource = None;
    if filename != 0 {
        let path = emu.read_mem_string(filename, ctx.get_char_width(), 0)?;
        ctx.args.at(arg).set_display(&path);
        resource = get_module_resource(emu, &path)?.filter(|data| !data.is_empty());
        if resource.is_none() {
            resource = get_file_resource(emu, &path)?.filter(|data| !data.is_empty());
        }
    }
    if resource.is_none() {
        emu.set_last_error(windefs::ERROR_RESOURCE_TYPE_NOT_FOUND)?;
    }
    Ok(resource)
}

fn get_size(
    emu: &mut WindowsEmulator,
    filename: u64,
    arg: usize,
    lpdwHandle: u64,
    ctx: &ApiContext,
) -> Result<u64> {
    if lpdwHandle != 0 {
        api::write_dword(emu, lpdwHandle, 0)?;
    }
    let Some(resource) = get_version_resource(emu, filename, arg, ctx)? else { return Ok(0) };
    // The A functions convert text values into the space after the block.
    Ok((resource.len() * 2 + VS_VERSION_SIGNATURE.len()) as u64)
}

fn get_info(
    emu: &mut WindowsEmulator,
    filename: u64,
    arg: usize,
    dwLen: u64,
    lpData: u64,
    ctx: &ApiContext,
) -> Result<u32> {
    if lpData == 0 {
        emu.set_last_error(windefs::ERROR_INVALID_DATA)?;
        return Ok(0);
    }
    let Some(resource) = get_version_resource(emu, filename, arg, ctx)? else { return Ok(0) };
    let size = resource.len().min(dwLen as usize);
    api::mem_write(emu, lpData, &resource[..size])?;
    let length = read_word(&resource, 0).unwrap_or(0) as u64;
    if dwLen >= length + VS_VERSION_SIGNATURE.len() as u64 {
        api::mem_write(emu, lpData.wrapping_add(length), VS_VERSION_SIGNATURE)?;
    }
    Ok(1)
}

pub struct Version;

#[api_handler("version")]
impl Version {
    // DWORD GetFileVersionInfoSize(LPCTSTR lptstrFilename, LPDWORD lpdwHandle);
    #[apihook("GetFileVersionInfoSize", argc = 2)]
    pub fn GetFileVersionInfoSize(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lptstrFilename, lpdwHandle] = argv else { unreachable!() };
        get_size(emu, lptstrFilename, 0, lpdwHandle, ctx)
    }

    // DWORD GetFileVersionInfoSizeEx(DWORD dwFlags, LPCTSTR lpwstrFilename, LPDWORD lpdwHandle);
    #[apihook("GetFileVersionInfoSizeEx", argc = 3)]
    pub fn GetFileVersionInfoSizeEx(
        emu: &mut WindowsEmulator,
        argv: &[u64],
        ctx: &ApiContext,
    ) -> Result<u64> {
        let &[_dwFlags, lpwstrFilename, lpdwHandle] = argv else { unreachable!() };
        get_size(emu, lpwstrFilename, 1, lpdwHandle, ctx)
    }

    // BOOL GetFileVersionInfo(LPCTSTR lptstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData);
    #[apihook("GetFileVersionInfo", argc = 4)]
    pub fn GetFileVersionInfo(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[lptstrFilename, _dwHandle, dwLen, lpData] = argv else { unreachable!() };
        get_info(emu, lptstrFilename, 0, dwLen, lpData, ctx)
    }

    // BOOL GetFileVersionInfoEx(DWORD dwFlags, LPCTSTR lpwstrFilename, DWORD dwHandle, DWORD dwLen, LPVOID lpData);
    #[apihook("GetFileVersionInfoEx", argc = 5)]
    pub fn GetFileVersionInfoEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_dwFlags, lpwstrFilename, _dwHandle, dwLen, lpData] = argv else { unreachable!() };
        get_info(emu, lpwstrFilename, 1, dwLen, lpData, ctx)
    }

    // BOOL VerQueryValue(LPCVOID pBlock, LPCTSTR lpSubBlock, LPVOID *lplpBuffer, PUINT puLen);
    #[apihook("VerQueryValue", argc = 4)]
    pub fn VerQueryValue(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[pBlock, lpSubBlock, lplpBuffer, puLen] = argv else { unreachable!() };
        if pBlock == 0 || lpSubBlock == 0 {
            return Ok(0);
        }
        let char_width = ctx.get_char_width();
        let sub_block = emu.read_mem_string(lpSubBlock, char_width, 0)?;
        ctx.args.at(1).set_display(&sub_block);
        let length = read_word(&emu.mem_read(pBlock, 2)?, 0).unwrap_or(0);
        let block = emu.mem_read(pBlock, length)?;
        let Some(found) = get_version_value(&block, &sub_block) else {
            emu.set_last_error(windefs::ERROR_RESOURCE_TYPE_NOT_FOUND)?;
            return Ok(0);
        };
        let mut value = pBlock.wrapping_add(found.offset as u64);
        if found.is_text && char_width == 1 {
            let text = decode_utf16(&emu.mem_read(value, found.length * 2)?);
            value = value.wrapping_add((length + VS_VERSION_SIGNATURE.len()) as u64);
            api::mem_write(emu, value, &encode_ansi(&text))?;
        }
        if lplpBuffer != 0 {
            api::write_ptr(emu, lplpBuffer, value)?;
        }
        if puLen != 0 {
            api::write_dword(emu, puLen, found.length as u32)?;
        }
        Ok(1)
    }
}
