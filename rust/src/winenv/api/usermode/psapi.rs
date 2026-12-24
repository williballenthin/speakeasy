//! The API handlers of psapi.dll.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    pyutil::ntpath,
    shared::Shared,
    windows::{objman::Process, winemu::WindowsEmulator},
    winenv::{
        api::api::{self, ApiContext},
        defs::windows::windows as windefs,
    },
};

/// Get the process of a process handle, and set the last error if there is none.
fn get_process(emu: &mut WindowsEmulator, handle: u64) -> Result<Option<Shared<Process>>> {
    let process = emu.get_handle_object(handle);
    if process.is_none() {
        emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
    }
    Ok(process)
}

fn get_process_module_bases(emu: &WindowsEmulator, process: &Shared<Process>) -> Vec<u64> {
    let process = process.borrow();
    if let Some(module) = &process.pe {
        return vec![module.borrow().base];
    }

    let (module_name, _) = ntpath::splitext(ntpath::basename(&process.path));
    if !module_name.is_empty()
        && let Some(module) = emu.get_mod_by_name(module_name)
    {
        return vec![module.borrow().base];
    }

    if process.base != 0 { vec![process.base] } else { Vec::new() }
}

/// Get the path of a module. Without a module, get the path of the process.
fn get_module_file_name(emu: &WindowsEmulator, process: &Shared<Process>, module: u64) -> String {
    let module = if module != 0 { emu.get_mod_from_addr(module) } else { None };
    match module {
        Some(module) => module.borrow().emu_path.clone(),
        None => process.borrow().path.clone(),
    }
}

/// Write `name` for a buffer of `size` characters, and return the number of characters before the null.
fn write_name(
    emu: &mut WindowsEmulator,
    ctx: &ApiContext,
    name: &str,
    buffer: u64,
    size: u64,
) -> Result<u64> {
    if name.is_empty() {
        return Ok(0);
    }
    let mut truncated: String = name.chars().take((size - 1) as usize).collect();
    let length = truncated.chars().count() as u64;
    truncated.push('\0');
    let output = api::encode_string(&truncated, ctx.get_char_width())?;
    api::mem_write(emu, buffer, &output)?;
    Ok(length)
}

pub struct Psapi;

#[api_handler("psapi")]
impl Psapi {
    // BOOL EnumProcesses(DWORD *lpidProcess, DWORD cb, LPDWORD lpcbNeeded);
    #[apihook("EnumProcesses", argc = 3)]
    pub fn EnumProcesses(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[lpidProcess, cb, lpcbNeeded] = argv else { unreachable!() };
        let pids: Vec<u32> = emu.get_processes().iter().map(|process| process.borrow().id).collect();

        if lpidProcess == 0 || cb < 4 {
            if lpcbNeeded != 0 {
                api::write_dword(emu, lpcbNeeded, pids.len() as u32 * 4)?;
            }
            return Ok(1);
        }

        let count = pids.len().min((cb / 4) as usize);
        let mut cursor = lpidProcess;
        for pid in &pids[..count] {
            api::write_dword(emu, cursor, *pid)?;
            cursor = cursor.wrapping_add(4);
        }

        if lpcbNeeded != 0 {
            api::write_dword(emu, lpcbNeeded, count as u32 * 4)?;
        }

        Ok(1)
    }

    // BOOL EnumProcessModules(HANDLE hProcess, HMODULE *lphModule, DWORD cb, LPDWORD lpcbNeeded);
    #[apihook("EnumProcessModules", argc = 4)]
    pub fn EnumProcessModules(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hProcess, lphModule, cb, lpcbNeeded] = argv else { unreachable!() };
        let Some(process) = get_process(emu, hProcess)? else { return Ok(0) };

        let module_bases = get_process_module_bases(emu, &process);
        let ptr_size = emu.ptr_size as u64;

        if lpcbNeeded != 0 {
            api::write_dword(emu, lpcbNeeded, module_bases.len() as u32 * ptr_size as u32)?;
        }

        if lphModule == 0 || cb < ptr_size {
            return Ok(1);
        }

        let count = module_bases.len().min((cb / ptr_size) as usize);
        let mut cursor = lphModule;
        for module_base in &module_bases[..count] {
            api::write_ptr(emu, cursor, *module_base)?;
            cursor = cursor.wrapping_add(ptr_size);
        }

        Ok(1)
    }

    // BOOL EnumProcessModulesEx(HANDLE hProcess, HMODULE *lphModule, DWORD cb, LPDWORD lpcbNeeded, DWORD dwFilterFlag);
    /// The handler ignores `dwFilterFlag`.
    #[apihook("EnumProcessModulesEx", argc = 5)]
    pub fn EnumProcessModulesEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        Self::EnumProcessModules(emu, &argv[..4], ctx)
    }

    // DWORD GetModuleBaseName(HANDLE hProcess, HMODULE hModule, LPTSTR lpBaseName, DWORD nSize);
    /// The ANSI variant GetModuleBaseNameA takes LPSTR and writes narrow characters.
    #[apihook("GetModuleBaseName", argc = 4)]
    pub fn GetModuleBaseName(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hProcess, hModule, lpBaseName, nSize] = argv else { unreachable!() };
        if lpBaseName == 0 || nSize == 0 {
            return Ok(0);
        }

        let Some(process) = get_process(emu, hProcess)? else { return Ok(0) };
        let module_path = get_module_file_name(emu, &process, hModule);
        write_name(emu, ctx, ntpath::basename(&module_path), lpBaseName, nSize)
    }

    // DWORD GetModuleFileNameEx(HANDLE hProcess, HMODULE hModule, LPTSTR lpFilename, DWORD nSize);
    /// The ANSI variant GetModuleFileNameExA takes LPSTR and writes narrow characters.
    #[apihook("GetModuleFileNameEx", argc = 4)]
    pub fn GetModuleFileNameEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[hProcess, hModule, lpFilename, nSize] = argv else { unreachable!() };
        if lpFilename == 0 || nSize == 0 {
            return Ok(0);
        }

        let Some(process) = get_process(emu, hProcess)? else { return Ok(0) };
        let module_path = get_module_file_name(emu, &process, hModule);
        write_name(emu, ctx, &module_path, lpFilename, nSize)
    }

    // BOOL GetModuleInformation(HANDLE hProcess, HMODULE hModule, LPMODULEINFO lpmodinfo, DWORD cb);
    #[apihook("GetModuleInformation", argc = 4)]
    pub fn GetModuleInformation(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[hProcess, mut hModule, lpmodinfo, cb] = argv else { unreachable!() };
        let ptr_size = emu.ptr_size;
        if cb < ptr_size as u64 * 3 {
            emu.set_last_error(windefs::ERROR_INSUFFICIENT_BUFFER)?;
            return Ok(0);
        }

        let Some(process) = get_process(emu, hProcess)? else { return Ok(0) };
        if hModule == 0 {
            hModule = get_process_module_bases(emu, &process).first().copied().unwrap_or(0);
        }
        let module = emu.get_mod_from_addr(hModule).filter(|module| module.borrow().base == hModule);
        let Some(module) = module else {
            emu.set_last_error(windefs::ERROR_INVALID_HANDLE)?;
            return Ok(0);
        };

        let fields = {
            let module = module.borrow();
            [module.base, module.image_size, module.get_ep()]
        };
        let info: Vec<u8> =
            fields.iter().flat_map(|value| value.to_le_bytes().into_iter().take(ptr_size)).collect();
        api::mem_write(emu, lpmodinfo, &info)?;
        Ok(1)
    }

    // BOOL EnumDeviceDrivers(LPVOID *lpImageBase, DWORD cb, LPDWORD lpcbNeeded);
    /// The emulator does not model loaded drivers, so the list is empty.
    #[apihook("EnumDeviceDrivers", argc = 3)]
    pub fn EnumDeviceDrivers(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[_lpImageBase, _cb, lpcbNeeded] = argv else { unreachable!() };
        if lpcbNeeded != 0 {
            api::write_dword(emu, lpcbNeeded, 0)?;
        }
        Ok(1)
    }
}
