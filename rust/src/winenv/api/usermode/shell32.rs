//! The API handlers of shell32.dll.
use std::{collections::HashMap, sync::LazyLock};

use regex::{Captures, Regex};

use crate::{
    bail,
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    profiler::ProcessEventDetails,
    profiler_events::EventType,
    pyutil::ntpath,
    shared::Shared,
    windows::{fileman::FileManager, objman::Process, winemu::WindowsEmulator},
    winenv::{
        api::{
            api::{self, ApiContext},
            state::{ModuleState, get_state},
        },
        codepage::encode_utf16,
        defs::{
            lookup::get_value,
            windows::{com as comdefs, shell32 as shell32_defs, windows as windefs},
            wininet::is_space,
        },
    },
};

const DLLVER_PLATFORM_NT: u32 = 2;
/// ShellExecute runs a file with one of these extensions as a program.
const PROGRAM_EXTENSIONS: [&str; 3] = [".exe", ".com", ".scr"];

static ENVIRONMENT_VARIABLE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new("%([^%]+)%").expect("the pattern is valid"));

/// Fill a DLLVERSIONINFO or DLLVERSIONINFO2 as DllGetVersion does, and return the HRESULT.
///
/// The size in cbSize selects the structure.
///
/// # Errors
/// `Value`: if a number does not fit in its field.
pub fn write_dll_version(
    emu: &mut WindowsEmulator,
    pdvi: u64,
    major: i64,
    minor: i64,
    build: i64,
) -> Result<u32> {
    let size = emu.read_u32(pdvi)?;
    if ![20, 32].contains(&size) {
        return Ok(windefs::E_INVALIDARG);
    }
    let mut data = Vec::new();
    for value in [major, minor, build] {
        let Ok(value) = u32::try_from(value) else { bail!(Value, "argument out of range") };
        data.extend_from_slice(&value.to_le_bytes());
    }
    data.extend_from_slice(&DLLVER_PLATFORM_NT.to_le_bytes());
    if size == 32 {
        let version = i128::from(major) << 48 | i128::from(minor) << 32 | i128::from(build) << 16;
        let Ok(version) = u64::try_from(version) else { bail!(Value, "argument out of range") };
        data.extend_from_slice(&0u32.to_le_bytes());
        data.extend_from_slice(&version.to_le_bytes());
    }
    api::mem_write(emu, pdvi.wrapping_add(4), &data)?;
    Ok(windefs::S_OK)
}

/// Split a command line with the rules of CommandLineToArgvW.
///
/// The program name ends at the next quote or whitespace, without escapes. In later arguments, 2n backslashes and a quote
/// give n backslashes and toggle quoting, 2n+1 backslashes and a quote give n backslashes and a literal quote, and other
/// backslashes are literal. In a run of quotes, every third quote is a literal quote, as in Wine CommandLineToArgvW.
pub fn split_command_line(command_line: &str) -> Vec<String> {
    let is_blank = |c: char| c == ' ' || c == '\t';
    let (program, rest) = match command_line.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
        None => command_line.split_at(command_line.find(is_blank).unwrap_or(command_line.len())),
    };
    let mut args = vec![program.to_owned()];
    let mut arg = String::new();
    let mut is_started = false;
    let (mut quotes, mut backslashes) = (0, 0);
    let push_backslashes = |arg: &mut String, count| arg.extend(std::iter::repeat_n('\\', count));
    let mut chars = rest.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                backslashes += 1;
                is_started = true;
                continue;
            }
            '"' => {
                push_backslashes(&mut arg, backslashes / 2);
                if backslashes % 2 == 1 {
                    arg.push('"');
                } else {
                    quotes += 1;
                }
                while chars.next_if_eq(&'"').is_some() {
                    quotes += 1;
                    if quotes == 3 {
                        arg.push('"');
                        quotes = 0;
                    }
                }
                if quotes == 2 {
                    quotes = 0;
                }
                is_started = true;
            }
            c if is_blank(c) && quotes == 0 => {
                push_backslashes(&mut arg, backslashes);
                let arg = std::mem::take(&mut arg);
                if is_started {
                    args.push(arg);
                }
                is_started = false;
            }
            c => {
                push_backslashes(&mut arg, backslashes);
                arg.push(c);
                is_started = true;
            }
        }
        backslashes = 0;
    }
    if is_started {
        push_backslashes(&mut arg, backslashes);
        args.push(arg);
    }
    args
}

#[derive(Default)]
struct Shell32State {
    /// The path of each ITEMIDLIST, for SHGetPathFromIDList.
    pidls: HashMap<u64, String>,
}

impl ModuleState for Shell32State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self::default()
    }
}

/// Expand the environment variables in a folder path template with the environment of the emulated machine.
///
/// A config env can leave out variables, so these get their Windows defaults under the profile and the system drive.
fn expand_folder_path(emu: &WindowsEmulator, template: &str) -> String {
    let env = emu.get_env();
    let get = |name: &str| env.get(name).cloned();
    let drive = get("systemdrive").unwrap_or_else(|| "C:".to_owned());
    let profile = get("userprofile").unwrap_or_else(|| format!("{drive}\\Users\\{}", emu.config.user.name));
    let expand = |variable: &Captures| {
        let name = variable[1].to_lowercase();
        get(&name).unwrap_or_else(|| match name.as_str() {
            "systemdrive" => drive.clone(),
            "windir" => get("systemroot").unwrap_or_else(|| format!("{drive}\\Windows")),
            "userprofile" => profile.clone(),
            "appdata" => format!("{profile}\\AppData\\Roaming"),
            "localappdata" => format!("{profile}\\AppData\\Local"),
            "allusersprofile" => format!("{drive}\\ProgramData"),
            "public" => format!("{drive}\\Users\\Public"),
            "programfiles" => format!("{drive}\\Program Files"),
            _ => variable[0].to_owned(),
        })
    };
    ENVIRONMENT_VARIABLE.replace_all(template, expand).into_owned()
}

fn get_csidl_value(table: &[(u32, &'static str)], csidl: u64) -> Option<&'static str> {
    get_value(table, u32::try_from(csidl).ok()?)
}

fn get_folder_path(emu: &WindowsEmulator, csidl: u64) -> String {
    let path_x64 =
        if emu.ptr_size == 8 { get_csidl_value(shell32_defs::CSIDL_PATHS_X64, csidl) } else { None };
    let path = path_x64.or_else(|| get_csidl_value(shell32_defs::CSIDL_PATHS, csidl));
    expand_folder_path(emu, path.unwrap_or("%windir%\\Temp"))
}

/// Read a KNOWNFOLDERID and get the path of its folder. Show the name of its folder, or the GUID of an unknown folder, as the argument `rfid`.
fn read_known_folder(emu: &mut WindowsEmulator, rfid: u64, ctx: &ApiContext) -> Result<Option<String>> {
    let guid = comdefs::convert_guid_bytes_to_str(&emu.mem_read(rfid, 16)?)?;
    let guid = guid.trim_matches(['{', '}']);
    let folder_x64 = if emu.ptr_size == 8 { get_value(shell32_defs::KNOWN_FOLDERS_X64, guid) } else { None };
    let folder = folder_x64.or_else(|| get_value(shell32_defs::KNOWN_FOLDERS, guid));
    ctx.arg("rfid").set_display(folder.map_or(guid, |(name, _)| name));
    Ok(folder.map(|(_, path)| expand_folder_path(emu, path)))
}

/// Allocate an ITEMIDLIST with one item that holds the path, and remember the path for SHGetPathFromIDList.
fn new_pidl(emu: &mut WindowsEmulator, path: &str) -> Result<u64> {
    let item = encode_utf16(&format!("{path}\0"));
    let cb = 2 + item.len();
    let pidl = emu.heap_alloc(cb as u64 + 2, "CoTaskMemAlloc")?;
    let Ok(size) = u16::try_from(cb) else { bail!(Value, "int too big to convert") };
    let mut data = size.to_le_bytes().to_vec();
    data.extend_from_slice(&item);
    data.extend_from_slice(&[0, 0]);
    api::mem_write(emu, pidl, &data)?;
    get_state::<Shell32State>(emu).pidls.insert(pidl, path.to_owned());
    Ok(pidl)
}

/// Remove the flags of a CSIDL value.
fn get_csidl(csidl: u64) -> u64 {
    csidl & !u64::from(shell32_defs::CSIDL_FLAG_MASK)
}

fn write_folder_pidl(emu: &mut WindowsEmulator, csidl: u64, ppidl: u64, ctx: &ApiContext) -> Result<u32> {
    let csidl = get_csidl(csidl);
    let mut pidl = 0;
    if let Some(name) = get_csidl_value(shell32_defs::CSIDL, csidl) {
        ctx.arg("csidl").set_display(name);
        let path = get_folder_path(emu, csidl);
        pidl = new_pidl(emu, &path)?;
    }
    if ppidl != 0 {
        api::write_ptr(emu, ppidl, pidl)?;
    }
    Ok(if pidl != 0 { windefs::S_OK } else { windefs::E_INVALIDARG })
}

/// The pointers to the strings of a ShellExecute call.
struct ShellCommand {
    lpOperation: u64,
    lpFile: u64,
    lpParameters: u64,
    lpDirectory: u64,
}

/// Start the program of `lpFile`, and return the HINSTANCE result and the new process, if one starts.
///
/// A file with a program extension becomes a child process. Any other file, such as a document or a URL, gets a process
/// for the file itself, which does not run, in place of the program that opens it.
fn shell_execute(
    emu: &mut WindowsEmulator,
    command: &ShellCommand,
    ctx: &ApiContext,
) -> Result<(u32, Option<Shared<Process>>)> {
    let cw = ctx.get_char_width();
    let mut read = |address: u64, arg: &str| -> Result<String> {
        if address == 0 {
            return Ok(String::new());
        }
        let text = emu.read_mem_string(address, cw, 0)?;
        ctx.arg(arg).set_display(&text);
        Ok(text)
    };
    read(command.lpOperation, "lpOperation")?;
    let mut file = read(command.lpFile, "lpFile")?;
    let param = read(command.lpParameters, "lpParameters")?;
    let dn = read(command.lpDirectory, "lpDirectory")?;

    // lpDirectory is the working directory of the new process. The join keeps an absolute lpFile as is, and puts a
    // root-relative lpFile on the drive of lpDirectory.
    if !dn.is_empty() && !file.is_empty() {
        file = ntpath::join(&dn, &file);
    }

    // lpFile can be in quotes. The command line of the new process starts with the quoted path.
    let path = file.trim_matches(is_space).trim_matches('"');
    let cmdline = if param.is_empty() { format!("\"{path}\"") } else { format!("\"{path}\" {param}") };
    let extension = path.to_lowercase();
    let is_program = PROGRAM_EXTENSIONS.iter().any(|program| extension.ends_with(program));
    let process = match emu.create_process(path, &cmdline, is_program, "") {
        // Explorer opens the folder. Any value above 32 means success.
        Err(EmuError::IsADirectory(_)) => return Ok((33, None)),
        Err(EmuError::FileSystem(_)) => {
            emu.set_last_error(windefs::ERROR_FILE_NOT_FOUND)?;
            return Ok((shell32_defs::SE_ERR_FNF, None));
        }
        process => process?,
    };
    api::record_process_event(emu, &process, EventType::ProcessCreate, ProcessEventDetails::default())?;

    Ok((33, Some(process)))
}

pub struct Shell32;

#[speakeasy_macros::api_handler("shell32")]
impl Shell32 {
    #[apihook("SHCreateDirectoryEx", argc = 3)]
    fn SHCreateDirectoryEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, pszPath, _psa] = argv else { unreachable!() };
        if pszPath != 0 {
            let dn = emu.read_mem_string(pszPath, ctx.get_char_width(), 0)?;
            ctx.arg("pszPath").set_display(&dn);
            FileManager::create_directory(emu, &dn)?;
        }
        Ok(0)
    }

    #[apihook("ShellExecute", argc = 6)]
    fn ShellExecute(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, lpOperation, lpFile, lpParameters, lpDirectory, _nShowCmd] = argv else {
            unreachable!()
        };
        let command = ShellCommand { lpOperation, lpFile, lpParameters, lpDirectory };
        Ok(shell_execute(emu, &command, ctx)?.0)
    }

    #[apihook("ShellExecuteEx", argc = 1)]
    fn ShellExecuteEx(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pExecInfo] = argv else { unreachable!() };
        let mut sei = shell32_defs::SHELLEXECUTEINFOA::new(emu.ptr_size);
        emu.mem_cast(&mut sei, pExecInfo)?;

        let command = ShellCommand {
            lpOperation: sei.lpVerb,
            lpFile: sei.lpFile,
            lpParameters: sei.lpParameters,
            lpDirectory: sei.lpDirectory,
        };
        let (rv, process) = shell_execute(emu, &command, ctx)?;
        sei.hInstApp = rv.into();
        if let Some(process) = process
            && sei.fMask & shell32_defs::SEE_MASK_NOCLOSEPROCESS != 0
        {
            let Some(handle) = emu.get_object_handle(&process.into()) else {
                bail!(Value, "the process has no handle");
            };
            sei.handle = handle;
        }
        api::mem_write(emu, pExecInfo, &sei.get_bytes())?;

        Ok(rv > 32)
    }

    #[apihook("SHChangeNotify", argc = 4)]
    fn SHChangeNotify(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    #[apihook("IsUserAnAdmin", argc = 0, ordinal = 680)]
    fn IsUserAnAdmin(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<bool> {
        Ok(emu.config.user.admin)
    }

    #[apihook("SHGetMalloc", argc = 1)]
    fn SHGetMalloc(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let &[ppMalloc] = argv else { unreachable!() };
        if ppMalloc != 0 {
            let ci = emu.get_com_interface("IMalloc")?;
            let pv = emu.mem_alloc(emu.ptr_size as u64, "emu.COM.pv_IMalloc")?;
            api::write_ptr(emu, pv, ci.address)?;
            api::write_ptr(emu, ppMalloc, pv)?;
        }
        Ok(windefs::S_OK)
    }

    #[apihook("CommandLineToArgv", argc = 2)]
    fn CommandLineToArgv(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u64> {
        let &[lpCmdLine, pNumArgs] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let cl = emu.read_mem_string(lpCmdLine, cw, 0)?;
        let ptrsize = emu.ptr_size;
        let split = split_command_line(&cl);

        let array_size = (split.len() + 1) * ptrsize;
        let size = array_size + cl.chars().count() * cw + split.len() * cw;
        let buf = emu.heap_alloc(size as u64, "CommandLineToArgv")?;
        let mut strs = buf + array_size as u64;
        for (i, arg) in split.iter().enumerate() {
            api::write_ptr(emu, buf + (i * ptrsize) as u64, strs)?;
            let data = api::encode_string(&format!("{arg}\0"), cw)?;
            api::mem_write(emu, strs, &data)?;
            strs += data.len() as u64;
        }

        if pNumArgs != 0 {
            api::write_dword(emu, pNumArgs, split.len() as u32)?;
        }
        Ok(buf)
    }

    #[apihook("ExtractIcon", argc = 3)]
    fn ExtractIcon(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        Ok(emu.handle_allocator.allocate_handle())
    }

    #[apihook("SHGetFolderPath", argc = 5)]
    fn SHGetFolderPath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, csidl, _hToken, _dwFlags, pszPath] = argv else { unreachable!() };
        let csidl = get_csidl(csidl);
        ctx.arg("csidl").set_display(get_csidl_value(shell32_defs::CSIDL, csidl));
        let path = get_folder_path(emu, csidl);
        emu.write_mem_string(&path, pszPath, ctx.get_char_width())?;
        Ok(windefs::S_OK)
    }

    #[apihook("SHGetFolderPathAndSubDir", argc = 6)]
    fn SHGetFolderPathAndSubDir(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, csidl, _hToken, _dwFlags, pszSubDir, pszPath] = argv else { unreachable!() };
        let cw = ctx.get_char_width();
        let csidl = get_csidl(csidl);
        ctx.arg("csidl").set_display(get_csidl_value(shell32_defs::CSIDL, csidl));
        let mut path = get_folder_path(emu, csidl);
        if pszSubDir != 0 {
            let sub_dir = emu.read_mem_string(pszSubDir, cw, 0)?;
            ctx.arg("pszSubDir").set_display(&sub_dir);
            path = format!("{path}\\{sub_dir}");
        }
        emu.write_mem_string(&path, pszPath, cw)?;
        Ok(windefs::S_OK)
    }

    #[apihook("SHGetSpecialFolderPath", argc = 4)]
    fn SHGetSpecialFolderPath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[_hwnd, pszPath, csidl, _fCreate] = argv else { unreachable!() };
        let csidl = get_csidl(csidl);
        let Some(name) = get_csidl_value(shell32_defs::CSIDL, csidl) else { return Ok(false) };
        ctx.arg("csidl").set_display(name);
        let path = get_folder_path(emu, csidl);
        emu.write_mem_string(&path, pszPath, ctx.get_char_width())?;
        Ok(true)
    }

    #[apihook("SHGetSpecialFolderLocation", argc = 3)]
    fn SHGetSpecialFolderLocation(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, csidl, ppidl] = argv else { unreachable!() };
        write_folder_pidl(emu, csidl, ppidl, ctx)
    }

    #[apihook("SHGetFolderLocation", argc = 5)]
    fn SHGetFolderLocation(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[_hwnd, csidl, _hToken, _dwFlags, ppidl] = argv else { unreachable!() };
        write_folder_pidl(emu, csidl, ppidl, ctx)
    }

    #[apihook("SHGetKnownFolderIDList", argc = 4)]
    fn SHGetKnownFolderIDList(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[rfid, _dwFlags, _hToken, ppidl] = argv else { unreachable!() };
        let folder = read_known_folder(emu, rfid, ctx)?;
        let pidl = match &folder {
            Some(folder) => new_pidl(emu, folder)?,
            None => 0,
        };
        if ppidl != 0 {
            api::write_ptr(emu, ppidl, pidl)?;
        }
        Ok(if folder.is_some() { windefs::S_OK } else { windefs::E_FILE_NOT_FOUND })
    }

    #[apihook("SHGetPathFromIDList", argc = 2)]
    fn SHGetPathFromIDList(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<bool> {
        let &[pidl, pszPath] = argv else { unreachable!() };
        let path = get_state::<Shell32State>(emu).pidls.get(&pidl).cloned();
        if pszPath != 0 {
            emu.write_mem_string(path.as_deref().unwrap_or(""), pszPath, ctx.get_char_width())?;
        }
        ctx.arg("pszPath").set_display(&path);
        Ok(path.is_some())
    }

    #[apihook("SHGetKnownFolderPath", argc = 4)]
    fn SHGetKnownFolderPath(emu: &mut WindowsEmulator, argv: &[u64], ctx: &ApiContext) -> Result<u32> {
        let &[rfid, _dwFlags, _hToken, ppszPath] = argv else { unreachable!() };
        let folder = read_known_folder(emu, rfid, ctx)?;
        let mut ptr = 0;
        if let Some(folder) = &folder {
            let path = encode_utf16(&format!("{folder}\0"));
            ptr = emu.mem_alloc(path.len() as u64, "api.SHGetKnownFolderPath")?;
            api::mem_write(emu, ptr, &path)?;
        }
        if ppszPath != 0 {
            api::write_ptr(emu, ppszPath, ptr)?;
        }
        Ok(if folder.is_some() { windefs::S_OK } else { windefs::E_FILE_NOT_FOUND })
    }

    #[apihook("DllGetVersion", argc = 1)]
    fn DllGetVersion(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        let config = emu.config.clone();
        let ver = &config.system.os_ver;
        let (major, minor, build) = (ver.major.unwrap_or(0), ver.minor.unwrap_or(0), ver.build.unwrap_or(0));
        write_dll_version(emu, argv[0], major, minor, build)
    }
}
