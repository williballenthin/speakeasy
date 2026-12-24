//! The `Speakeasy` object, the interface of the library.
use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    rc::Rc,
};

use indexmap::IndexMap;

use crate::{
    archive::ZipWriter,
    bail,
    cli_config::output_active_config,
    common::{ApiHook, HookId, HookKind, InstructionCallback, MemAccessKind, OriginalApi},
    config::SpeakeasyConfig,
    disasm::Instruction,
    emu_struct::EmuStruct,
    errors::{EmuError, Result},
    memmgr::{MapOptions, MemMap},
    pe::{PeError, get_machine_name},
    pyutil::{Value, ntpath, pathlib::PureWindowsPath, repr_str},
    report::{FileManifestEntry, Report},
    report_types::model_dump_json,
    shared::Shared,
    volumes::apply_volumes,
    windows::{
        common::PeParser,
        fileman::File,
        loaders::{LoadedImage, ModuleType, RuntimeModule},
        objman::Process,
        regman::{RegKey, RegistryManager},
        winemu::{EmulatorOptions, ExitEvent, WindowsEmulator},
    },
    winenv::{
        api::api::ReturnValue,
        arch::{self, ARCH_AMD64, ARCH_X86},
    },
};

const DEFAULT_GDB_HOST: &str = "127.0.0.1";
/// The stack size of shellcode, if `runs.stack_size` of the config is 0.
pub const DEFAULT_STACK_COMMIT: u64 = 0x4000;

/// The configuration of a `Speakeasy` object.
#[derive(Clone, Debug, Default)]
pub enum ConfigSource {
    /// The default configuration.
    #[default]
    Default,
    /// A configuration that `Speakeasy::new` validates. A key that is left out gets its default.
    Dict(Value),
    Config(Box<SpeakeasyConfig>),
}

impl From<Value> for ConfigSource {
    fn from(data: Value) -> Self {
        Self::Dict(data)
    }
}

impl From<SpeakeasyConfig> for ConfigSource {
    fn from(config: SpeakeasyConfig) -> Self {
        Self::Config(Box::new(config))
    }
}

/// The parameters of `Speakeasy::new`.
#[derive(Clone, Debug)]
pub struct SpeakeasyOptions {
    pub config: ConfigSource,
    /// The command line arguments of the emulated program.
    pub argv: Vec<String>,
    /// Log each instruction and the general-purpose registers at the debug level.
    pub debug: bool,
    /// An event that stops the emulation when another thread sets it.
    pub exit_event: Option<ExitEvent>,
    /// The port on which to listen for a GDB client. The first run waits for the client. `None` disables the GDB server.
    pub gdb_port: Option<u16>,
    /// Host paths to mount into the emulated file system, in the `--volume` format.
    pub volumes: Vec<String>,
    /// The address on which the GDB server listens.
    pub gdb_host: String,
    /// Let `load_module` mount the files of the directory of the input into the emulated current directory.
    pub auto_mount: bool,
}

impl Default for SpeakeasyOptions {
    fn default() -> Self {
        Self {
            config: ConfigSource::Default,
            argv: Vec::new(),
            debug: false,
            exit_event: None,
            gdb_port: None,
            volumes: Vec::new(),
            gdb_host: DEFAULT_GDB_HOST.to_owned(),
            auto_mount: true,
        }
    }
}

/// An architecture of shellcode: a constant of `winenv::arch`, or its name.
#[derive(Clone, Copy, Debug)]
pub enum ShellcodeArch<'a> {
    Id(u32),
    /// `x86`, `x64` or `amd64`, in any case.
    Name(&'a str),
}

impl From<u32> for ShellcodeArch<'_> {
    fn from(arch: u32) -> Self {
        Self::Id(arch)
    }
}

impl<'a> From<&'a str> for ShellcodeArch<'a> {
    fn from(name: &'a str) -> Self {
        Self::Name(name)
    }
}

impl ShellcodeArch<'_> {
    fn get_id(self) -> Result<u32> {
        match self {
            Self::Id(arch @ (ARCH_X86 | ARCH_AMD64)) => Ok(arch),
            Self::Id(arch) => bail!(Input, "Unsupported shellcode architecture: {arch}"),
            Self::Name(name) => match name.to_lowercase().as_str() {
                "x86" => Ok(ARCH_X86),
                "x64" | "amd64" => Ok(ARCH_AMD64),
                _ => bail!(Input, "Unsupported shellcode architecture: {}", repr_str(name)),
            },
        }
    }
}

/// A hook that an `add_*_hook` method of `Speakeasy` returned.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct SpeakeasyHook(u64);

struct HookEntry {
    hook: SpeakeasyHook,
    /// The hooks of the emulator that this hook needs.
    kinds: Vec<HookKind>,
    begin: u64,
    end: u64,
    is_enabled: bool,
    /// The hooks in the emulator, or none before a load creates the emulator.
    ids: Vec<HookId>,
}

/// The contents of a memory map.
#[derive(Clone, Debug)]
pub struct MemoryDump {
    pub tag: Option<String>,
    pub base: u64,
    pub size: u64,
    pub is_free: bool,
    pub process: Option<Shared<Process>>,
    pub data: Vec<u8>,
}

/// Emulate a Windows PE file or shellcode.
///
/// `load_module`, `load_shellcode` or `load_image` creates the emulator for the input: a kernel mode emulator for a
/// driver, else a user mode emulator. One object emulates one input.
pub struct Speakeasy {
    pub config: Rc<SpeakeasyConfig>,
    emu: Option<Box<WindowsEmulator>>,
    hooks: Vec<HookEntry>,
    next_hook: u64,
    pub argv: Vec<String>,
    pub exit_event: Option<ExitEvent>,
    pub debug: bool,
    pub gdb_port: Option<u16>,
    pub gdb_host: String,
    pub auto_mount: bool,
    /// The host paths of the inputs. The path is `None` for an input from bytes.
    pub loaded_bins: Vec<Option<String>>,
}

fn validate_config(data: &Value) -> Result<SpeakeasyConfig> {
    SpeakeasyConfig::model_validate(data).map_err(|error| {
        log::error!("Invalid config: {error}");
        EmuError::Config(format!("Invalid config: {error}"))
    })
}

/// Get the message of a host error, with the number of the error.
pub(crate) fn describe_errno(error: &std::io::Error) -> String {
    let text = error.to_string();
    match (error.raw_os_error(), text.split_once(" (os error")) {
        (Some(number), Some((message, _))) => format!("[Errno {number}] {message}"),
        _ => text,
    }
}

/// Get the message of a host file error, with the number of the error and the path.
pub(crate) fn describe_io_error(error: &std::io::Error, path: &str) -> String {
    format!("{}: {}", describe_errno(error), repr_str(path))
}

fn read_start_of_file(path: &str) -> Result<Vec<u8>> {
    use std::io::Read;
    let mut data = Vec::new();
    let result = std::fs::File::open(path).and_then(|file| file.take(4).read_to_end(&mut data));
    match result {
        Ok(_) => Ok(data),
        Err(error) => Err(EmuError::Value(describe_io_error(&error, path))),
    }
}

impl Speakeasy {
    /// Validate the configuration. The emulator does not exist until a load creates it.
    ///
    /// # Errors
    /// `Config`: if `volumes` is not empty and `config` is a `SpeakeasyConfig`, if a volume is malformed or its host path
    /// does not exist, if the configuration is not valid, or if `argv` and `process.command_line` are both set.
    pub fn new(options: SpeakeasyOptions) -> Result<Self> {
        let SpeakeasyOptions { config, argv, debug, exit_event, gdb_port, volumes, gdb_host, auto_mount } =
            options;
        let mut config = match config {
            ConfigSource::Config(_) if !volumes.is_empty() => {
                bail!(
                    Config,
                    "Cannot apply --volume to an already-validated SpeakeasyConfig; pass a raw dict or None instead"
                )
            }
            ConfigSource::Config(config) => *config,
            ConfigSource::Dict(data) => validate_config(&data)?,
            ConfigSource::Default => validate_config(&Value::Dict(IndexMap::new()))?,
        };
        if !volumes.is_empty() {
            // Mount the volumes on the validated config, so that a partial dict keeps the default files.
            let mut data = config.model_dump();
            apply_volumes(&mut data, &volumes)
                .map_err(|error| EmuError::Config(format!("Invalid volume: {error}")))?;
            config = validate_config(&data)?;
        }
        if !argv.is_empty() && config.process.command_line.is_some() {
            bail!(Config, "argv conflicts with process.command_line: set only one");
        }
        Ok(Self {
            config: Rc::new(config),
            emu: None,
            hooks: Vec::new(),
            next_hook: 0,
            argv,
            exit_event,
            debug,
            gdb_port,
            gdb_host,
            auto_mount,
            loaded_bins: Vec::new(),
        })
    }

    /// Get whether a load created the emulator, so that `emu` is available.
    pub fn has_emulator(&self) -> bool {
        self.emu.is_some()
    }

    /// Get the emulator for the loaded input. No input is an error.
    pub fn emu(&mut self) -> Result<&mut WindowsEmulator> {
        match &mut self.emu {
            Some(emu) => Ok(emu),
            None => bail!(Windows, "Emulator not initialized"),
        }
    }

    /// Get whether the emulator is the kernel mode emulator.
    pub fn is_kernel_mode(&mut self) -> Result<bool> {
        Ok(self.emu()?.is_kernel_mode)
    }

    /// Create the kernel mode emulator for a driver, else the user mode emulator.
    ///
    /// For a user mode input that is not an EXE, also load the container image.
    fn init_pe_emulator(&mut self, pe: &mut PeParser) -> Result<()> {
        let machine = pe.FILE_HEADER.Machine;
        let name = get_machine_name(machine).map_or_else(|| format!("0x{machine:x}"), str::to_owned);
        let name = name.rsplit('_').next().unwrap_or_default().to_lowercase();
        if !["amd64", "i386"].contains(&name.as_str()) {
            bail!(Input, "Unsupported architecture: {name}");
        }
        if pe.is_dotnet() {
            bail!(NotSupported, ".NET assemblies are not currently supported");
        }
        if pe.is_driver()? {
            self.init_emulator(pe.arch, true)?;
        } else {
            let is_exe = pe.is_exe()?;
            let emu = self.init_emulator(pe.arch, false)?;
            if !is_exe {
                emu.load_container()?;
            }
        }
        Ok(())
    }

    /// Check that no load created the emulator yet. A second input would replace the emulator with the user hooks.
    fn validate_no_input(&self) -> Result<()> {
        if self.emu.is_some() {
            bail!(Input, "An input is already loaded; use a new Speakeasy object for each input");
        }
        Ok(())
    }

    /// Create the emulator and its machine, then add the pending hooks. The hooks must see the maps of the load.
    fn init_emulator(&mut self, arch: u32, is_kernel_mode: bool) -> Result<&mut WindowsEmulator> {
        let options = EmulatorOptions {
            argv: if is_kernel_mode { Vec::new() } else { self.argv.clone() },
            debug: self.debug,
            exit_event: self.exit_event.clone(),
            gdb_port: self.gdb_port,
            gdb_host: Some(self.gdb_host.clone()),
        };
        self.emu = Some(WindowsEmulator::new(self.config.clone(), arch, is_kernel_mode, options)?);
        self.init_hooks();
        self.emu()
    }

    /// Add the hooks that the user registered before the emulator existed.
    fn init_hooks(&mut self) {
        let Some(emu) = &mut self.emu else { return };
        for entry in self.hooks.iter_mut().filter(|entry| entry.ids.is_empty()) {
            for kind in &entry.kinds {
                let id = emu.add_hook(kind.clone(), entry.begin, entry.end);
                emu.enable_hook(id, entry.is_enabled);
                entry.ids.push(id);
            }
        }
    }

    fn add_hook(&mut self, kinds: Vec<HookKind>, begin: u64, end: u64) -> SpeakeasyHook {
        self.next_hook += 1;
        let hook = SpeakeasyHook(self.next_hook);
        self.hooks.push(HookEntry { hook, kinds, begin, end, is_enabled: true, ids: Vec::new() });
        self.init_hooks();
        hook
    }

    /// Remove a hook that an `add_*_hook` method returned, so that its callback is not called again.
    ///
    /// # Errors
    /// `Value`: if the hook is not added, for example because it is already removed.
    pub fn remove_hook(&mut self, hook: SpeakeasyHook) -> Result<()> {
        let index = self.hooks.iter().position(|entry| entry.hook == hook);
        let entry = match (index, &self.emu) {
            (Some(index), _) => self.hooks.remove(index),
            (None, Some(_)) => bail!(Value, "The emulator does not have this hook"),
            (None, None) => bail!(Value, "Speakeasy does not have this hook"),
        };
        if let Some(emu) = &mut self.emu {
            for id in entry.ids {
                emu.remove_hook(id)?;
            }
        }
        Ok(())
    }

    /// Enable or disable a hook. The callback of a disabled hook does not run.
    ///
    /// # Errors
    /// `Value`: if the hook is not added.
    pub fn enable_hook(&mut self, hook: SpeakeasyHook, is_enabled: bool) -> Result<()> {
        let Some(entry) = self.hooks.iter_mut().find(|entry| entry.hook == hook) else {
            bail!(Value, "Speakeasy does not have this hook");
        };
        entry.is_enabled = is_enabled;
        if let Some(emu) = &mut self.emu {
            for id in &entry.ids {
                emu.enable_hook(*id, is_enabled);
            }
        }
        Ok(())
    }

    /// Disassemble the instruction at an address, in at most `size` bytes: its mnemonic, its operands and both.
    ///
    /// # Errors
    /// `Windows`: if the disassembly fails or the emulator does not exist.
    pub fn disasm(&mut self, address: u64, size: usize) -> Result<(String, String, String)> {
        self.emu()
            .and_then(|emu| emu.get_disasm(address, size))
            .map_err(|_| EmuError::Windows(format!("Failed to disassemble at address: 0x{address:x}")))
    }

    /// Disassemble the instructions in the `size` bytes at an address.
    ///
    /// # Errors
    /// `Windows`: if the read of the bytes fails or the emulator does not exist.
    pub fn disasm_all(&mut self, address: u64, size: usize) -> Result<Vec<Instruction>> {
        let read = |emu: &mut WindowsEmulator| {
            let data = emu.mem_read(address, size)?;
            Ok(emu.disasm_eng.disasm_all(&data, address))
        };
        self.emu()
            .and_then(read)
            .map_err(|_| EmuError::Windows(format!("Failed to disassemble at address: 0x{address:x}")))
    }

    /// Get whether the data starts with the `MZ` header of a PE.
    pub fn is_pe(&self, data: &[u8]) -> bool {
        data.starts_with(b"MZ")
    }

    /// Mount the files of the host directory of the input into the emulated current directory.
    ///
    /// Then the emulated program finds the files next to it, for example data files that it reads from its working
    /// directory. Subdirectories are not mounted.
    fn auto_mount_target_directory(&mut self, path: &str) -> Result<()> {
        let to_error = |error: std::io::Error, path: &Path| {
            EmuError::Value(describe_io_error(&error, &path.to_string_lossy()))
        };
        let resolved = Path::new(path).canonicalize().map_err(|error| to_error(error, Path::new(path)))?;
        let Some(target_dir) = resolved.parent().filter(|directory| directory.is_dir()) else {
            return Ok(());
        };

        let guest_cd = PureWindowsPath::new(&self.config.process.current_dir);
        let children = std::fs::read_dir(target_dir).map_err(|error| to_error(error, target_dir))?;
        let mut children: Vec<PathBuf> = children
            .map(|child| child.map(|child| child.path()))
            .collect::<Result<_, _>>()
            .map_err(|error| to_error(error, target_dir))?;
        children.sort();
        let mut files = Vec::new();
        for child in children.iter().filter(|child| child.is_file()) {
            let name = child.file_name().unwrap_or_default().to_string_lossy();
            files.push((guest_cd.join(&name).to_string(), child.to_string_lossy().into_owned()));
        }
        if files.is_empty() {
            return Ok(());
        }

        let mut config = self.config.model_dump();
        let entries = config
            .as_dict_mut()
            .and_then(|config| config.get_mut("filesystem")?.as_dict_mut()?.get_mut("files")?.as_list_mut());
        if let Some(entries) = entries {
            let make_entry = |(emu_path, path): &(String, String)| {
                Value::from([
                    ("mode", "full_path".into()),
                    ("emu_path", emu_path.as_str().into()),
                    ("path", path.as_str().into()),
                ])
            };
            entries.splice(..0, files.iter().map(make_entry));
        }
        let config = SpeakeasyConfig::model_validate(&config);
        self.config = Rc::new(config.map_err(|error| EmuError::Config(error.to_string()))?);

        log::info!(
            "Auto-mounted {} file(s) from target directory {} into {guest_cd}",
            files.len(),
            target_dir.display()
        );
        for (emu_path, path) in &files {
            log::debug!("  {emu_path} -> {path}");
        }
        Ok(())
    }

    /// Create the emulator for a PE file and load the file as the input image.
    ///
    /// A driver gets the kernel mode emulator. Other PE files get the user mode emulator, and a DLL loads into the
    /// container process. If `path` is given and `auto_mount` is set, the emulator also mounts the files of its directory
    /// into the emulated current directory. `filename` is the file name of the module that the emulated program sees. Use
    /// it when you load from bytes and the sample checks its own file name.
    ///
    /// # Errors
    /// `Input`: if an input is already loaded, neither `path` nor `data` is given, the file does not exist, the input is
    /// not a valid PE, or its architecture is not x86 or x64. `NotSupported`: if the PE is a .NET assembly.
    pub fn load_module(
        &mut self,
        path: Option<&str>,
        data: Option<Vec<u8>>,
        filename: Option<&str>,
    ) -> Result<Shared<RuntimeModule>> {
        self.validate_no_input()?;
        let path = path.filter(|path| !path.is_empty());
        let data = data.filter(|data| !data.is_empty());
        if let Some(path) = path
            && !Path::new(path).exists()
        {
            bail!(Input, "Target file not found: {path}");
        }
        let is_pe = match (&data, path) {
            (Some(data), _) => self.is_pe(data),
            (None, Some(path)) => self.is_pe(&read_start_of_file(path)?),
            (None, None) => bail!(Input, "No emulation target supplied"),
        };
        self.loaded_bins.push(path.map(str::to_owned));
        if !is_pe {
            bail!(Input, "Target file is not a PE");
        }
        if let Some(path) = path.filter(|_| self.auto_mount) {
            self.auto_mount_target_directory(path)?;
        }

        let to_input_error = |error: &dyn std::fmt::Display| {
            EmuError::Input(format!("Target file is not a valid PE: {error}"))
        };
        let mut pe = PeParser::new(path, data.clone(), "").map_err(|error| match error {
            PeError::Format(_) | PeError::Value(_) => to_input_error(&error),
            PeError::Other(_) => error.into(),
        })?;
        self.init_pe_emulator(&mut pe)?;
        self.emu()?.load_module(&mut pe, path, data, filename).map_err(|error| match error {
            // The loader cannot map some files that the parser accepts.
            EmuError::Value(_) => to_input_error(&error),
            _ => error,
        })
    }

    /// Load a `LoadedImage` into the emulator.
    ///
    /// If there is no emulator yet, this creates the user mode emulator, and the image is the input image. An image that is
    /// not an EXE then loads into the container process.
    pub fn load_image(&mut self, image: LoadedImage) -> Result<Shared<RuntimeModule>> {
        let is_input = self.emu.is_none();
        if is_input {
            let arch = if [ARCH_X86, ARCH_AMD64].contains(&image.arch) { image.arch } else { ARCH_X86 };
            let emu = self.init_emulator(arch, false)?;
            if image.module_type != ModuleType::Exe {
                emu.load_container()?;
            }
        }
        self.emu()?.load_image(image, None, is_input)
    }

    /// Add the runs of a loaded module to the run queue, and run the queue.
    ///
    /// The runs are the TLS callbacks and the entry point of the module, and its exports if `runs.exports` is set. For a
    /// driver, `runs.exports` also sends IRPs to its dispatch functions and runs its unload routine. If `runs.children` is
    /// set, the child processes that the module creates run after the module. The kernel mode emulator ignores
    /// `runs.children`. `entry_point` is the RVA at which to start, in place of the entry point of the PE.
    ///
    /// # Errors
    /// `Windows`: if no module is loaded yet.
    pub fn run_module(&mut self, module: &Shared<RuntimeModule>, entry_point: Option<u64>) -> Result<()> {
        let config = self.config.clone();
        self.emu()?.with_execution_budget(|emu| {
            output_active_config(&config);
            emu.run_module(module, entry_point)
        })
    }

    /// Create the user mode emulator and load shellcode into the container process. Return the address of the shellcode.
    ///
    /// `filename` is the file name of the module that the emulated program sees.
    ///
    /// # Errors
    /// `Input`: if an input is already loaded, neither `path` nor `data` is given, the file does not exist, or `arch` is
    /// not x86 or x64.
    pub fn load_shellcode<'a>(
        &mut self,
        path: Option<&str>,
        arch: impl Into<ShellcodeArch<'a>>,
        data: Option<Vec<u8>>,
        filename: Option<&str>,
    ) -> Result<u64> {
        self.validate_no_input()?;
        let arch = arch.into().get_id()?;
        match (path, &data) {
            (None, None) => bail!(Input, "No emulation target supplied"),
            (Some(path), None) if !Path::new(path).exists() => bail!(Input, "Target file not found: {path}"),
            _ => {}
        }
        self.init_emulator(arch, false)?.load_container()?;
        self.loaded_bins.push(path.map(str::to_owned));
        self.emu()?.load_shellcode(path, arch, data, filename)
    }

    /// Run shellcode at the address that `load_shellcode` returned.
    ///
    /// `stack_commit` is the size of the stack in bytes, if `runs.stack_size` of the config is 0, see
    /// `DEFAULT_STACK_COMMIT`. `offset` is the offset in the shellcode at which to start.
    ///
    /// # Errors
    /// `Windows`: if no shellcode is loaded or the emulator is the kernel mode emulator.
    pub fn run_shellcode(&mut self, address: u64, stack_commit: u64, offset: u64) -> Result<()> {
        let config = self.config.clone();
        let emu = self.emu()?;
        if emu.is_kernel_mode {
            bail!(Windows, "Shellcode runs only in the user mode emulator");
        }
        emu.with_execution_budget(|emu| {
            output_active_config(&config);
            emu.run_shellcode(address, stack_commit, offset)
        })
    }

    /// Get the emulation report.
    pub fn get_report(&mut self) -> Result<Report> {
        self.emu()?.get_report()
    }

    /// Get the emulation report as a JSON string.
    pub fn get_json_report(&mut self) -> Result<String> {
        self.emu()?.get_json_report()
    }

    /// Set a callback to fire when the emulated program calls an API.
    ///
    /// The emulator calls `callback(emu, api_name, func, argv)` in place of the API handler. `argv` holds the raw
    /// arguments, and `func(emu, argv)` runs the handler. `func` is `None` when the API has no handler. The callback
    /// returns the return value of the API.
    ///
    /// If more than one hook matches an API that has a handler, all of them run in the order that you added them, and the
    /// API returns the value of the last hook. If the API has no handler, only the hook that you added last runs.
    ///
    /// `module` and `api_name` can have wildcards such as `*`. `argc` and `call_conv` are the number of arguments and the
    /// calling convention of an API that has no handler. The default convention is stdcall.
    pub fn add_api_hook(
        &mut self,
        callback: impl FnMut(
            &mut WindowsEmulator,
            &str,
            Option<OriginalApi<'_>>,
            &mut Vec<u64>,
        ) -> Result<ReturnValue>
        + 'static,
        module: &str,
        api_name: &str,
        argc: usize,
        call_conv: Option<u32>,
    ) -> SpeakeasyHook {
        let hook = ApiHook {
            module: module.to_lowercase(),
            api_name: api_name.to_lowercase(),
            argc,
            call_conv,
            callback: Rc::new(RefCell::new(callback)),
        };
        self.add_hook(vec![HookKind::Api(hook)], 1, 0)
    }

    /// Start emulation at an address in the current run. `count` is the number of instructions, or `None` for no limit.
    pub fn resume(&mut self, address: u64, count: Option<u64>) -> Result<()> {
        let config = self.config.clone();
        self.emu()?.with_execution_budget(|emu| {
            output_active_config(&config);
            emu.resume(address, count.unwrap_or(0))
        })
    }

    /// Stop the emulation.
    pub fn stop(&mut self) -> Result<()> {
        self.emu()?.stop();
        Ok(())
    }

    /// Remove all hooks, so that the emulator does not call a callback again. The report stays available.
    pub fn shutdown(&mut self) {
        self.hooks.clear();
        if let Some(emu) = &mut self.emu {
            emu.hooks.clear();
            emu.are_stops_stale = true;
        }
    }

    /// Run the function at an address as a new run.
    ///
    /// If the run queue is empty, the run starts at once. Otherwise, the emulator adds the run to the end of the queue and
    /// does not start it. `args` are the arguments of the call, with the stdcall convention on x86 and the Microsoft x64
    /// convention on x64.
    pub fn call(&mut self, address: u64, args: &[u64]) -> Result<()> {
        let config = self.config.clone();
        self.emu()?.with_execution_budget(|emu| {
            output_active_config(&config);
            emu.call(address, args)
        })
    }

    /// Set a callback to fire for each instruction from `begin` to `end`, before the instruction runs.
    ///
    /// The callback gets the address and the size of the instruction. If `begin` is greater than `end`, the hook covers all
    /// addresses. This also applies to the ranges of the other hooks.
    pub fn add_code_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, u64, u32) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::Code(Rc::new(RefCell::new(callback)))], begin, end)
    }

    /// Set a callback to fire when the guest runs code in memory that `VirtualAlloc` or a similar API allocated.
    ///
    /// The hook fires the first time that the start of the region runs, and each time that code in the region calls an API.
    /// The callback gets the memory map of the code.
    pub fn add_dyn_code_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, &Shared<MemMap>) -> Result<()> + 'static,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::DynCode(Rc::new(RefCell::new(callback)))], 1, 0)
    }

    /// Set a callback to fire when the guest reads mapped memory. The return value of the callback is not used.
    pub fn add_mem_read_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::ReadMem(Rc::new(RefCell::new(callback)))], begin, end)
    }

    /// Set a callback to fire when the guest writes mapped memory. The return value of the callback is not used.
    pub fn add_mem_write_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::WriteMem(Rc::new(RefCell::new(callback)))], begin, end)
    }

    /// Set a callback to fire when an IN instruction executes.
    ///
    /// The callback gets the port and the size, and returns the value that the instruction reads. Only one IN hook runs for
    /// an instruction: the first hook that is enabled and covers the address.
    ///
    /// In user mode, when `exceptions.dispatch` is set, an IN instruction that no hook handles raises a privileged
    /// instruction exception, as on Windows.
    pub fn add_in_instruction_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, u32, u32) -> Result<u32> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        let callback = InstructionCallback::In(Rc::new(RefCell::new(callback)));
        self.add_hook(vec![HookKind::Instruction(callback)], begin, end)
    }

    /// Set a callback to fire when a SYSCALL or SYSENTER instruction executes.
    ///
    /// The emulator does not run the system call, so the emulation continues at the next instruction.
    pub fn add_syscall_instruction_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        let callback = Rc::new(RefCell::new(callback));
        let kinds = vec![
            HookKind::Instruction(InstructionCallback::Syscall(callback.clone())),
            HookKind::Instruction(InstructionCallback::Sysenter(callback)),
        ];
        self.add_hook(kinds, begin, end)
    }

    /// Set a callback to fire when the guest runs an invalid instruction.
    ///
    /// The callback returns `true` if it handled the instruction, so that the hooks after it do not run, or `false` to let
    /// the next hook handle it.
    pub fn add_invalid_instruction_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator) -> Result<bool> + 'static,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::InvalidInstruction(Rc::new(RefCell::new(callback)))], 1, 0)
    }

    /// Set a callback to fire when the guest accesses unmapped or protected memory.
    ///
    /// The callback returns `false` to stop the hooks after it and fail the access, or `true` to let the next hook handle
    /// the access.
    pub fn add_mem_invalid_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::InvalidMem(Rc::new(RefCell::new(callback)))], 1, 0)
    }

    /// Set a callback to fire for interrupts and CPU exceptions. The callback gets the interrupt number.
    pub fn add_interrupt_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, u32) -> Result<bool> + 'static,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::Interrupt(Rc::new(RefCell::new(callback)))], 1, 0)
    }

    /// Set a callback to fire when the emulator maps memory.
    ///
    /// The callback gets the base, the size, the tag, the permissions and the flags of each new map with a base in the
    /// range.
    pub fn add_mem_map_hook(
        &mut self,
        callback: impl FnMut(&mut WindowsEmulator, u64, u64, Option<&str>, u32, u32) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> SpeakeasyHook {
        self.add_hook(vec![HookKind::MapMem(Rc::new(RefCell::new(callback)))], begin, end)
    }

    /// Get a registry key by path, or by handle if `path` is empty.
    pub fn get_registry_key(&mut self, handle: u64, path: &str) -> Result<Option<Shared<RegKey>>> {
        let emu = self.emu()?;
        Ok(if path.is_empty() {
            RegistryManager::get_key_from_handle(emu, handle)
        } else {
            emu.regman.get_key_from_path(path)
        })
    }

    /// Get the memory map that holds an address, or `None` if the address is not mapped.
    pub fn get_address_map(&mut self, address: u64) -> Result<Option<Shared<MemMap>>> {
        Ok(self.emu()?.get_address_map(address))
    }

    /// Allocate a block of memory in the emulation space, and return its address.
    ///
    /// If the range at `base` is not free, the emulator uses the next free range above it. The default tag is
    /// `speakeasy.None`.
    ///
    /// # Errors
    /// `OutOfMemory`: if no free range below the address limit can hold the block.
    pub fn mem_alloc(&mut self, size: u64, base: Option<u64>, tag: Option<&str>) -> Result<u64> {
        let tag = Some(tag.unwrap_or("speakeasy.None"));
        self.emu()?.mem_map(size, MapOptions { base, tag, ..Default::default() })
    }

    /// Free a block of memory in the emulation space.
    pub fn mem_free(&mut self, base: u64) -> Result<()> {
        self.emu()?.mem_free(base)
    }

    /// Read bytes from a memory address.
    ///
    /// # Errors
    /// `Windows`: if the read fails or the emulator does not exist.
    pub fn mem_read(&mut self, address: u64, size: usize) -> Result<Vec<u8>> {
        self.emu()
            .and_then(|emu| emu.mem_read(address, size))
            .map_err(|_| EmuError::Windows(format!("Failed to read {size} bytes at address: 0x{address:x}")))
    }

    /// Write bytes to a memory address.
    ///
    /// # Errors
    /// `Windows`: if the write fails or the emulator does not exist.
    pub fn mem_write(&mut self, address: u64, data: &[u8]) -> Result<()> {
        self.emu().and_then(|emu| emu.mem_write(address, data)).map_err(|_| {
            EmuError::Windows(format!("Failed to write {} bytes at address: 0x{address:x}", data.len()))
        })
    }

    /// Set the fields of `object` from the bytes at `address`.
    pub fn mem_cast<T: EmuStruct>(&mut self, object: &mut T, address: u64) -> Result<()> {
        self.emu()?.mem_cast(object, address)
    }

    /// Read the value of a register by name. An unknown name is `EmuError::Cpu`.
    pub fn reg_read(&mut self, name: &str) -> Result<u64> {
        let emu = self.emu()?;
        Ok(emu.reg_read(get_register(name)?))
    }

    /// Write a value to a register by name. An unknown name is `EmuError::Cpu`.
    pub fn reg_write(&mut self, name: &str, value: u64) -> Result<()> {
        let emu = self.emu()?;
        emu.reg_write(get_register(name)?, value);
        Ok(())
    }

    /// Get the files that the sample wrote during emulation.
    pub fn get_dropped_files(&mut self) -> Result<Vec<Shared<File>>> {
        self.emu()?.get_dropped_files()
    }

    /// Create a zip archive of the dropped files, or return no bytes if the sample dropped no files.
    ///
    /// The archive has `speakeasy_manifest.json`, which gives the emulated path, the size and the SHA-256 of each file.
    pub fn create_file_archive(&mut self) -> Result<Vec<u8>> {
        let files = self.get_dropped_files()?;
        if files.is_empty() {
            return Ok(Vec::new());
        }
        let mut manifest = Vec::new();
        let mut archive = ZipWriter::new();
        for file in files {
            let mut file = file.borrow_mut();
            let entry = FileManifestEntry {
                path: file.path.clone(),
                file_name: ntpath::basename(&file.path).to_owned(),
                size: file.get_size()?,
                sha256: file.get_hash()?,
            };
            archive.write_file(&entry.file_name, &file.get_contents()?)?;
            manifest.push(model_dump_json(&entry, Some(4)));
        }
        archive.write_file("speakeasy_manifest.json", format!("[{}]", manifest.join(",")).as_bytes())?;
        archive.finish()
    }

    /// Get all valid memory maps in the emulation space.
    pub fn get_mem_maps(&mut self) -> Result<Vec<Shared<MemMap>>> {
        Ok(self.emu()?.get_mem_maps().to_vec())
    }

    /// Get the contents of the memory maps, one map at a time. The maps that are not readable are left out.
    pub fn get_memory_dumps(&mut self) -> Result<impl Iterator<Item = MemoryDump> + '_> {
        let maps = self.get_mem_maps()?;
        let emu = self.emu()?;
        Ok(maps.into_iter().filter_map(|map| {
            let map = map.borrow().clone();
            let data = emu.mem_read(map.base, usize::try_from(map.size).ok()?).ok()?;
            let MemMap { tag, base, size, free, process, .. } = map;
            Some(MemoryDump { tag, base, size, is_free: free, process, data })
        }))
    }

    /// Read a string from emulated memory.
    ///
    /// `width` is the size of a character in bytes. `max_chars` is the maximum number of characters, or 0 to read until the
    /// null terminator.
    pub fn read_mem_string(&mut self, address: u64, width: usize, max_chars: usize) -> Result<String> {
        self.emu()?.read_mem_string(address, width, max_chars)
    }

    /// Get a snapshot of the symbols by address: the DLL and the name.
    ///
    /// The symbols are the exports of the emulated DLLs and the other labels that the emulator adds, such as
    /// `KiSystemCall64`. API traps and forwarder strings are not symbols. Get a new snapshot after the emulator loads a
    /// module or resolves a function.
    pub fn get_symbols(&mut self) -> Result<IndexMap<u64, (String, String)>> {
        Ok(self.emu()?.get_symbols())
    }

    /// Get the value at the top of the stack, which is the return address at the start of a call.
    pub fn get_ret_address(&mut self) -> Result<u64> {
        self.emu()?.get_ret_address()
    }

    /// Write a value at the top of the stack, which is the return address at the start of a call.
    pub fn set_ret_address(&mut self, address: u64) -> Result<()> {
        self.emu()?.set_ret_address(address)
    }

    /// Put a value on the stack and adjust the stack pointer.
    pub fn push_stack(&mut self, value: u64) -> Result<()> {
        self.emu()?.push_stack(value).map(|_| ())
    }

    /// Pop the value at the top of the stack and adjust the stack pointer.
    pub fn pop_stack(&mut self) -> Result<u64> {
        self.emu()?.pop_stack()
    }

    pub fn get_stack_ptr(&mut self) -> Result<u64> {
        Ok(self.emu()?.get_stack_ptr())
    }

    pub fn set_stack_ptr(&mut self, address: u64) -> Result<()> {
        self.emu()?.set_stack_ptr(address);
        Ok(())
    }

    /// Get the value of the current program counter.
    pub fn get_pc(&mut self) -> Result<u64> {
        Ok(self.emu()?.get_pc())
    }

    pub fn set_pc(&mut self, address: u64) -> Result<()> {
        self.emu()?.set_pc(address);
        Ok(())
    }

    /// Set the stack pointer and the frame pointer below `base`, with room for stack arguments.
    ///
    /// Return the stack base and the stack pointer.
    pub fn reset_stack(&mut self, base: u64) -> Result<(u64, u64)> {
        Ok(self.emu()?.reset_stack(base))
    }

    /// Get the base address of the stack.
    pub fn get_stack_base(&mut self) -> Result<u64> {
        Ok(self.emu()?.stack_base)
    }

    /// Get the architecture constant of the emulator.
    pub fn get_arch(&mut self) -> Result<u32> {
        Ok(self.emu()?.get_arch())
    }

    /// Get the size of a pointer in bytes.
    pub fn get_ptr_size(&mut self) -> Result<usize> {
        Ok(self.emu()?.ptr_size)
    }

    /// Get the general-purpose registers and the instruction pointer as zero-padded hex strings.
    pub fn get_all_registers(&mut self) -> Result<IndexMap<String, String>> {
        let emu = self.emu()?;
        let width = 2 + emu.ptr_size * 2;
        let registers = emu.get_register_state().into_iter();
        Ok(registers.map(|(name, value)| (name, format!("{value:#0width$x}"))).collect())
    }

    /// Get the known symbol of an address.
    pub fn get_symbol_from_address(&mut self, address: u64) -> Result<Option<String>> {
        Ok(self.emu()?.get_symbol_from_address(address))
    }

    /// Get a snapshot of the symbols of `get_symbols`, as `dll.name` strings by address.
    pub fn get_api_symbols(&mut self) -> Result<IndexMap<u64, String>> {
        Ok(self.emu()?.get_api_symbols())
    }

    /// Get whether the memory manager mapped or reserved the address.
    pub fn is_address_valid(&mut self, address: u64) -> Result<bool> {
        Ok(self.emu()?.is_address_valid(address))
    }
}

fn get_register(name: &str) -> Result<arch::Register> {
    match arch::lookup_register(name) {
        Some(register) => Ok(register),
        None => bail!(Cpu, "Invalid register access {name}"),
    }
}
