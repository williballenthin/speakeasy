//! The part of the emulator that is only for drivers in kernel mode.
use crate::{
    bail,
    common::PERM_MEM_RX,
    emu_struct::EmuStruct,
    errors::Result,
    memmgr::{MapOptions, PAGE_SIZE},
    profiler::Run,
    pyutil::{ntpath, posixpath},
    report::RunType,
    shared::Shared,
    windows::{
        common::PeParser,
        loaders::{PeLoader, RuntimeModule},
        objman::{Device, Driver, FileObject, IDT, Irp, Object, Process, ProcessOptions},
        regman::RegData,
        winemu::{WindowsEmulator, get_export_aliases},
    },
    winenv::{
        arch,
        defs::{
            enums::REG_VALUE_TYPE,
            nt::{ddk, ntoskrnl as ntos},
        },
    },
};

/// The IOCTL code of the IRP_MJ_DEVICE_CONTROL IRP that the emulator sends to a driver. It is not a real IOCTL code.
pub const DISPATCH_IOCTL: u32 = 0x5D5D_5D5D;

/// The IRPs that the emulator sends to the first device of a driver, in this order.
const DISPATCH_IRPS: [(u32, &str); 6] = [
    (ddk::IRP_MJ_CREATE, "IRP_MJ_CREATE"),
    (ddk::IRP_MJ_DEVICE_CONTROL, "IRP_MJ_DEVICE_CONTROL"),
    (ddk::IRP_MJ_READ, "IRP_MJ_READ"),
    (ddk::IRP_MJ_WRITE, "IRP_MJ_WRITE"),
    (ddk::IRP_MJ_CLOSE, "IRP_MJ_CLOSE"),
    (ddk::IRP_MJ_CLEANUP, "IRP_MJ_CLEANUP"),
];

/// Get whether an NTSTATUS is a success or an informational status, as the NT_SUCCESS macro does.
pub fn is_nt_success(status: u64) -> bool {
    status & 0x8000_0000 == 0
}

/// The state of the emulator that only kernel mode uses.
#[derive(Default)]
pub struct KernelState {
    pub drivers: Vec<Shared<Driver>>,
    /// The address, pool type, size and tag of each pool allocation.
    pub pool_allocs: Vec<(u64, u32, u64, String)>,
    pub irql: u32,
    pub ssdt_ptr: u64,
}

/// The parameters of `WindowsEmulator::create_device_object`.
#[derive(Clone, Debug, Default)]
pub struct DeviceOptions<'a> {
    pub name: &'a str,
    pub driver: Option<Shared<Driver>>,
    pub extension_size: u64,
    pub device_type: u32,
    pub characteristics: u32,
    pub tag: &'a str,
}

impl WindowsEmulator {
    /// Get the process object for the System process (PID 4).
    pub fn get_system_process(&self) -> Option<Shared<Process>> {
        self.processes.iter().find(|process| process.borrow().id == 4).cloned()
    }

    /// Create a driver object for a loaded driver image.
    pub fn create_driver_object(
        &mut self,
        pe: Option<Shared<RuntimeModule>>,
        name: Option<&str>,
    ) -> Result<Shared<Driver>> {
        let mut driver = Driver::new(self);
        driver.init_driver_object(self, name, pe)?;
        let driver = Shared::new(driver);
        self.om.add_object(driver.clone().into());
        self.kernel.drivers.push(driver.clone());
        Ok(driver)
    }

    pub(super) fn init_kernel_machine_structures(&mut self) -> Result<()> {
        self.init_kernel_processes()?;
        self.setup_gdt()?;
        self.init_kernel_sys_modules()?;
        self.setup_kernel_mode()?;
        self.setup_user_shared_data()
    }

    /// Load the input driver. `pe` is the PE that the caller parsed from `path` or `data`.
    pub(super) fn load_kernel_module(
        &mut self,
        pe: &mut PeParser,
        path: Option<&str>,
        data: Option<Vec<u8>>,
        filename: Option<&str>,
    ) -> Result<Shared<RuntimeModule>> {
        let data = data.filter(|data| !data.is_empty());
        let (file_name, mod_name) = match (filename.filter(|name| !name.is_empty()), &data) {
            (Some(filename), _) => {
                let file_name = ntpath::basename(filename).to_owned();
                let mod_name = posixpath::splitext(&file_name).0.to_owned();
                (file_name, mod_name)
            }
            (None, Some(data)) => {
                let hash = crate::artifacts::get_sha256(data);
                (format!("{hash}.sys"), hash)
            }
            (None, None) => {
                let file_name = posixpath::basename(path.unwrap_or("")).to_owned();
                let mod_name = posixpath::splitext(&file_name).0.to_owned();
                (file_name, mod_name)
            }
        };
        self.set_input_metadata(pe)?;

        let emu_path = format!("{}system32\\drivers\\{file_name}", self.get_system_root());
        let loader = PeLoader::new(path.map(str::to_owned), data, "");
        let mut image = loader.make_image(Some(pe))?;
        image.name = mod_name;
        image.emu_path = emu_path;
        let module = self.load_image(image, None, true)?;
        let base = module.borrow().base;
        self.input.borrow_mut().image_base = Some(base);
        Ok(module)
    }

    /// Map a pool allocation in the System process, and tag it with the pool type and `tag`.
    ///
    /// # Errors
    /// `Windows`: if the emulator runs in user mode, which has no pool.
    pub fn pool_alloc(&mut self, pool_type: u32, size: u64, tag: &str) -> Result<u64> {
        if !self.is_kernel_mode {
            bail!(Windows, "pool allocations need kernel mode");
        }
        let name = match pool_type {
            ddk::POOL_TYPE::NonPagedPool => "NonPagedPool",
            ddk::POOL_TYPE::PagedPool => "PagedPool",
            ddk::POOL_TYPE::NonPagedPoolNx => "NonPagedPoolNx",
            _ => "unk",
        };
        let map_tag = format!("api.pool.{name}.{tag}");
        let options =
            MapOptions { tag: Some(&map_tag), process: self.get_system_process(), ..Default::default() };
        let address = self.mem_map(size, options)?;
        self.kernel.pool_allocs.push((address, pool_type, size, tag.to_owned()));
        Ok(address)
    }

    fn init_kernel_sys_modules(&mut self) -> Result<()> {
        let config = self.config.clone();
        let modules = &config.modules.system;
        let group: Vec<_> = modules
            .iter()
            .map(|module| (module.name.clone(), module.base_addr, module.path.clone()))
            .collect();
        self.sys_modules = self.init_module_group(&group, None)?;
        for module_config in modules {
            let Some(driver_config) = &module_config.driver else { continue };
            let module =
                self.sys_modules.iter().find(|module| module.borrow().name == module_config.name).cloned();
            let Some(module) = module else { continue };
            let driver = self.create_driver_object(Some(module), Some(&driver_config.name))?;
            for device in &driver_config.devices {
                self.create_device_object(DeviceOptions {
                    name: &device.name,
                    driver: Some(driver.clone()),
                    ..Default::default()
                })?;
            }
        }
        Ok(())
    }

    fn init_kernel_processes(&mut self) -> Result<()> {
        let config = self.config.clone();
        for entry in &config.processes {
            let is_system = entry.name.to_lowercase() == "system";
            let options = ProcessOptions {
                name: &entry.name,
                path: if is_system { "System" } else { &entry.path },
                base: entry.base_addr,
                cmdline: entry.command_line.as_deref().unwrap_or(""),
                ..Default::default()
            };
            let process = Process::new(self, options)?;
            self.om.add_object(process.clone().into());
            if let Some(pid) = entry.pid {
                process.borrow_mut().id = pid as u32;
            }
            if is_system {
                process.borrow_mut().id = 4;
            }

            let thread = self.new_thread()?;
            thread.borrow_mut().process = Some(process.clone());
            process.borrow_mut().threads.push(thread);
            self.processes.push(process);
        }

        // The System process is the current process at start.
        let system =
            self.processes.iter().find(|process| process.borrow().name.to_lowercase() == "system").cloned();
        if let Some(process) = system {
            self.set_current_process(&process);
        }
        Ok(())
    }

    /// Map the loader data of the PEB of a process if it is not mapped.
    pub(super) fn alloc_kernel_peb(&mut self, process: &Shared<Process>) -> Result<()> {
        if process.borrow().peb_ldr_data.address == 0 {
            let size = process.borrow().peb_ldr_data.sizeof() as u64;
            let (base, size) = self.get_valid_ranges(size, None, None)?;
            let options =
                MapOptions { base: Some(base), tag: Some("emu.struct.PEB_LDR_DATA"), ..Default::default() };
            let base = self.mem_map(size, options)?;
            process.borrow_mut().set_peb_ldr_address(self, base)?;
        }
        Ok(())
    }

    /// Get the address of the PEB of a process, with the loaded modules in its loader lists.
    pub fn get_process_peb(&mut self, process: &Shared<Process>) -> Result<u64> {
        self.alloc_kernel_peb(process)?;
        let modules = self.get_peb_modules();
        process.borrow_mut().init_peb(self, &modules)?;
        Ok(process.borrow().peb.address)
    }

    /// Add a DriverEntry run for a loaded driver, and run the queue.
    ///
    /// If `runs.exports` is true, the emulator also runs the exports, the IRP handlers and the unload routine of the driver
    /// after DriverEntry. See `queue_driver_routines`.
    pub(super) fn run_kernel_module(
        &mut self,
        module: &Shared<RuntimeModule>,
        entry_point: Option<u64>,
    ) -> Result<()> {
        // Create the service key for the driver
        let driver = self.create_driver_object(Some(module.clone()), None)?;
        let (address, reg_path, reg_path_ptr) = {
            let driver = driver.borrow();
            (driver.address, driver.reg_path.clone(), driver.reg_path_ptr)
        };
        let key = self.regman.create_key(&reg_path)?;
        {
            let mut key = key.borrow_mut();
            let image_path = module.borrow().emu_path.as_str().into();
            key.create_value("ImagePath", REG_VALUE_TYPE::REG_EXPAND_SZ, image_path)?;
            // SERVICE_KERNEL_DRIVER, SERVICE_DEMAND_START and SERVICE_ERROR_NORMAL
            key.create_value("Type", REG_VALUE_TYPE::REG_DWORD, RegData::Int(1))?;
            key.create_value("Start", REG_VALUE_TYPE::REG_DWORD, RegData::Int(3))?;
            key.create_value("ErrorControl", REG_VALUE_TYPE::REG_DWORD, RegData::Int(1))?;
        }
        self.regman.create_key(&format!("{reg_path}\\Parameters"))?;

        let (base, rva, ep) = {
            let module = module.borrow();
            (module.base, module.ep, module.get_ep())
        };
        let ep = entry_point.map_or(ep, |offset| base.wrapping_add(offset));
        if entry_point.is_some() || rva > 0 {
            self.add_driver_run(RunType::DriverEntry, None, ep, vec![address, reg_path_ptr]);
        } else {
            self.queue_driver_routines(&driver, None)?;
        }
        self.start()
    }

    /// Create a device object and add it to the device list of its driver.
    pub fn create_device_object(&mut self, options: DeviceOptions) -> Result<Shared<Device>> {
        let mut device = Device::new(self);
        let (name, default_tag) = if options.name.is_empty() {
            (format!("\\Device\\{:x}", device.id), "emu.device.autogen")
        } else {
            (options.name.to_owned(), "emu.object")
        };
        let tag = if options.tag.is_empty() { default_tag } else { options.tag };
        let size = device.sizeof() as u64;
        device.address =
            self.mem_alloc(options.extension_size.saturating_add(size), &format!("{tag}.{name}"))?;
        device.name = name;
        device.file_object = Some(Shared::new(FileObject::new(self)?));
        let device = Shared::new(device);
        self.om.add_object(device.clone().into());

        if let Some(driver) = options.driver {
            driver.borrow_mut().read_back(self)?;
            let address = device.borrow().address;
            {
                let mut device = device.borrow_mut();
                device.object.DriverObject = driver.borrow().address;
                device.driver = Some(driver.clone());
            }
            let first = driver.borrow().object.DeviceObject;
            if first == 0 {
                let mut driver = driver.borrow_mut();
                driver.object.DeviceObject = address;
                driver.write_back(self)?;
            } else {
                let mut next = self.om.get_object_from_addr(first);
                while let Some(Object::Device(current)) = next {
                    let mut current = current.borrow_mut();
                    if current.object.NextDevice == 0 {
                        current.object.NextDevice = address;
                        current.write_back(self)?;
                        break;
                    }
                    next = self.om.get_object_from_addr(current.object.NextDevice);
                }
            }
            driver.borrow_mut().devices.push(device.clone());
        }

        {
            let mut device = device.borrow_mut();
            device.object.Characteristics = options.characteristics;
            device.object.DeviceType = options.device_type;
            if options.extension_size > 0 {
                device.object.DeviceExtension = device.address + size;
            }
            device.write_back(self)?;
        }
        Ok(device)
    }

    /// Create the IRP that the emulator sends to the dispatch routine of `major` for the device at `device`.
    ///
    /// An `IRP_MJ_DEVICE_CONTROL` IRP has the IOCTL code `DISPATCH_IOCTL`.
    pub fn new_dispatch_irp(&mut self, major: u32, device: u64) -> Result<Irp> {
        let mut irp = Irp::new(self)?;
        let location = irp.get_next_stack_loc();
        location.object.MajorFunction = major as u8;
        if major == ddk::IRP_MJ_DEVICE_CONTROL {
            let mut control = location.object.Parameters.get_device_io_control();
            control.IoControlCode = DISPATCH_IOCTL.into();
            location.object.Parameters.set_device_io_control(control);
        }
        irp.dispatch_to(self, device)?;
        Ok(irp)
    }

    /// Add the runs that follow DriverEntry: the exports, the IRP handlers, then the unload routine.
    ///
    /// `entry` is the DriverEntry run, or `None` if the driver has no entry point. The IRP handlers are the ones that
    /// DriverEntry registered. The exports run after DriverEntry, because an export can depend on the state that DriverEntry
    /// sets up.
    ///
    /// Windows unloads a driver whose DriverEntry returns a status that fails `NT_SUCCESS`, and does not call its unload
    /// routine. Then the emulator adds no runs. If DriverEntry ended with an emulator error, such as an unsupported API, the
    /// return value is not the result of DriverEntry, so the emulator adds the runs: they show more of the driver.
    ///
    /// The IRP handlers get one IRP each, for the first device of the driver.
    fn queue_driver_routines(&mut self, driver: &Shared<Driver>, entry: Option<&Shared<Run>>) -> Result<()> {
        if !self.config.runs.exports {
            return Ok(());
        }
        if let Some(entry) = entry.map(|entry| entry.borrow())
            && entry.error.is_none()
            && !is_nt_success(entry.return_value.unwrap_or(0))
        {
            return Ok(());
        }

        let pe = driver.borrow().pe.clone();
        let aliases = pe.map(|pe| get_export_aliases(&pe.borrow().get_exports())).unwrap_or_default();
        if !aliases.is_empty() {
            // Each export gets the same placeholder arguments.
            let args: Vec<u64> = (0..4)
                .map(|index| self.mem_alloc(8, &format!("emu.export_arg_{index}")))
                .collect::<Result<_>>()?;
            for exports in &aliases {
                let name = exports[0].name.as_deref().filter(|name| !name.is_empty());
                self.add_driver_run(RunType::Export, name, exports[0].address, args.clone());
            }
        }

        let (address, device, mj_funcs, on_unload) = {
            let driver = driver.borrow();
            (driver.address, driver.devices.first().cloned(), driver.mj_funcs.clone(), driver.on_unload)
        };
        // TODO: send the IRPs to each device, not only the first device.
        if let Some(device) = device {
            let device = device.borrow().address;
            for (major, name) in DISPATCH_IRPS {
                let function = mj_funcs[major as usize];
                if function != 0 {
                    let irp = self.new_dispatch_irp(major, device)?;
                    self.add_driver_run(RunType::Irp, Some(name), function, vec![device, irp.address]);
                }
            }
        }
        if on_unload != 0 {
            self.add_driver_run(RunType::DriverUnload, None, on_unload, vec![address]);
        }
        Ok(())
    }

    /// Add a run of a driver routine to the queue.
    fn add_driver_run(&mut self, kind: RunType, name: Option<&str>, address: u64, args: Vec<u64>) {
        self.add_run(Shared::new(Run {
            name: name.map(str::to_owned),
            ..Self::new_run(kind, address, args)
        }));
    }

    /// Record the return value of the run. After DriverEntry, add the runs of the other driver routines.
    pub(super) fn on_kernel_run_complete(&mut self) -> Result<()> {
        let Some(run) = self.curr_run.clone() else { return Ok(()) };
        run.borrow_mut().return_value = Some(self.get_return_val());

        for driver in self.kernel.drivers.clone() {
            driver.borrow_mut().read_back(self)?;
        }
        if run.borrow().r#type == Some(RunType::DriverEntry) {
            // The first argument of DriverEntry is the driver object.
            let address = run.borrow().args.first().copied();
            let driver =
                self.kernel.drivers.iter().find(|driver| Some(driver.borrow().address) == address).cloned();
            if let Some(driver) = driver {
                self.queue_driver_routines(&driver, Some(&run))?;
            }
        }
        Ok(())
    }

    /// Get the base address of the kernel image (ntoskrnl.exe).
    pub fn get_kernel_base(&self) -> Result<u64> {
        Ok(self.get_kernel_mod()?.borrow().base)
    }

    /// Get the module of the kernel image.
    ///
    /// # Errors
    /// `Kernel`: if `ntoskrnl` is not loaded.
    pub fn get_kernel_mod(&self) -> Result<Shared<RuntimeModule>> {
        let Some(module) = self.get_mod_by_name("ntoskrnl") else {
            bail!(Kernel, "Failed to get kernel base")
        };
        Ok(module)
    }

    fn setup_kernel_mode(&mut self) -> Result<()> {
        let mut idt = IDT::create(self)?;
        idt.init_descriptors(self)?;
        self.emu_eng.set_idtr(idt.object.Descriptors, idt.object.Limit as u32);

        // Set up the SSDT.
        let mut ssdt = ntos::SSDT::new(self.ptr_size);
        self.kernel.ssdt_ptr = self.get_proc("ntoskrnl", &"KeServiceDescriptorTable".into())?;
        ssdt.NumberOfServices = 256;
        ssdt.pServiceTable = self.mem_alloc(self.ptr_size as u64 * 256, "api.struct.SSDT.services")?;
        self.mem_write(self.kernel.ssdt_ptr, &ssdt.get_bytes())?;

        self.setup_msrs()?;
        self.add_config_symlinks();
        Ok(())
    }

    pub(super) fn add_config_symlinks(&mut self) {
        for link in &self.config.system.symlinks {
            self.om.add_symlink(&link.name, &link.target);
        }
    }

    /// On x64, map a `KiSystemCall64` stub next to the kernel and point the LSTAR MSR to it.
    fn setup_msrs(&mut self) -> Result<()> {
        let module = self.get_kernel_mod()?;
        let (base, image_size, name, table) = {
            let module = module.borrow();
            let table = module.get_export_by_name("KeServiceDescriptorTable").map(|export| export.address);
            (module.base, module.image_size, module.get_base_name().to_owned(), table)
        };
        let Some(table) = table.filter(|address| *address != 0 && self.is_x64() && image_size > 0) else {
            return Ok(());
        };
        let mut add_symbol = |address: u64, symbol: &str| {
            self.symbols.insert(address, (name.clone(), symbol.to_owned()));
        };
        for offset in 0..0x20 {
            add_symbol(table + offset, "KeServiceDescriptorTable");
        }
        add_symbol(table, "KeServiceDescriptorTable.pServiceTable");
        add_symbol(table + 0x10, "KeServiceDescriptorTable.NumberOfServices");

        // Map the compatibility stub next to the kernel image so that its 32-bit relative offsets reach the SSDT.
        let options = MapOptions {
            base: Some(base + image_size),
            perms: PERM_MEM_RX,
            tag: Some("emu.KiSystemCall64"),
            ..Default::default()
        };
        let stub = self.mem_map(PAGE_SIZE, options)?;
        self.symbols.insert(stub, (name, "KiSystemCall64".to_owned()));
        self.emu_eng.write_msr(arch::LSTAR, stub);
        let get_offset = |end: u64| (table.wrapping_sub(stub + end) as i64 as i32).to_le_bytes();
        let code: &[&[u8]] = &[
            b"\x90\x90\xc3",
            &get_offset(7),
            b"\x90\x90\xc3",
            &get_offset(14),
            b"\x90\x90\x90\x90\x90\x90\xc3",
        ];
        self.mem_write(stub, &code.concat())
    }
}
