//! Kernel objects, and the object manager that keeps them.
//!
//! An object that takes the emulator in its methods is behind a `Shared`, so these methods are associated functions with
//! the object as an argument, for example `Process::init_peb(&process, emu, modules)`.
use std::{
    cell::RefCell,
    collections::{HashMap, HashSet},
    ops::{Deref, DerefMut},
    rc::Rc,
};

use indexmap::IndexMap;
use rustc_hash::FxHashMap;

use crate::{
    emu_struct::EmuStruct,
    errors::Result,
    memmgr::MapOptions,
    shared::Shared,
    util::winpath,
    windows::{
        common as winemu,
        fileman::{File, FileMap},
        handles::HandleTable,
        loaders::RuntimeModule,
        regman::RegKey,
        sessman::Window,
        thread_context::{Context, DebugRegisters},
        unwind::FunctionTable,
        winemu::WindowsEmulator,
    },
    winenv::{
        codepage::encode_utf16,
        defs::nt::{ddk, ntoskrnl as ntos},
    },
};

/// Give out the handle values and object IDs of one emulator. The clones share their counters.
///
/// All handle types share one counter, so two open handles never have the same value. The value of a closed handle is
/// not used again, so that a handle value in the report refers to one object for the whole run.
#[derive(Clone, Debug)]
pub struct HandleAllocator(Rc<RefCell<Counters>>);

#[derive(Debug)]
struct Counters {
    handle: u64,
    kernel_object_id: u32,
    /// A configured process ID is the object ID of its process, so no other object gets it.
    process_ids: HashSet<u32>,
}

impl HandleAllocator {
    pub fn new(process_ids: impl IntoIterator<Item = u32>) -> Self {
        let process_ids = process_ids.into_iter().collect();
        Self(Rc::new(RefCell::new(Counters { handle: 0x80, kernel_object_id: 0x400, process_ids })))
    }

    pub fn allocate_handle(&self) -> u64 {
        let mut counters = self.0.borrow_mut();
        counters.handle += 4;
        counters.handle - 4
    }

    pub fn free_handle(&self, _handle: u64) {}

    pub fn allocate_kernel_object_id(&self) -> u32 {
        let mut counters = self.0.borrow_mut();
        loop {
            let id = counters.kernel_object_id;
            counters.kernel_object_id += 4;
            if !counters.process_ids.contains(&id) {
                return id;
            }
        }
    }
}

/// A console window object.
#[derive(Clone, Debug)]
pub struct Console {
    pub handle: u64,
    pub window: Option<Shared<Window>>,
}

impl Console {
    pub fn new(allocator: &HandleAllocator) -> Self {
        Self { handle: allocator.allocate_handle(), window: None }
    }
}

/// The fields that each kernel object has.
#[derive(Clone, Debug)]
pub struct ObjectHeader {
    /// The address of the C struct in guest memory. 0 means that the object has none.
    pub address: u64,
    pub name: String,
    pub ref_cnt: i64,
    pub id: u32,
}

/// The base of the kernel objects: the header and the C struct `T` of the object.
#[derive(Clone, Debug)]
pub struct KernelObject<T> {
    pub header: ObjectHeader,
    pub object: T,
}

impl<T> Deref for KernelObject<T> {
    type Target = ObjectHeader;

    fn deref(&self) -> &ObjectHeader {
        &self.header
    }
}

impl<T> DerefMut for KernelObject<T> {
    fn deref_mut(&mut self) -> &mut ObjectHeader {
        &mut self.header
    }
}

impl<T> KernelObject<T> {
    pub fn new(emu: &WindowsEmulator, object: T) -> Self {
        let id = emu.handle_allocator.allocate_kernel_object_id();
        Self { header: ObjectHeader { address: 0, name: String::new(), ref_cnt: 0, id }, object }
    }
}

impl<T: EmuStruct> KernelObject<T> {
    /// Create an object and map memory for its struct. The memory stays zero until `write_back`.
    fn new_mapped(emu: &mut WindowsEmulator, object: T) -> Result<Self> {
        let mut object = Self::new(emu, object);
        object.address = emu.mem_alloc(object.sizeof() as u64, &object.get_mem_tag())?;
        Ok(object)
    }

    pub fn sizeof(&self) -> usize {
        self.object.sizeof()
    }

    pub fn get_bytes(&self) -> Vec<u8> {
        self.object.get_bytes()
    }

    /// Set the fields of the struct from guest memory.
    pub fn read_back(&mut self, emu: &mut WindowsEmulator) -> Result<()> {
        let data = emu.mem_read(self.address, self.sizeof())?;
        self.object.cast(&data);
        Ok(())
    }

    /// Write the struct to guest memory.
    pub fn write_back(&self, emu: &mut WindowsEmulator) -> Result<()> {
        if self.address == 0 { Ok(()) } else { emu.mem_write(self.address, &self.get_bytes()) }
    }

    pub fn get_mem_tag(&self) -> String {
        format!("emu.struct.{}", T::NAME)
    }
}

/// Declare the kernel object types. Each one dereferences to its `KernelObject`, and `Object` has a variant for it.
macro_rules! kernel_objects {
    ($($variant:ident { $struct:ty }),* $(,)?; $($other:ident),* $(,)?) => {
        $(
            impl Deref for $variant {
                type Target = KernelObject<$struct>;

                fn deref(&self) -> &Self::Target {
                    &self.kernel
                }
            }

            impl DerefMut for $variant {
                fn deref_mut(&mut self) -> &mut Self::Target {
                    &mut self.kernel
                }
            }
        )*

        /// An object that the handle table of a process or the object manager can hold.
        #[derive(Clone, Debug, PartialEq, Eq)]
        pub enum Object {
            $($variant(Shared<$variant>),)*
            $($other(Shared<$other>),)*
        }

        impl Object {
            /// Read or change the header of a kernel object. The result is `None` for the other objects.
            pub fn with_header<R>(&self, access: impl FnOnce(&mut ObjectHeader) -> R) -> Option<R> {
                match self {
                    $(Self::$variant(object) => Some(access(&mut object.borrow_mut().kernel.header)),)*
                    $(Self::$other(_) => None,)*
                }
            }
        }

        $(
            impl From<Shared<$variant>> for Object {
                fn from(object: Shared<$variant>) -> Self {
                    Self::$variant(object)
                }
            }

            impl TryFrom<Object> for Shared<$variant> {
                type Error = ();

                fn try_from(object: Object) -> Result<Self, ()> {
                    if let Object::$variant(object) = object { Ok(object) } else { Err(()) }
                }
            }
        )*
        $(
            impl From<Shared<$other>> for Object {
                fn from(object: Shared<$other>) -> Self {
                    Self::$other(object)
                }
            }

            impl TryFrom<Object> for Shared<$other> {
                type Error = ();

                fn try_from(object: Object) -> Result<Self, ()> {
                    if let Object::$other(object) = object { Ok(object) } else { Err(()) }
                }
            }
        )*
    };
}

kernel_objects! {
    Driver { ntos::DRIVER_OBJECT },
    Device { ntos::DEVICE_OBJECT },
    FileObject { ntos::FILE_OBJECT },
    Irp { ntos::IRP },
    Thread { ntos::ETHREAD },
    Token { NoStruct },
    Process { ntos::EPROCESS },
    Event { ntos::KEVENT },
    Mutant { ntos::KMUTANT },
    Semaphore { ntos::KSEMAPHORE };
    File,
    FileMap,
    RegKey,
    Snapshot,
    IoCompletionPort,
}

impl Object {
    /// Get the object ID of a kernel object.
    pub fn id(&self) -> Option<u32> {
        self.with_header(|header| header.id)
    }

    /// Get the address of a kernel object. 0 means that it has none.
    pub fn address(&self) -> u64 {
        self.with_header(|header| header.address).unwrap_or(0)
    }

    /// Get the name of a kernel object.
    pub fn name(&self) -> String {
        self.with_header(|header| header.name.clone()).unwrap_or_default()
    }
}

/// The struct of an object that has none.
#[derive(Clone, Debug)]
pub struct NoStruct;

/// A `CreateToolhelp32Snapshot` snapshot, with the index of the next entry of each kind.
#[derive(Clone, Debug, Default)]
pub struct Snapshot {
    pub pid: u32,
    pub has_processes: bool,
    /// The process whose threads the snapshot has.
    pub thread_owner: Option<Shared<Process>>,
    pub modules: Vec<Shared<RuntimeModule>>,
    pub process_index: usize,
    pub thread_index: usize,
    pub module_index: usize,
}

/// An I/O completion port with the packets that wait in it.
#[derive(Clone, Debug, Default)]
pub struct IoCompletionPort {
    pub packets: std::collections::VecDeque<(u64, u64, u64)>,
}

/// Set a UNICODE_STRING to a buffer of `length` bytes.
fn set_unicode_string(string: &mut ntos::UNICODE_STRING, length: usize, maximum_length: usize, buffer: u64) {
    string.Length = length as u16;
    string.MaximumLength = maximum_length as u16;
    string.Buffer = buffer;
}

/// A DRIVER_OBJECT.
#[derive(Clone, Debug)]
pub struct Driver {
    kernel: KernelObject<ntos::DRIVER_OBJECT>,
    pub pe: Option<Shared<RuntimeModule>>,
    pub devices: Vec<Shared<Device>>,
    pub ldr_entries: Vec<LdrDataTableEntry>,
    pub mj_funcs: Vec<u64>,
    pub on_unload: u64,
    pub reg_path_ptr: u64,
    pub reg_path: String,
    pub basename: String,
}

impl Driver {
    pub fn new(emu: &mut WindowsEmulator) -> Self {
        Self {
            kernel: KernelObject::new(emu, ntos::DRIVER_OBJECT::new(emu.ptr_size)),
            pe: None,
            devices: Vec::new(),
            ldr_entries: Vec::new(),
            mj_funcs: vec![0; ddk::IRP_MJ_MAXIMUM_FUNCTION as usize + 1],
            on_unload: 0,
            reg_path_ptr: 0,
            reg_path: String::new(),
            basename: String::new(),
        }
    }

    /// Write the registry service path of the driver to guest memory as a UNICODE_STRING.
    fn create_reg_path(&mut self, emu: &mut WindowsEmulator, name: &str) -> Result<()> {
        self.reg_path = format!("\\Registry\\Machine\\System\\CurrentControlSet\\Services\\{name}");
        let buffer = encode_utf16(&format!("{}\0", self.reg_path));

        let mut string = ntos::UNICODE_STRING::new(emu.ptr_size);
        let size = string.sizeof() + buffer.len();
        let address = emu.mem_alloc(size as u64, &format!("emu.object.{}.reg_path", self.name))?;
        let text = address + string.sizeof() as u64;
        set_unicode_string(&mut string, buffer.len() - 2, buffer.len(), text);
        emu.mem_write(address, &string.get_bytes())?;
        emu.mem_write(string.Buffer, &buffer)?;
        self.reg_path_ptr = address;
        Ok(())
    }

    pub fn get_basename(&self) -> String {
        self.basename.to_lowercase()
    }

    /// Create the driver section for the driver, and return its address.
    ///
    /// The section is the loader entry of the driver image. Its load order and memory order lists hold only this entry.
    fn init_driver_section(&mut self, emu: &mut WindowsEmulator) -> Result<u64> {
        let tag = format!("emu.object.{}.DriverSection", self.name);
        let path = self.pe.as_ref().map(|pe| pe.borrow().emu_path.clone()).filter(|path| !path.is_empty());
        let path = path.unwrap_or_else(|| "None".to_owned());

        let mut entry = LdrDataTableEntry::create(emu, &path, Some(&tag))?;
        if let Some(pe) = &self.pe {
            let pe = pe.borrow();
            entry.object.DllBase = pe.base;
            entry.object.EntryPoint = pe.base.wrapping_add(pe.ep);
            entry.object.SizeOfImage = pe.image_size as u32;
        }

        let name = encode_utf16(&path);
        let address = entry.address + entry.sizeof() as u64;
        emu.mem_write(address, &name)?;
        let base_length = encode_utf16(winpath::basename(&path)).len();
        set_unicode_string(&mut entry.object.FullDllName, name.len(), name.len(), address);
        let base_address = address + (name.len() - base_length) as u64;
        set_unicode_string(&mut entry.object.BaseDllName, base_length, base_length, base_address);

        // The emulator has no PsLoadedModuleList, so each list holds only this entry and its links point to their own
        // node.
        let node = entry.address + entry.object.offset_of("InLoadOrderLinks") as u64;
        entry.object.InLoadOrderLinks.Flink = node;
        entry.object.InLoadOrderLinks.Blink = node;
        let node = entry.address + entry.object.offset_of("InMemoryOrderLinks") as u64;
        entry.object.InMemoryOrderLinks.Flink = node;
        entry.object.InMemoryOrderLinks.Blink = node;
        entry.write_back(emu)?;
        let address = entry.address;
        self.ldr_entries.push(entry);
        Ok(address)
    }

    /// Initialize the DRIVER_OBJECT.
    pub fn init_driver_object(
        &mut self,
        emu: &mut WindowsEmulator,
        name: Option<&str>,
        pe: Option<Shared<RuntimeModule>>,
    ) -> Result<()> {
        self.pe = pe;
        let size = self.sizeof();
        self.object.Type = 4;
        self.object.Size = size as u16;
        self.object.DeviceObject = 0;
        self.object.Flags = 2;
        let mut name = name.filter(|name| !name.is_empty()).map(str::to_owned);
        if let Some(pe) = self.pe.clone() {
            let pe = pe.borrow();
            self.object.DriverStart = pe.base;
            self.object.DriverSize = pe.image_size as u32;
            self.object.DriverInit = pe.base.wrapping_add(pe.ep);
            if name.is_none() {
                name = Some(format!("\\Driver\\{}", winpath::file_stem(&pe.path)));
            }
        }
        let string = encode_utf16(name.as_deref().unwrap_or(""));
        if let Some(name) = &name {
            self.name = name.clone();
        }
        let tag_name = match &name {
            Some(name) => name.clone(),
            None if self.pe.is_none() && self.name.is_empty() => "none".to_owned(),
            None => "None".to_owned(),
        };
        let address = emu.mem_alloc((size + string.len()) as u64, &format!("emu.object.{tag_name}"))?;
        set_unicode_string(&mut self.object.DriverName, string.len(), string.len(), address + size as u64);

        let base_name = self.name.rsplit_once('\\').map_or("", |(_, name)| name);
        let base_name = if base_name.is_empty() { "None" } else { base_name }.to_owned();
        self.basename = base_name.clone();
        self.create_reg_path(emu, &base_name)?;

        self.object.DriverSection = self.init_driver_section(emu)?;

        self.address = address;
        let mut data = self.get_bytes();
        data.extend_from_slice(&string);
        emu.mem_write(address, &data)
    }

    /// Set the fields from guest memory, with the dispatch routines that the driver registered.
    pub fn read_back(&mut self, emu: &mut WindowsEmulator) -> Result<()> {
        self.kernel.read_back(emu)?;
        self.mj_funcs = self.object.MajorFunction.clone();
        self.on_unload = self.object.DriverUnload;
        Ok(())
    }
}

/// A DEVICE_OBJECT.
#[derive(Clone, Debug)]
pub struct Device {
    kernel: KernelObject<ntos::DEVICE_OBJECT>,
    pub file_object: Option<Shared<FileObject>>,
    pub driver: Option<Shared<Driver>>,
}

impl Device {
    pub fn new(emu: &mut WindowsEmulator) -> Self {
        let mut kernel = KernelObject::new(emu, ntos::DEVICE_OBJECT::new(emu.ptr_size));
        kernel.object.Type = 0x3;
        kernel.object.Size = kernel.sizeof() as u16;
        kernel.object.ReferenceCount = 1;
        Self { kernel, file_object: None, driver: None }
    }
}

/// A FILE_OBJECT.
#[derive(Clone, Debug)]
pub struct FileObject {
    kernel: KernelObject<ntos::FILE_OBJECT>,
}

impl FileObject {
    pub fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        let mut kernel = KernelObject::new_mapped(emu, ntos::FILE_OBJECT::new(emu.ptr_size))?;
        kernel.object.Type = 0x5;
        kernel.object.Size = kernel.sizeof() as u16;
        Ok(Self { kernel })
    }
}

/// An IO_STACK_LOCATION struct that is part of an IRP.
pub type IoStackLocation = KernelObject<ntos::IO_STACK_LOCATION>;

/// An IRP, the I/O request packet that a driver gets for a device request.
#[derive(Clone, Debug)]
pub struct Irp {
    kernel: KernelObject<ntos::IRP>,
    pub stack_locations: Vec<IoStackLocation>,
}

impl Irp {
    pub fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        let mut kernel = KernelObject::new_mapped(emu, ntos::IRP::new(emu.ptr_size))?;

        let mut location = KernelObject::new(emu, ntos::IO_STACK_LOCATION::new(emu.ptr_size));
        // Map two stack locations, so that IoGetNextIrpStackLocation gets mapped memory.
        location.address = emu.mem_alloc(location.sizeof() as u64 * 2, &location.get_mem_tag())?;
        location.write_back(emu)?;

        let mut overlay = kernel.object.Tail.get_overlay();
        overlay.CurrentStackLocation = location.address + location.sizeof() as u64;
        kernel.object.Tail.set_overlay(overlay);
        kernel.object.Type = 0x6;
        kernel.object.Size = kernel.sizeof() as u16;
        kernel.write_back(emu)?;
        Ok(Self { kernel, stack_locations: vec![location] })
    }

    /// Get the stack location that the caller fills before `IoCallDriver`.
    ///
    /// `CurrentStackLocation` points after it, as in a new IRP that `IoAllocateIrp` gives.
    pub fn get_next_stack_loc(&mut self) -> &mut IoStackLocation {
        &mut self.stack_locations[0]
    }

    /// Do the work of `IoCallDriver`: make the next stack location the current location, for `device_address`.
    ///
    /// The emulator calls this before it calls a dispatch routine with the IRP, so that `IoGetCurrentIrpStackLocation`
    /// in the driver gets the location that the emulator filled.
    pub fn dispatch_to(&mut self, emu: &mut WindowsEmulator, device_address: u64) -> Result<()> {
        let location = self.get_next_stack_loc();
        location.object.DeviceObject = device_address;
        location.write_back(emu)?;
        let address = location.address;
        self.object.StackCount = 1;
        self.object.CurrentLocation = 1;
        let mut overlay = self.object.Tail.get_overlay();
        overlay.CurrentStackLocation = address;
        self.object.Tail.set_overlay(overlay);
        self.write_back(emu)
    }
}

/// A message in the queue of a thread: `hwnd`, `message`, `wParam`, `lParam`, `time` and the point of a MSG.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ThreadMessage {
    pub hwnd: u64,
    pub message: u32,
    pub w_param: u64,
    pub l_param: u64,
}

/// An ETHREAD.
#[derive(Clone, Debug)]
pub struct Thread {
    kernel: KernelObject<ntos::ETHREAD>,
    pub tid: u32,
    pub teb: Option<TEB>,
    pub tls_expansion_slots: HashMap<u64, u64>,
    pub static_tls: HashMap<String, u64>,
    pub message_queue: Vec<ThreadMessage>,
    pub debug_registers: DebugRegisters,
    pub ctx: Option<Context>,
    pub fls: Vec<u64>,
    pub suspend_count: u32,
    /// The threads that run the APCs of this thread after its resume.
    pub pending_apcs: Vec<Shared<Thread>>,
    pub token: Shared<Token>,
    pub stack_base: u64,
    pub stack_commit: u64,
    pub exit_code: Option<u64>,
    pub process: Option<Shared<Process>>,
}

impl Thread {
    pub fn new(emu: &mut WindowsEmulator, stack_base: u64, stack_commit: u64) -> Result<Self> {
        let mut kernel = KernelObject::new_mapped(emu, ntos::ETHREAD::new(emu.ptr_size))?;
        kernel.object.Data.fill(0xFF);
        let ctx = emu.get_thread_context(None)?;
        let token = Shared::new(Token::new(emu));
        kernel.write_back(emu)?;
        Ok(Self {
            tid: kernel.id,
            kernel,
            teb: None,
            tls_expansion_slots: HashMap::new(),
            static_tls: HashMap::new(),
            message_queue: Vec::new(),
            debug_registers: DebugRegisters::default(),
            ctx: Some(ctx),
            fls: Vec::new(),
            suspend_count: 0,
            pending_apcs: Vec::new(),
            token,
            stack_base,
            stack_commit,
            exit_code: None,
            process: None,
        })
    }

    pub fn init_teb(&mut self, emu: &mut WindowsEmulator, teb_addr: u64, peb_addr: u64) -> Result<()> {
        if self.teb.is_none() {
            self.teb = Some(TEB::create(emu, teb_addr)?);
        }
        let process_id = self.process.as_ref().map_or(0, |process| process.borrow().id);
        let tid = self.tid;
        let (stack_base, stack_commit) = (self.stack_base, self.stack_commit);
        let teb = self.get_cached_teb()?;
        teb.object.NtTib.StackBase = stack_base;
        teb.object.NtTib.Self_ = teb_addr;
        teb.object.NtTib.StackLimit = stack_commit;
        teb.object.ProcessEnvironmentBlock = peb_addr;
        teb.object.ClientId.UniqueProcess = process_id as u64;
        teb.object.ClientId.UniqueThread = tid as u64;
        teb.write_back(emu)
    }

    /// Get the TEB with the fields of the last read or write.
    pub fn get_cached_teb(&mut self) -> Result<&mut TEB> {
        let tid = self.tid;
        self.teb.as_mut().ok_or_else(|| crate::errors::EmuError::Value(format!("thread {tid} has no TEB")))
    }

    /// Get the TEB of the thread, read back from guest memory. A thread without `init_teb` gives an error.
    pub fn get_teb(&mut self, emu: &mut WindowsEmulator) -> Result<&mut TEB> {
        let teb = self.get_cached_teb()?;
        teb.read_back(emu)?;
        Ok(teb)
    }

    /// Give the thread a copy of the static TLS data of the module at TLS index 0.
    ///
    /// The thread keeps the copy for later runs of the same module. A thread without `init_teb` gives an error.
    pub fn init_tls(&mut self, emu: &mut WindowsEmulator, data: &[u8], modname: &str) -> Result<()> {
        let slots = match self.static_tls.get(modname) {
            Some(slots) => *slots,
            None => {
                let block = emu.mem_alloc(data.len().max(1) as u64, &format!("emu.tls.{modname}.data"))?;
                emu.mem_write(block, data)?;
                let slots = emu.mem_alloc(emu.ptr_size as u64, &format!("emu.tls.{modname}"))?;
                emu.write_ptr(slots, block)?;
                self.static_tls.insert(modname.to_owned(), slots);
                slots
            }
        };
        let teb = self.get_cached_teb()?;
        teb.object.ThreadLocalStoragePointer = slots;
        teb.write_back(emu)
    }
}

/// A TOKEN object.
#[derive(Clone, Debug)]
pub struct Token {
    kernel: KernelObject<NoStruct>,
}

impl Token {
    pub fn new(emu: &WindowsEmulator) -> Self {
        Self { kernel: KernelObject::new(emu, NoStruct) }
    }
}

/// The parameters of `Process::new`.
#[derive(Clone, Debug)]
pub struct ProcessOptions<'a> {
    pub pe: Option<Shared<RuntimeModule>>,
    pub user_modules: Vec<Shared<RuntimeModule>>,
    pub name: &'a str,
    pub path: &'a str,
    pub cmdline: &'a str,
    pub base: u64,
    pub session: u32,
    pub fixed_peb: bool,
    pub cd: &'a str,
}

impl Default for ProcessOptions<'_> {
    fn default() -> Self {
        Self {
            pe: None,
            user_modules: Vec::new(),
            name: "",
            path: "",
            cmdline: "",
            base: 0,
            session: 0,
            fixed_peb: true,
            cd: "",
        }
    }
}

/// An EPROCESS. `id` is the process ID; a config entry with a pid sets it.
#[derive(Clone, Debug)]
pub struct Process {
    kernel: KernelObject<ntos::EPROCESS>,
    pub ldr_entries: Vec<LdrDataTableEntry>,
    /// The modules in the loader lists of this process, by base address.
    peb_modules: IndexMap<u64, Shared<RuntimeModule>>,
    pub base: u64,
    pub modules: Vec<Shared<RuntimeModule>>,
    pub threads: Vec<Shared<Thread>>,
    pub handles: HandleTable<Object>,
    pub console: Option<Console>,
    pub curr_thread: Option<Shared<Thread>>,
    pub cmdline: String,
    /// The command line buffers that GetCommandLineA/W and the msvcrt WinMain helpers return, by character width.
    pub command_line_buffers: HashMap<usize, u64>,
    pub winmain_command_line_buffers: HashMap<usize, u64>,
    pub session: u32,
    pub token: Shared<Token>,
    pub pe: Option<Shared<RuntimeModule>>,
    pub pe_data: Option<Vec<u8>>,
    /// The SHA-256 of the file of the image.
    pub image_hash: Option<String>,
    /// The process that created this process.
    pub parent: Option<Shared<Process>>,
    pub is_modified: bool,
    pub veh_handlers: Vec<u64>,
    pub next_tls_index: u32,
    pub next_fls_index: u32,
    pub unhandled_exception_filter: u64,
    /// RtlAddFunctionTable and RtlInstallFunctionTableCallback add unwind data for code outside the images.
    pub function_tables: Vec<FunctionTable>,
    pub cd: String,
    pub env: IndexMap<String, String>,
    /// The size of the last heap block at each address.
    pub heap_sizes: FxHashMap<u64, u64>,
    /// The standard input, output and error handles.
    std_handles: [u64; 3],
    pub peb: PEB,
    pub peb_ldr_data: PebLdrData,
    pub is_peb_active: bool,
    pub initializing_peb: bool,
    pub path: String,
    pub image: String,
    pub title: String,
}

/// Split a command line into the program name and the rest as CreateProcess does: a quoted name ends at the next quote, any
/// other at white space.
pub fn split_program_name(cmdline: &str) -> (&str, &str) {
    // Unicode white space, and the ASCII separators 0x1C to 0x1F
    let is_space = |c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c);
    let head = cmdline.trim_start_matches(is_space);
    match head.strip_prefix('"') {
        Some(quoted) => quoted.split_once('"').unwrap_or((quoted, "")),
        None => head.split_once(is_space).unwrap_or((head, "")),
    }
}

/// Get the index of STD_INPUT_HANDLE, STD_OUTPUT_HANDLE or STD_ERROR_HANDLE in the standard handles.
fn get_std_handle_index(device: u64) -> Option<usize> {
    match device as u32 {
        0xFFFF_FFF6 => Some(0),
        0xFFFF_FFF5 => Some(1),
        0xFFFF_FFF4 => Some(2),
        _ => None,
    }
}

impl Process {
    /// Get the processes that led to this process, from its parent on.
    pub fn get_ancestors(&self) -> impl Iterator<Item = Shared<Process>> {
        std::iter::successors(self.parent.clone(), |process| process.borrow().parent.clone())
    }

    /// Get the command line without the name of this program, which a copy of the program has not in common.
    pub fn get_arguments(&self) -> &str {
        let (name, rest) = split_program_name(&self.cmdline);
        let is_program = winpath::file_stem(name).eq_ignore_ascii_case(winpath::file_stem(&self.path));
        if is_program { rest.trim() } else { self.cmdline.trim() }
    }

    pub fn new(emu: &mut WindowsEmulator, options: ProcessOptions) -> Result<Shared<Self>> {
        let ProcessOptions { pe, user_modules, name, path, cmdline, base, session, fixed_peb, cd } = options;
        // Make ActiveProcessLinks an empty list. ntoskrnl::EPROCESS gives the offsets.
        let mut kernel = KernelObject::new(emu, ntos::EPROCESS::new(emu.ptr_size));
        let tag = kernel.get_mem_tag();
        let map_options = MapOptions { base: Some(0xE000_0000), tag: Some(&tag), ..Default::default() };
        kernel.address = emu.mem_map(kernel.sizeof() as u64, map_options)?;
        let list_entry = kernel.address + if emu.is_x64() { 0x188 } else { 0x88 };
        emu.write_ptr(list_entry, list_entry)?;
        emu.write_ptr(list_entry + emu.ptr_size as u64, list_entry)?;
        kernel.name = name.to_owned();

        let token = Shared::new(Token::new(emu));
        emu.om.add_object(token.clone().into());
        // As on Windows, a new process gets a copy of the current directory and environment of its parent, unless
        // cd gives another directory. The first process gets them from the config.
        let cd = if cd.is_empty() { emu.get_cd() } else { cd.to_owned() };
        let env = emu.get_env();
        let peb = new_peb(emu, fixed_peb)?;
        let peb_ldr_data = KernelObject::new(emu, ntos::PEB_LDR_DATA::new(emu.ptr_size));
        let mut process = Self {
            kernel,
            ldr_entries: Vec::new(),
            peb_modules: IndexMap::new(),
            base,
            modules: user_modules,
            threads: Vec::new(),
            handles: HandleTable::new(emu.handle_allocator.clone()),
            console: None,
            curr_thread: None,
            cmdline: cmdline.to_owned(),
            command_line_buffers: HashMap::new(),
            winmain_command_line_buffers: HashMap::new(),
            session,
            token,
            pe,
            pe_data: None,
            image_hash: None,
            parent: None,
            is_modified: false,
            veh_handlers: Vec::new(),
            next_tls_index: 0,
            next_fls_index: 0,
            unhandled_exception_filter: 0,
            function_tables: Vec::new(),
            cd,
            env,
            heap_sizes: FxHashMap::default(),
            std_handles: [0xF001, 0xF002, 0xF003],
            peb,
            peb_ldr_data,
            is_peb_active: false,
            initializing_peb: false,
            path: path.to_owned(),
            image: winpath::basename(path).to_owned(),
            title: String::new(),
        };
        process.set_process_parameters(emu)?;

        let is_console_image = |pe: &Shared<RuntimeModule>| {
            pe.borrow()
                .get_pe_metadata()
                .is_some_and(|metadata| metadata.subsystem as u32 == ddk::WINDOWS_CONSOLE)
        };
        if process.pe.as_ref().is_some_and(is_console_image) {
            process.alloc_console(emu);
        }
        Ok(Shared::new(process))
    }

    pub fn set_peb_ldr_address(&mut self, emu: &mut WindowsEmulator, address: u64) -> Result<()> {
        self.peb.object.Ldr = address;
        self.peb.write_back(emu)?;
        self.peb_ldr_data.address = address;
        Ok(())
    }

    pub fn set_process_parameters(&mut self, emu: &mut WindowsEmulator) -> Result<()> {
        self.peb.object.ProcessParameters = create_process_parameters(emu, self)?;
        self.peb.write_back(emu)
    }

    pub fn alloc_console(&mut self, emu: &mut WindowsEmulator) {
        let console = self.console.get_or_insert_with(|| Console::new(&emu.handle_allocator));
        let handle = emu.sessman.create_window(Window { process_id: self.kernel.id, ..Default::default() });
        console.window = emu.sessman.get_window(handle);
    }

    pub fn get_desktop_name(&self, emu: &WindowsEmulator) -> String {
        let station = emu.sessman.get_current_station();
        let desktop = emu.sessman.get_current_desktop();
        format!("{}\\{}", station.borrow().name, desktop.borrow().name)
    }

    pub fn get_std_handle(&self, device: u64) -> u64 {
        get_std_handle_index(device).map_or(0, |index| self.std_handles[index])
    }

    pub fn set_std_handle(&mut self, device: u64, handle: u64) -> bool {
        let index = get_std_handle_index(device);
        if let Some(index) = index {
            self.std_handles[index] = handle;
        }
        index.is_some()
    }

    pub fn stdin(&self) -> u64 {
        self.std_handles[0]
    }

    pub fn stdout(&self) -> u64 {
        self.std_handles[1]
    }

    pub fn stderr(&self) -> u64 {
        self.std_handles[2]
    }

    pub fn get_ep(&self) -> Option<u64> {
        self.pe.as_ref().map(|pe| pe.borrow().get_ep())
    }

    /// Get the process ID.
    pub fn pid(&self) -> u32 {
        self.id
    }

    pub fn peb_modules(&self) -> &IndexMap<u64, Shared<RuntimeModule>> {
        &self.peb_modules
    }

    pub fn remove_all_modules_from_peb(&mut self) {
        self.ldr_entries.clear();
        self.peb_modules.clear();
    }

    pub fn add_module_to_peb(
        &mut self,
        emu: &mut WindowsEmulator,
        module: &Shared<RuntimeModule>,
    ) -> Result<()> {
        self.add_ldr_entry(emu, module)?;
        self.sync_peb_module_links(emu)
    }

    /// Add the loader entry of a mapped image, if it has none. `peb_modules` finds a module by its base, and
    /// `ldr_entries` keeps the load order.
    fn add_ldr_entry(&mut self, emu: &mut WindowsEmulator, module: &Shared<RuntimeModule>) -> Result<()> {
        let (base, ep, image_size, emu_path) = {
            let module = module.borrow();
            (module.base, module.ep, module.image_size, module.emu_path.clone())
        };
        if self.peb_modules.contains_key(&base) {
            return Ok(());
        }
        let mut entry = LdrDataTableEntry::create(emu, &emu_path, None)?;
        entry.object.DllBase = base;
        entry.object.EntryPoint = base.wrapping_add(ep);
        entry.object.SizeOfImage = image_size as u32;
        let name = encode_utf16(&format!("{emu_path}\0"));
        let address = entry.address + entry.sizeof() as u64;
        emu.mem_write(address, &name)?;
        let base_length = encode_utf16(winpath::basename(&emu_path)).len() + 2;
        set_unicode_string(&mut entry.object.FullDllName, name.len() - 2, name.len(), address);
        let base_address = address + (name.len() - base_length) as u64;
        set_unicode_string(&mut entry.object.BaseDllName, base_length - 2, base_length, base_address);
        entry.write_back(emu)?;

        self.ldr_entries.push(entry);
        self.peb_modules.insert(base, module.clone());
        Ok(())
    }

    /// Remove the loader entry of a module when the loader undoes a load. The module memory is not freed.
    pub fn remove_module_from_peb(&mut self, emu: &mut WindowsEmulator, base: u64) -> Result<()> {
        if self.peb_modules.shift_remove(&base).is_none() {
            return Ok(());
        }
        self.ldr_entries.retain(|entry| entry.object.DllBase != base);
        self.sync_peb_module_links(emu)
    }

    /// Link the entries of each loader list into a ring through the list head in PEB_LDR_DATA.
    fn sync_peb_module_links(&mut self, emu: &mut WindowsEmulator) -> Result<()> {
        type Links<T> = fn(&mut T) -> &mut ntos::LIST_ENTRY;
        type List =
            (&'static str, Links<ntos::PEB_LDR_DATA>, &'static str, Links<ntos::LDR_DATA_TABLE_ENTRY>);
        const LISTS: [List; 3] = [
            (
                "InLoadOrderModuleList",
                |data| &mut data.InLoadOrderModuleList,
                "InLoadOrderLinks",
                |entry| &mut entry.InLoadOrderLinks,
            ),
            (
                "InMemoryOrderModuleList",
                |data| &mut data.InMemoryOrderModuleList,
                "InMemoryOrderLinks",
                |entry| &mut entry.InMemoryOrderLinks,
            ),
            (
                "InInitializationOrderModuleList",
                |data| &mut data.InInitializationOrderModuleList,
                "InInitializationOrderLinks",
                |entry| &mut entry.InInitializationOrderLinks,
            ),
        ];
        let main_base = self.pe.as_ref().map_or(self.base, |pe| pe.borrow().base);
        for (head_field, get_head, link_field, get_link) in LISTS {
            let head = self.peb_ldr_data.address + self.peb_ldr_data.object.offset_of(head_field) as u64;
            // The indexes in ldr_entries of the entries of this list, and the addresses of their links.
            let mut nodes: Vec<(usize, u64)> = Vec::new();
            for (index, entry) in self.ldr_entries.iter_mut().enumerate() {
                let node = entry.address + entry.object.offset_of(link_field) as u64;
                let base = entry.object.DllBase;
                if link_field == "InInitializationOrderLinks"
                    && base == main_base
                    && self.peb_modules[&base].borrow().is_exe()
                {
                    // Windows does not put the main executable in the initialization order list.
                    let link = get_link(&mut entry.object);
                    (link.Flink, link.Blink) = (node, node);
                    continue;
                }
                nodes.push((index, node));
            }

            let sentinel = get_head(&mut self.peb_ldr_data.object);
            sentinel.Flink = nodes.first().map_or(head, |(_, node)| *node);
            sentinel.Blink = nodes.last().map_or(head, |(_, node)| *node);
            for (i, (index, _)) in nodes.iter().enumerate() {
                let link = get_link(&mut self.ldr_entries[*index].object);
                link.Blink = if i > 0 { nodes[i - 1].1 } else { head };
                link.Flink = nodes.get(i + 1).map_or(head, |(_, node)| *node);
            }
        }

        for entry in &self.ldr_entries {
            entry.write_back(emu)?;
        }
        self.peb_ldr_data.write_back(emu)?;
        self.peb.object.Ldr = self.peb_ldr_data.address;
        self.peb.write_back(emu)
    }

    /// Add the loader entries of `modules`.
    ///
    /// A second call adds only the new modules. It keeps the existing loader entries, also the entries of the modules
    /// that the guest loaded.
    pub fn init_peb(&mut self, emu: &mut WindowsEmulator, modules: &[Shared<RuntimeModule>]) -> Result<()> {
        for module in modules {
            self.add_ldr_entry(emu, module)?;
        }
        self.sync_peb_module_links(emu)
    }
}

/// Write the RTL_USER_PROCESS_PARAMETERS of a process, and return their address.
fn create_process_parameters(emu: &mut WindowsEmulator, process: &Process) -> Result<u64> {
    let mut parameters = KernelObject::new(emu, ntos::RTL_USER_PROCESS_PARAMETERS::new(emu.ptr_size));
    let separator = if process.cd.ends_with('\\') { "" } else { "\\" };
    let strings = [
        encode_utf16(&format!("{}\0", process.path)),
        encode_utf16(&format!("{}\0", process.cmdline)),
        encode_utf16(&format!("{}{separator}\0", process.cd)),
        encode_utf16("WinSta0\\Default\0"),
    ];
    let struct_size = parameters.sizeof();
    let size = struct_size + strings.iter().map(Vec::len).sum::<usize>();
    parameters.address =
        emu.mem_alloc(size as u64, &format!("{}.ProcessParameters", process.get_mem_tag()))?;

    let mut addresses = [0; 4];
    let mut offset = parameters.address + struct_size as u64;
    for (string, address) in strings.iter().zip(&mut addresses) {
        emu.mem_write(offset, string)?;
        *address = offset;
        offset += string.len() as u64;
    }

    let object = &mut parameters.object;
    object.MaximumLength = size as u32;
    object.Length = size as u32;
    object.Flags = 1;
    object.StandardInput = process.stdin();
    object.StandardOutput = process.stdout();
    object.StandardError = process.stderr();
    let fields = [
        &mut object.ImagePathName,
        &mut object.CommandLine,
        &mut object.CurrentDirectory.DosPath,
        &mut object.DesktopInfo,
    ];
    for ((field, string), address) in fields.into_iter().zip(&strings).zip(addresses) {
        set_unicode_string(field, string.len() - 2, string.len(), address);
    }
    parameters.write_back(emu)?;
    Ok(parameters.address)
}

/// The process environment block.
///
/// Shellcode often walks the loader lists of the PEB to find modules and their exports.
pub type PEB = KernelObject<ntos::PEB>;

fn new_peb(emu: &mut WindowsEmulator, fixed: bool) -> Result<PEB> {
    let mut peb = KernelObject::new(emu, ntos::PEB::new(emu.ptr_size));
    let is_fixed = fixed && !emu.is_kernel_mode && emu.get_address_map(winemu::PEB_ADDRESS).is_none();
    let base = is_fixed.then_some(winemu::PEB_ADDRESS);
    let tag = peb.get_mem_tag();
    peb.address =
        emu.mem_map(peb.sizeof() as u64, MapOptions { base, tag: Some(&tag), ..Default::default() })?;
    Ok(peb)
}

/// The thread environment block.
pub type TEB = KernelObject<ntos::TEB>;

impl TEB {
    /// Create the TEB of a thread at `address`, or in new memory if `address` is 0.
    pub fn create(emu: &mut WindowsEmulator, address: u64) -> Result<Self> {
        let object = ntos::TEB::new(emu.ptr_size);
        if address == 0 {
            return KernelObject::new_mapped(emu, object);
        }
        let mut teb = KernelObject::new(emu, object);
        teb.address = address;
        Ok(teb)
    }
}

pub type PebLdrData = KernelObject<ntos::PEB_LDR_DATA>;

pub type LdrDataTableEntry = KernelObject<ntos::LDR_DATA_TABLE_ENTRY>;

impl LdrDataTableEntry {
    /// Map the loader entry of a module, with room for its name after the struct.
    pub fn create(emu: &mut WindowsEmulator, dll_name: &str, tag: Option<&str>) -> Result<Self> {
        let mut entry = KernelObject::new(emu, ntos::LDR_DATA_TABLE_ENTRY::new(emu.ptr_size));
        let size = entry.sizeof() + encode_utf16(dll_name).len() + 2;
        let default_tag = entry.get_mem_tag();
        entry.address = emu.mem_alloc(size as u64, tag.unwrap_or(&default_tag))?;
        Ok(entry)
    }
}

/// The interrupt descriptor table.
///
/// The kernel emulator loads the table address into IDTR, so a sample can find and read the table. The descriptors point
/// into the kernel image. The emulator does not send interrupts through them.
pub type IDT = KernelObject<ntos::IDT>;

impl IDT {
    pub fn create(emu: &mut WindowsEmulator) -> Result<Self> {
        KernelObject::new_mapped(emu, ntos::IDT::new(emu.ptr_size))
    }

    pub fn init_descriptors(&mut self, emu: &mut WindowsEmulator) -> Result<()> {
        let mut table = ntos::DESCRIPTOR_TABLE::new(emu.ptr_size);
        let kernel_base = emu.get_kernel_base()?;
        let descriptors =
            emu.mem_alloc(table.sizeof() as u64, &format!("{}.idt_entries", self.get_mem_tag()))?;
        self.object.Limit = 0xFFF;
        self.object.Descriptors = descriptors;
        for (i, entry) in table.Table.iter_mut().enumerate() {
            entry.OffsetLow = 4 * i as u16;
            entry.Base = kernel_base as u32;
        }
        for entry in &mut table.Table64 {
            entry.OffsetLow = kernel_base as u16;
            entry.OffsetMiddle = (kernel_base >> 16) as u16;
            entry.OffsetHigh = (kernel_base >> 32) as u32;
        }
        emu.mem_write(descriptors, &table.get_bytes())?;
        self.write_back(emu)
    }
}

/// A KEVENT.
#[derive(Clone, Debug)]
pub struct Event {
    kernel: KernelObject<ntos::KEVENT>,
    pub signaled: bool,
    pub manual_reset: bool,
}

impl Event {
    pub fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        let kernel = KernelObject::new_mapped(emu, ntos::KEVENT::new(emu.ptr_size))?;
        // A new event is signaled, so a wait on an event that no handler sets or resets returns at once.
        Ok(Self { kernel, signaled: true, manual_reset: true })
    }
}

/// A KMUTANT.
#[derive(Clone, Debug)]
pub struct Mutant {
    kernel: KernelObject<ntos::KMUTANT>,
}

impl Mutant {
    pub fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        Ok(Self { kernel: KernelObject::new_mapped(emu, ntos::KMUTANT::new(emu.ptr_size))? })
    }
}

/// A KSEMAPHORE.
#[derive(Clone, Debug)]
pub struct Semaphore {
    kernel: KernelObject<ntos::KSEMAPHORE>,
}

impl Semaphore {
    pub fn new(emu: &mut WindowsEmulator) -> Result<Self> {
        Ok(Self { kernel: KernelObject::new_mapped(emu, ntos::KSEMAPHORE::new(emu.ptr_size))? })
    }
}

/// Keep the kernel objects and the symbolic links of the emulator.
#[derive(Debug)]
pub struct ObjectManager {
    allocator: HandleAllocator,
    /// The objects by address. The objects without an address share the key 0, so only the first of them is here.
    objects: IndexMap<u64, Object>,
    pub symlinks: Vec<(String, String)>,
}

impl ObjectManager {
    pub fn new(allocator: HandleAllocator) -> Self {
        Self { allocator, objects: IndexMap::new(), symlinks: Vec::new() }
    }

    pub fn add_symlink(&mut self, link: &str, device: &str) {
        self.symlinks.push((link.to_owned(), device.to_owned()));
    }

    pub fn add_object(&mut self, object: Object) {
        self.objects.entry(object.address()).or_insert_with(|| object.clone());
        object.with_header(|header| {
            if header.id == 0 {
                header.id = self.allocator.allocate_kernel_object_id();
            }
            header.ref_cnt += 1;
        });
    }

    pub fn objects(&self) -> impl Iterator<Item = &Object> {
        self.objects.values()
    }

    /// Remove an object from the object manager.
    pub fn remove_object(&mut self, object: &Object) {
        let address = self.objects.iter().find(|(_, other)| *other == object).map(|(address, _)| *address);
        if let Some(address) = address.filter(|address| *address != 0) {
            self.objects.shift_remove(&address);
        }
    }

    /// Decrement the reference count of an object, and remove the object when the count is 0.
    pub fn dec_ref(&mut self, object: &Object) -> Option<i64> {
        let count = object.with_header(|header| {
            header.ref_cnt -= 1;
            header.ref_cnt
        })?;
        if count <= 0 {
            self.remove_object(object);
        }
        Some(count)
    }

    pub fn new_id(&self) -> u32 {
        self.allocator.allocate_kernel_object_id()
    }

    pub fn get_object_from_addr(&self, address: u64) -> Option<Object> {
        if address == 0 { None } else { self.objects.get(&address).cloned() }
    }

    /// Get the object at the address of `object`. All objects without an address give the first of them.
    pub fn get_registered_object(&self, object: &Object) -> Option<Object> {
        self.objects.get(&object.address()).cloned()
    }

    pub fn get_object_from_id(&self, id: u64) -> Option<Object> {
        self.objects.values().find(|object| object.id().map(u64::from) == Some(id)).cloned()
    }

    /// Get the object with a name, also through a symbolic link.
    pub fn get_object_from_name(&self, name: &str) -> Option<Object> {
        let find = |name: &str| {
            let name = name.trim_end_matches('\\').to_lowercase();
            self.objects.values().find(|object| {
                let other = object.name();
                !other.is_empty() && other.to_lowercase() == name
            })
        };
        if name.is_empty() {
            return None;
        }
        let name = name.trim_end_matches('\\').to_lowercase();
        let object = find(&name).or_else(|| {
            let (_, target) = self.symlinks.iter().find(|(link, _)| link.to_lowercase() == name)?;
            find(target)
        });
        object.cloned()
    }
}

/// Write the struct of a shared kernel object to guest memory.
#[macro_export]
macro_rules! write_back {
    ($emu:expr, $object:expr) => {{
        let object = $object.borrow().clone();
        object.write_back($emu)
    }};
}
