//! Constants and hook types of the emulator.
use std::{cell::RefCell, rc::Rc};

use crate::{
    errors::Result, memmgr::MemMap, shared::Shared, windows::winemu::WindowsEmulator,
    winenv::api::api::ReturnValue,
};

// Memory protection types.
pub const PERM_MEM_NONE: u32 = 0;
pub const PERM_MEM_EXEC: u32 = 0x10;
pub const PERM_MEM_READ: u32 = 0x02;
pub const PERM_MEM_WRITE: u32 = 0x04;
pub const PERM_MEM_RW: u32 = PERM_MEM_READ | PERM_MEM_WRITE;
pub const PERM_MEM_RX: u32 = PERM_MEM_READ | PERM_MEM_EXEC;
pub const PERM_MEM_RWX: u32 = PERM_MEM_READ | PERM_MEM_WRITE | PERM_MEM_EXEC;

/// Whether a 64-bit processor can use an address: bits 48 to 63 are copies of bit 47.
pub fn is_canonical(address: u64) -> bool {
    (address << 16) as i64 >> 16 == address as i64
}

/// A memory access that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidAccess {
    /// Unmapped memory.
    Exec = 2000,
    Read,
    Write,
    /// Mapped memory with a protection that does not allow the access.
    PermWrite,
    PermExec,
    PermRead,
}

/// Identify a hook of the emulator.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct HookId(pub u64);

/// The instruction of an instruction hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HookedInstruction {
    In,
    Out,
    Syscall,
    Sysenter,
}

type Callback<F> = Rc<RefCell<F>>;

/// The original handler of a hooked API. An API hook calls it to run the handler.
pub type OriginalApi<'a> = &'a mut dyn FnMut(&mut WindowsEmulator, &[u64]) -> Result<ReturnValue>;

/// An API hook gets the API name, the original handler if there is one, and the arguments.
pub type ApiHookCallback =
    dyn FnMut(&mut WindowsEmulator, &str, Option<OriginalApi<'_>>, &mut Vec<u64>) -> Result<ReturnValue>;
/// A code or block hook gets the address and the size of the instruction or the block.
pub type CodeHookCallback = dyn FnMut(&mut WindowsEmulator, u64, u32) -> Result<()>;
/// A memory hook gets the kind of the access, the address, the size and the value. A hook for invalid memory returns
/// whether it made the access possible.
pub type MemAccessHookCallback =
    dyn FnMut(&mut WindowsEmulator, MemAccessKind, u64, u32, u64) -> Result<bool>;
/// A map hook gets the base, the size, the tag, the permissions and the flags.
pub type MemMapHookCallback = dyn FnMut(&mut WindowsEmulator, u64, u64, Option<&str>, u32, u32) -> Result<()>;
pub type InterruptHookCallback = dyn FnMut(&mut WindowsEmulator, u32) -> Result<bool>;
/// An IN hook gets the port and the size, and returns the value.
pub type InHookCallback = dyn FnMut(&mut WindowsEmulator, u32, u32) -> Result<u32>;
/// An OUT hook gets the port, the size and the value.
pub type OutHookCallback = dyn FnMut(&mut WindowsEmulator, u32, u32, u32) -> Result<()>;
pub type SyscallHookCallback = dyn FnMut(&mut WindowsEmulator) -> Result<()>;
/// An invalid instruction hook returns whether it handled the instruction.
pub type InvalidInstructionHookCallback = dyn FnMut(&mut WindowsEmulator) -> Result<bool>;
/// A dynamic code hook gets the memory map where the code runs.
pub type DynCodeHookCallback = dyn FnMut(&mut WindowsEmulator, &Shared<MemMap>) -> Result<()>;

/// The access of a memory hook.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MemAccessKind {
    Read,
    Write,
    Invalid(InvalidAccess),
}

/// The callback of an instruction hook.
#[derive(Clone)]
pub enum InstructionCallback {
    In(Callback<InHookCallback>),
    Out(Callback<OutHookCallback>),
    Syscall(Callback<SyscallHookCallback>),
}

/// The type and the callback of a hook.
#[derive(Clone)]
pub enum HookKind {
    /// The guest calls an API, for example `kernel32.CreateFile`.
    Api(ApiHook),
    /// The guest runs code in memory that `VirtualAlloc` or a similar API allocated. The hook fires the first time that
    /// the start of the region runs, and each time that code in the region calls an API.
    DynCode(Callback<DynCodeHookCallback>),
    /// An instruction runs.
    Code(Callback<CodeHookCallback>),
    /// A block of instructions starts.
    Block(Callback<CodeHookCallback>),
    /// The guest reads mapped memory.
    ReadMem(Callback<MemAccessHookCallback>),
    /// The guest writes mapped memory.
    WriteMem(Callback<MemAccessHookCallback>),
    /// The emulator maps memory.
    MapMem(Callback<MemMapHookCallback>),
    /// The guest accesses unmapped or protected memory.
    InvalidMem(Callback<MemAccessHookCallback>),
    /// An interrupt or a CPU exception.
    Interrupt(Callback<InterruptHookCallback>),
    Instruction(InstructionCallback),
    InvalidInstruction(Callback<InvalidInstructionHookCallback>),
    /// Control goes to an API entry. The run loop records the call site.
    ApiEntry,
}

#[derive(Clone)]
pub struct ApiHook {
    /// The module and the API, in lowercase. Both can have wildcards.
    pub module: String,
    pub api_name: String,
    pub argc: usize,
    pub call_conv: Option<u32>,
    pub callback: Callback<ApiHookCallback>,
}

/// A hook of the emulator.
#[derive(Clone)]
pub struct Hook {
    pub id: HookId,
    pub kind: HookKind,
    /// The address range of the hook. `begin > end` means all addresses.
    pub begin: u64,
    pub end: u64,
    /// A disabled hook stays in the emulator, but its callback does not run.
    pub is_enabled: bool,
}

impl Hook {
    /// Get whether an access of `size` bytes at `address` is in the range of the hook.
    pub fn covers(&self, address: u64, size: u64) -> bool {
        self.begin > self.end || (address <= self.end && self.begin < address.saturating_add(size.max(1)))
    }
}
