//! Constants that the engine and the emulator share.

// Memory protection types.
pub const PERM_MEM_NONE: u32 = 0;
pub const PERM_MEM_EXEC: u32 = 0x10;
pub const PERM_MEM_READ: u32 = 0x02;
pub const PERM_MEM_WRITE: u32 = 0x04;
pub const PERM_MEM_RW: u32 = PERM_MEM_READ | PERM_MEM_WRITE;
pub const PERM_MEM_RX: u32 = PERM_MEM_READ | PERM_MEM_EXEC;
pub const PERM_MEM_RWX: u32 = PERM_MEM_READ | PERM_MEM_WRITE | PERM_MEM_EXEC;

/// A memory access that failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum InvalidAccess {
    /// Unmapped memory.
    Exec,
    Read,
    Write,
    /// Mapped memory with a protection that does not allow the access.
    PermWrite,
    PermExec,
    PermRead,
}
