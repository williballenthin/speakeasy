//! The errors of the emulator.
use crate::{common::InvalidAccess, windows::guest_callbacks::CallbackError};

/// An error of the emulator. The variants follow the error classes of the Python version.
#[derive(Clone, Debug, thiserror::Error)]
pub enum EmuError {
    /// The configuration is not valid.
    #[error("{0}")]
    Config(String),
    /// The input file or its architecture is not supported.
    #[error("{0}")]
    Input(String),
    /// The emulator does not support the input, for example a .NET assembly.
    #[error("{0}")]
    NotSupported(String),
    #[error("{0}")]
    Api(String),
    /// An error of the CPU state, for example an instruction that does not decode.
    #[error("{0}")]
    Cpu(String),
    /// No free range of the address space can hold an allocation.
    #[error("{0}")]
    OutOfMemory(String),
    #[error("{0}")]
    Windows(String),
    #[error("{0}")]
    Kernel(String),
    #[error("{0}")]
    Win32(String),
    #[error("{0}")]
    FileSystem(String),
    #[error("{0}")]
    Network(String),
    #[error("{0}")]
    Registry(String),
    /// The CPU engine rejects a request, for example a map of a range that is not free.
    #[error("{0}")]
    Engine(String),
    /// The emulator accessed guest memory that is not mapped. `size` is the size of the whole access.
    #[error("{}", describe_memory_error(.access))]
    Memory { access: InvalidAccess, address: u64, size: u64 },
    #[error("Invalid instruction (UC_ERR_INSN_INVALID)")]
    InvalidInstruction,
    #[error("Is a directory: {0}")]
    IsADirectory(String),
    /// A value is not valid, where the Python version raises `ValueError` or a similar built-in exception.
    #[error("{0}")]
    Value(String),
    /// An API handler or an exception handler failed, and the run ends.
    #[error("{0}")]
    Callback(Box<CallbackError>),
}

fn describe_memory_error(access: &InvalidAccess) -> &'static str {
    match access {
        InvalidAccess::Read => "Invalid memory read (UC_ERR_READ_UNMAPPED)",
        InvalidAccess::Write => "Invalid memory write (UC_ERR_WRITE_UNMAPPED)",
        InvalidAccess::Exec => "Invalid memory fetch (UC_ERR_FETCH_UNMAPPED)",
        InvalidAccess::PermRead => "Read from non-readable memory (UC_ERR_READ_PROT)",
        InvalidAccess::PermWrite => "Write to write-protected memory (UC_ERR_WRITE_PROT)",
        InvalidAccess::PermExec => "Fetch from non-executable memory (UC_ERR_FETCH_PROT)",
    }
}

impl EmuError {
    pub fn is_memory_error(&self) -> bool {
        matches!(self, Self::Memory { .. })
    }

    /// Whether the error is `WindowsEmuError` or one of its subclasses in the Python version.
    pub fn is_windows_error(&self) -> bool {
        matches!(self, Self::Windows(_) | Self::FileSystem(_) | Self::Network(_) | Self::Registry(_))
    }
}

pub type Result<T, E = EmuError> = std::result::Result<T, E>;

/// Return an error variant with a formatted message: `bail!(Api, "no handle 0x{handle:x}")`.
#[macro_export]
macro_rules! bail {
    ($variant:ident, $($format:tt)*) => {
        return Err($crate::errors::EmuError::$variant(format!($($format)*)))
    };
}
