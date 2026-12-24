//! The callback types of the `add_*_hook` methods.
//!
//! Every callback gets the emulator as its first argument.
pub use crate::common::{
    ApiHookCallback, CodeHookCallback, DynCodeHookCallback, HookKind, InHookCallback, InterruptHookCallback,
    InvalidAccess, InvalidInstructionHookCallback, MemAccessHookCallback, MemAccessKind, MemMapHookCallback,
    OriginalApi, OutHookCallback, SyscallHookCallback,
};
