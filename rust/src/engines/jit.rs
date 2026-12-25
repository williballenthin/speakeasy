//! The JIT of icicle. A WebAssembly module cannot make machine code, so there the engine has only the interpreter.
#[cfg(not(target_family = "wasm"))]
pub use icicle_jit::{CompilationTarget, JIT as Jit};

/// Whether this target has the JIT.
pub const IS_AVAILABLE: bool = cfg!(not(target_family = "wasm"));

#[cfg(target_family = "wasm")]
pub use without_jit::{CompilationTarget, Jit};

/// The part of the interface of `icicle_jit` that the engine uses, for a JIT that never has a function.
#[cfg(target_family = "wasm")]
mod without_jit {
    use std::collections::HashMap;

    use icicle_cpu::{
        Cpu,
        lifter::{Block, BlockKey},
    };

    type JitFunction = unsafe extern "C" fn(*mut Cpu, u64) -> u64;

    pub struct CompilationTarget;

    impl CompilationTarget {
        pub fn new(_blocks: &[Block], _targets: &[usize]) -> Self {
            Self
        }
    }

    pub struct Jit {
        pub entry_points: HashMap<BlockKey, JitFunction>,
    }

    impl Jit {
        pub fn new(_cpu: &Cpu) -> Self {
            Self { entry_points: HashMap::new() }
        }

        /// # Safety
        /// Always safe. The function has the signature of the JIT of icicle.
        pub unsafe fn reset(&mut self) {}

        pub fn invalidate(&mut self, _block: usize) {}

        pub fn lookup_fast(&self, _address: u64) -> Option<JitFunction> {
            None
        }

        pub fn add_fast_lookup(&mut self, _address: u64, _function: JitFunction) {}

        pub fn compile(&mut self, _target: &CompilationTarget) -> Result<(), &'static str> {
            Err("this target has no JIT")
        }
    }
}
