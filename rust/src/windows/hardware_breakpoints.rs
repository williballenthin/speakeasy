//! Hardware execute breakpoints, from the debug registers of the current thread.
//!
//! When Dr7 of the current thread enables an execute breakpoint, the engine stops before the instruction at the
//! breakpoint address. The stop raises STATUS_SINGLE_STEP before the instruction runs, as the debug exception of the CPU
//! does, and sets the bit of the breakpoint in Dr6. If a handler continues at the breakpoint with the resume flag set,
//! the instruction runs one time and does not break again.
//!
//! Data breakpoints (a Dr7 R/W field other than execute) have no effect.
use indexmap::IndexMap;

use crate::{
    errors::Result,
    report::ErrorType,
    shared::Shared,
    windows::{
        cpu_exceptions::CpuException, objman::Thread, thread_context::DebugRegisters, winemu::WindowsEmulator,
    },
    winenv::defs::nt::ddk,
};

pub const RESUME_FLAG: u64 = 0x10000;

/// Get the index of each execute breakpoint that Dr7 enables, by address.
fn execute_breakpoints(registers: &DebugRegisters) -> IndexMap<u64, usize> {
    let mut breakpoints = IndexMap::new();
    for i in 0..4 {
        let is_enabled = registers.dr7 >> (2 * i) & 3 != 0;
        let breaks_on_execution = registers.dr7 >> (16 + 4 * i) & 3 == 0;
        if is_enabled && breaks_on_execution {
            breakpoints.entry(registers.dr[i]).or_insert(i);
        }
    }
    breakpoints
}

#[derive(Debug, Default)]
pub struct HardwareBreakpoints {
    /// The addresses where the engine stops.
    addresses: Vec<u64>,
    /// A thread and the breakpoint that the resume flag skips.
    resume: Option<(Option<Shared<Thread>>, u64)>,
}

impl HardwareBreakpoints {
    pub fn addresses(&self) -> &[u64] {
        &self.addresses
    }
}

impl WindowsEmulator {
    /// Stop at the enabled execute breakpoints of the current thread, and at no other ones.
    pub fn update_hardware_breakpoints(&mut self) {
        let thread = self.get_current_thread().filter(|_| !self.is_kernel_mode);
        let addresses: Vec<u64> = thread.map_or(Vec::new(), |thread| {
            execute_breakpoints(&thread.borrow().debug_registers).into_keys().collect()
        });
        if addresses != self.hardware_breakpoints.addresses {
            self.hardware_breakpoints.addresses = addresses;
            self.are_stops_stale = true;
        }
    }

    /// Let the current thread run the instruction at `address` one time without a break, as the resume flag does.
    pub fn resume_at_breakpoint(&mut self, address: u64) {
        let thread = self.get_current_thread();
        let breakpoints = &mut self.hardware_breakpoints;
        breakpoints.resume = breakpoints.addresses.contains(&address).then_some((thread, address));
    }

    /// Raise the exception of a breakpoint at `address`, if the current thread has one there. Return whether it did.
    pub(crate) fn hit_hardware_breakpoint(&mut self, address: u64) -> Result<bool> {
        if !self.hardware_breakpoints.addresses.contains(&address) {
            return Ok(false);
        }
        let thread = self.get_current_thread();
        if self.hardware_breakpoints.resume.take().is_some_and(|resume| resume == (thread.clone(), address)) {
            return Ok(false);
        }
        let Some(thread) = thread else { return Ok(false) };
        let index = execute_breakpoints(&thread.borrow().debug_registers).get(&address).copied();
        let Some(index) = index else { return Ok(false) };
        thread.borrow_mut().debug_registers.dr6 |= 1 << index;
        let exception = CpuException::new(ddk::STATUS_SINGLE_STEP, address, address);
        self.emu_eng.count_skipped_instruction();
        self.raise_cpu_exception(exception, ErrorType::HardwareBreakpoint);
        Ok(true)
    }
}
