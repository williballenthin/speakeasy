//! The API handlers of kernel32.dll.
use crate::{
    errors::Result,
    windows::{common::START_TICK_COUNT, winemu::WindowsEmulator},
    winenv::api::state::{ModuleState, get_state},
};

pub const PROCESSOR_COUNT: u32 = 2;

struct Kernel32State {
    tick_counter: u64,
    boot_time: i64,
}

impl ModuleState for Kernel32State {
    fn new(emu: &WindowsEmulator) -> Self {
        Self { tick_counter: START_TICK_COUNT, boot_time: emu.start_time - START_TICK_COUNT as i64 * 10000 }
    }
}

/// Advance the tick count by 1 ms and return it.
pub fn get_tick_count(emu: &mut WindowsEmulator) -> Result<u64> {
    let state = get_state::<Kernel32State>(emu);
    state.tick_counter += 1;
    let tick_counter = state.tick_counter;
    emu.update_user_shared_time(tick_counter)?;
    Ok(tick_counter)
}

/// Get the time of the system start as a FILETIME value.
pub fn get_boot_time(emu: &mut WindowsEmulator) -> u64 {
    get_state::<Kernel32State>(emu).boot_time as u64
}
