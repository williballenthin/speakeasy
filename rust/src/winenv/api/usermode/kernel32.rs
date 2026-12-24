//! The API handlers of kernel32.dll.
use crate::{
    errors::Result,
    shared::Shared,
    windows::{
        common::START_TICK_COUNT,
        loaders::{ResourceEntry, ResourceId, RuntimeModule},
        winemu::WindowsEmulator,
    },
    winenv::api::{
        api::ResourceIdentifier,
        state::{ModuleState, get_state},
    },
};

pub const PROCESSOR_COUNT: u32 = 2;

pub struct Kernel32State {
    pub tick_counter: u64,
    pub boot_time: i64,
}

impl ModuleState for Kernel32State {
    fn new(emu: &WindowsEmulator) -> Self {
        Self { tick_counter: START_TICK_COUNT, boot_time: emu.start_time - START_TICK_COUNT as i64 * 10000 }
    }
}

/// Move the tick count, the system time and the performance counter forward, and write the new time to KUSER_SHARED_DATA.
pub fn advance_tick_count(emu: &mut WindowsEmulator, millisec: u64) -> Result<()> {
    let state = get_state::<Kernel32State>(emu);
    state.tick_counter += millisec;
    let tick_counter = state.tick_counter;
    emu.update_user_shared_time(tick_counter)
}

/// Advance the tick count by 1 ms and return it.
pub fn get_tick_count(emu: &mut WindowsEmulator) -> Result<u64> {
    advance_tick_count(emu, 1)?;
    Ok(get_state::<Kernel32State>(emu).tick_counter)
}

/// Advance the tick count by 1 ms and return the system time as a FILETIME value.
pub fn get_system_time(emu: &mut WindowsEmulator) -> Result<i64> {
    let boot_time = get_boot_time(emu);
    Ok(boot_time + get_tick_count(emu)? as i64 * 10000)
}

pub fn get_boot_time(emu: &mut WindowsEmulator) -> i64 {
    get_state::<Kernel32State>(emu).boot_time
}

pub fn get_max_application_address(emu: &WindowsEmulator) -> u64 {
    if emu.ptr_size == 4 { 0x7FFE_FFFF } else { 0x7FFF_FFFE_FFFF }
}

/// Compare two resource types or names as Windows does: integer IDs by value, strings without case.
pub fn is_same_res_identifier(identifier: &ResourceIdentifier, id: &ResourceId) -> bool {
    match (identifier, id) {
        (ResourceIdentifier::Id(a), ResourceId::Id(b)) => *a == i128::from(*b),
        (ResourceIdentifier::Name(a), ResourceId::Name(b)) => a.to_uppercase() == b.to_uppercase(),
        _ => false,
    }
}

pub fn find_resource(
    pe: &Shared<RuntimeModule>,
    name: &ResourceIdentifier,
    r#type: &ResourceIdentifier,
) -> Option<ResourceEntry> {
    let pe = pe.borrow();
    let mut resources = pe.get_pe_metadata()?.resources.iter();
    resources
        .find(|resource| {
            is_same_res_identifier(r#type, &resource.type_id) && is_same_res_identifier(name, &resource.id)
        })
        .cloned()
}
