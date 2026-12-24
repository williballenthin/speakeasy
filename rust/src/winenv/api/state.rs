//! The state of the API handler modules.
use std::{
    any::{Any, TypeId},
    collections::HashMap,
};

use crate::windows::winemu::WindowsEmulator;

/// The state of one handler module, such as the tick count of kernel32.
pub trait ModuleState: Any {
    /// Create the state when the module needs it for the first time.
    fn new(emu: &WindowsEmulator) -> Self;
}

/// The states of the handler modules, by type.
#[derive(Default)]
pub struct ApiState {
    states: HashMap<TypeId, Box<dyn Any>>,
}

/// Get the state of a handler module.
pub fn get_state<T: ModuleState>(emu: &mut WindowsEmulator) -> &mut T {
    let key = TypeId::of::<T>();
    if !emu.api.states.contains_key(&key) {
        let state = Box::new(T::new(emu));
        emu.api.states.insert(key, state);
    }
    emu.api
        .states
        .get_mut(&key)
        .and_then(|state| state.downcast_mut())
        .expect("the key is the type of the value")
}
