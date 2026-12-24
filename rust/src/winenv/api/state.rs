//! The state of the API handler modules.
use std::{
    any::{Any, TypeId},
    collections::HashMap,
};

/// The state of each handler module, by type. The state of a module starts with its default value at the first use.
#[derive(Default)]
pub struct ApiState {
    states: HashMap<TypeId, Box<dyn Any>>,
}

impl ApiState {
    pub fn get<T: Any + Default>(&mut self) -> &mut T {
        let state = self.states.entry(TypeId::of::<T>()).or_insert_with(|| Box::new(T::default()));
        state.downcast_mut().expect("the key is the type of the value")
    }
}
