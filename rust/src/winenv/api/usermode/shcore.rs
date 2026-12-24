//! The API handlers of shcore.dll.
use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::{
        api::ApiContext,
        state::{ModuleState, get_state},
    },
};

struct ShcoreState {
    task_pool_context: u32,
}

impl ModuleState for ShcoreState {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { task_pool_context: 0 }
    }
}

pub struct Shcore;

#[speakeasy_macros::api_handler("shcore")]
impl Shcore {
    #[apihook("SHTaskPoolGetUniqueContext", argc = 0)]
    fn SHTaskPoolGetUniqueContext(
        emu: &mut WindowsEmulator,
        _argv: &[u64],
        _ctx: &ApiContext,
    ) -> Result<u32> {
        let state = get_state::<ShcoreState>(emu);
        state.task_pool_context = state.task_pool_context.wrapping_add(1);
        Ok(state.task_pool_context)
    }
}
