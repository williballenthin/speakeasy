//! The API handlers of the Microsoft Foundation Classes, mfc42.dll.
use std::collections::HashMap;

use speakeasy_macros::api_handler;

use crate::{
    bail,
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::api::{
        api::{self, ApiContext},
        state::{ModuleState, get_state},
    },
};

/// sizeof(AFX_MODULE_STATE) in the x86 MFC 4.2 DLL with the TCHAR type char (afxstat_.h).
const AFX_MODULE_STATE_SIZE: u64 = 0x1090;

struct Mfc42State {
    /// The module state of each process, by process ID.
    module_states: HashMap<u32, u64>,
}

impl ModuleState for Mfc42State {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { module_states: HashMap::new() }
    }
}

/// Functions of mfc42.dll.
pub struct Mfc42;

#[api_handler("mfc42")]
impl Mfc42 {
    /// Each process has one state, which is zero except for m_hCurrentInstanceHandle and m_hCurrentResourceHandle. These
    /// two fields have the image base of the process.
    // The x86 ordinal names give ordinal 1168. The hook gives no ordinal, because ordinal 1168 of the x64 mfc42.dll is a
    // different function.
    #[apihook("?AfxGetModuleState@@YGPAVAFX_MODULE_STATE@@XZ", argc = 0)]
    fn AfxGetModuleState(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let Some(process) = emu.get_current_process() else {
            bail!(Value, "'NoneType' object has no attribute 'base'");
        };
        let (id, base) = (process.borrow().id, process.borrow().base);
        if let Some(state) = get_state::<Mfc42State>(emu).module_states.get(&id) {
            return Ok(*state);
        }
        let state = emu.mem_alloc(AFX_MODULE_STATE_SIZE, "api.struct.AFX_MODULE_STATE")?;
        // The vtable pointer of CNoTrackObject and m_pCurrentWinApp come before the two handles
        let ptr_size = emu.ptr_size as u64;
        api::write_ptr(emu, state + 2 * ptr_size, base)?;
        api::write_ptr(emu, state + 3 * ptr_size, base)?;
        get_state::<Mfc42State>(emu).module_states.insert(id, state);
        Ok(state)
    }
}
