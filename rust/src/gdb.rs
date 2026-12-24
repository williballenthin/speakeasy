//! The GDB remote serial protocol server.
use crate::{
    bail,
    errors::Result,
    windows::winemu::{ResumeAction, StopReason, WindowsEmulator},
};

pub struct GdbServer {}

impl GdbServer {
    pub fn start(_emu: &mut WindowsEmulator, _port: u16, _host: &str) -> Result<Self> {
        bail!(Windows, "the GDB server is not available")
    }
    pub fn command_loop(&self, _emu: &mut WindowsEmulator, _reason: Option<StopReason>) -> ResumeAction {
        ResumeAction { detach: true, ..Default::default() }
    }
    pub fn close(&self, _emu: &mut WindowsEmulator) {}
    pub fn begin_run(&self, _emu: &mut WindowsEmulator, _action: ResumeAction) -> bool {
        true
    }
    pub fn finish_run(&self, _action: ResumeAction) -> Option<StopReason> {
        None
    }
    pub fn has_pending_stop(&self) -> bool {
        false
    }
    pub fn request_stop(&self, _reason: StopReason) {}
    pub fn notify_signal(&self, _signal: u8) {}
    pub fn notify_exit(&self, _code: u8) {}
}
