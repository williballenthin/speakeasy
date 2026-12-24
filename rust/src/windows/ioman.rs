//! Device I/O control requests.
use crate::windows::kernel_mods::{get_kmods, kernel_mod::KernelModule};
use crate::winenv::defs::nt::ddk;

/// Sends device I/O control requests to the emulated kernel module of the device driver.
pub struct IoManager {
    pub emu_kmods: Vec<Box<dyn KernelModule>>,
}

impl IoManager {
    pub fn new() -> Self {
        Self { emu_kmods: get_kmods() }
    }

    /// Get the NTSTATUS and the output data of a request.
    ///
    /// `driver_basename` is the name of the driver of the device, for example `volmgr`. `ptr_size` is the pointer size
    /// of the guest.
    pub fn dev_ioctl(
        &self,
        ptr_size: usize,
        driver_basename: &str,
        ioctl: u64,
        inbuf: &[u8],
    ) -> (u32, Vec<u8>) {
        match self.emu_kmods.iter().find(|module| module.get_mod_name() == driver_basename) {
            Some(module) => module.ioctl(ptr_size, ioctl, inbuf),
            None => (ddk::STATUS_INVALID_DEVICE_REQUEST, Vec::new()),
        }
    }
}

impl Default for IoManager {
    fn default() -> Self {
        Self::new()
    }
}
