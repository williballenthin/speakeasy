//! The emulated kernel modules of device drivers.
pub mod kernel_mod;
pub mod volmgr;

use kernel_mod::KernelModule;

pub fn get_kmods() -> Vec<Box<dyn KernelModule>> {
    vec![Box::new(volmgr::DriverModule)]
}
