use crate::emu_struct;
use crate::emu_struct::EmuStruct;
use crate::winenv::defs::nt::ddk;

use super::kernel_mod::KernelModule;

emu_struct! {
    pub struct DISK_EXTENT {
        DiskNumber: u32,
        StartingOffset: u64,
        ExtentLength: u64,
    }

    pub struct VOLUME_DISK_EXTENTS {
        NumberOfDiskExtents: u32,
        Extents: [DISK_EXTENT; 1],
    }
}

/// The volmgr driver. Each IOCTL gets one disk extent, as for IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS.
pub struct DriverModule;

impl KernelModule for DriverModule {
    fn get_mod_name(&self) -> &'static str {
        "volmgr"
    }

    fn ioctl(&self, ptr_size: usize, _code: u64, _inbuf: &[u8]) -> (u32, Vec<u8>) {
        let mut extents = VOLUME_DISK_EXTENTS::new(ptr_size);
        extents.NumberOfDiskExtents = 1;
        extents.Extents[0].ExtentLength = 0x1000;
        (ddk::STATUS_SUCCESS, extents.get_bytes())
    }
}
