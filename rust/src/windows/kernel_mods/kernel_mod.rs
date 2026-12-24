/// A device driver that answers device I/O control requests.
pub trait KernelModule {
    /// Get the name of the driver file without the extension, in lower case.
    fn get_mod_name(&self) -> &'static str;

    /// Get the NTSTATUS and the output data of a request. `ptr_size` is the pointer size of the guest.
    fn ioctl(&self, ptr_size: usize, code: u64, inbuf: &[u8]) -> (u32, Vec<u8>);
}
