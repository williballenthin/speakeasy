//! Handle tables: the objects that handle values refer to.
use indexmap::IndexMap;

use crate::windows::objman::HandleAllocator;

/// A 64-bit guest can pass a handle sign-extended, so a table looks up only the low 32 bits.
pub const HANDLE_MASK: u64 = 0xFFFF_FFFF;

// (HANDLE)-1 and (HANDLE)-2, as GetCurrentProcess and GetCurrentThread return them.
pub const CURRENT_PROCESS_HANDLE: u64 = 0xFFFF_FFFF;
pub const CURRENT_THREAD_HANDLE: u64 = 0xFFFF_FFFE;

/// Map handle values to their objects.
///
/// Each process has a table for its kernel object handles. Objects that are not kernel objects, such as sockets and
/// windows, have their handles in other tables.
///
/// The table does not know pseudo handles and does not count references. `WindowsEmulator::get_handle_object`,
/// `new_handle` and `close_handle` do both for the table of the current process.
#[derive(Clone, Debug)]
pub struct HandleTable<T> {
    allocator: HandleAllocator,
    objects: IndexMap<u64, T>,
}

impl<T: Clone> HandleTable<T> {
    pub fn new(allocator: HandleAllocator) -> Self {
        Self { allocator, objects: IndexMap::new() }
    }

    pub fn new_handle(&mut self, object: T) -> u64 {
        let handle = self.allocator.allocate_handle();
        self.objects.insert(handle, object);
        handle
    }

    /// Get the object of an open handle.
    pub fn get(&self, handle: u64) -> Option<T> {
        self.objects.get(&(handle & HANDLE_MASK)).cloned()
    }

    /// Get the object of an open handle, if it has the type `U`.
    pub fn get_as<U: TryFrom<T>>(&self, handle: u64) -> Option<U> {
        U::try_from(self.get(handle)?).ok()
    }

    /// Remove a handle and return its object, or `None` if the handle is not open.
    pub fn close(&mut self, handle: u64) -> Option<T> {
        let object = self.objects.shift_remove(&(handle & HANDLE_MASK))?;
        self.allocator.free_handle(handle & HANDLE_MASK);
        Some(object)
    }

    pub fn contains(&self, handle: u64) -> bool {
        self.objects.contains_key(&(handle & HANDLE_MASK))
    }

    /// Get the open handles, in the order of their creation.
    pub fn handles(&self) -> Vec<u64> {
        self.objects.keys().copied().collect()
    }
}
