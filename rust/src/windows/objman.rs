//! Kernel objects.
use std::{cell::RefCell, collections::HashSet, rc::Rc};

/// Give out the handle values and object IDs of one emulator. The clones share their counters.
///
/// All handle types share one counter, so two open handles never have the same value. The value of a closed handle is
/// not used again, so that a handle value in the report refers to one object for the whole run.
#[derive(Clone, Debug)]
pub struct HandleAllocator(Rc<RefCell<Counters>>);

#[derive(Debug)]
struct Counters {
    handle: u64,
    kernel_object_id: u32,
    /// A configured process ID is the object ID of its process, so no other object gets it.
    process_ids: HashSet<u32>,
}

impl HandleAllocator {
    pub fn new(process_ids: impl IntoIterator<Item = u32>) -> Self {
        let process_ids = process_ids.into_iter().collect();
        Self(Rc::new(RefCell::new(Counters { handle: 0x80, kernel_object_id: 0x400, process_ids })))
    }

    pub fn allocate_handle(&self) -> u64 {
        let mut counters = self.0.borrow_mut();
        counters.handle += 4;
        counters.handle - 4
    }

    pub fn free_handle(&self, _handle: u64) {}

    pub fn allocate_kernel_object_id(&self) -> u32 {
        let mut counters = self.0.borrow_mut();
        loop {
            let id = counters.kernel_object_id;
            counters.kernel_object_id += 4;
            if !counters.process_ids.contains(&id) {
                return id;
            }
        }
    }
}

pub struct Process {
    pub id: u32,
    pub path: String,
    pub cmdline: String,
}

pub struct Thread {
    pub tid: u32,
}
