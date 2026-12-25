//! Load images and their dependencies, and track the DLLs whose initializers still have to run.
use std::collections::{HashMap, HashSet};

use indexmap::IndexMap;

use crate::{
    errors::Result,
    profiler::GuestCallbackFrame,
    shared::Shared,
    windows::{
        loaders::{InitRoutine, LoadState, LoadedImage, RuntimeModule},
        objman::Process,
        winemu::WindowsEmulator,
    },
};

pub type PebModuleSnapshot = Vec<(Shared<Process>, IndexMap<u64, Shared<RuntimeModule>>)>;

/// The data of the loader.
///
/// The data is the IAT entries that the loader bound, the DLLs that each process has in its PEB by default, and the DLLs
/// whose DllMain and TLS callbacks must run.
///
/// `WindowsEmulator::map_image` maps one image, and the emulator keeps the module list. If a load fails, or an
/// initializer fails in `LoadLibrary`, the methods of this module remove what the load added.
#[derive(Default)]
pub struct ModuleLoader {
    pub guest_dependencies: Vec<Shared<RuntimeModule>>,
    pub shared_peb_modules: HashSet<u64>,
    pub import_bindings: HashMap<u64, u64>,
    load_depth: usize,
}

impl WindowsEmulator {
    fn get_loader_processes(&self) -> Vec<Shared<Process>> {
        let mut processes = self.processes.clone();
        // A child process that runs is not in the process list
        if let Some(process) = &self.curr_process
            && !processes.contains(process)
        {
            processes.push(process.clone());
        }
        processes
    }

    fn remove_from_active_pebs(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        let base = module.borrow().base;
        for process in self.get_loader_processes() {
            let mut process = process.borrow_mut();
            if process.is_peb_active && self.get_address_map(process.peb_ldr_data.address).is_some() {
                process.remove_module_from_peb(self, base)?;
            }
        }
        Ok(())
    }

    /// Load an image and its dependencies. If the load fails, remove what it added.
    pub fn load_image(
        &mut self,
        image: LoadedImage,
        base: Option<u64>,
        is_input: bool,
    ) -> Result<Shared<RuntimeModule>> {
        if self.module_loader.load_depth != 0 {
            self.module_loader.load_depth += 1;
            let result = self.map_image(image, base, is_input);
            self.module_loader.load_depth -= 1;
            return result;
        }

        let original_modules = self.modules.clone();
        let first_map = self.memory.maps.get_next_id();
        let original_bindings = self.module_loader.import_bindings.clone();
        let original_shared = self.module_loader.shared_peb_modules.clone();
        let original_peb_modules = self.snapshot_peb_modules();
        self.module_loader.load_depth = 1;
        let result = self.map_image(image, base, is_input);
        self.module_loader.load_depth = 0;
        if result.is_err() {
            let added = self.modules.iter().filter(|module| !original_modules.contains(module));
            let removed: Vec<_> = added.cloned().collect();
            for module in removed.iter().rev() {
                self.remove_from_active_pebs(module)?;
                self.unregister_api_module(module)?;
            }
            self.rollback_peb_modules(&original_peb_modules)?;
            self.modules = original_modules;
            self.module_loader.import_bindings = original_bindings;
            self.module_loader.shared_peb_modules = original_shared;
            let modules = &self.modules;
            self.module_loader.guest_dependencies.retain(|module| modules.contains(module));
            let added: Vec<_> = self.memory.maps.get_since(first_map).cloned().collect();
            for map in added {
                let (map_base, size, is_module) = {
                    let map = map.borrow();
                    (map.base, map.size, map.get_tag().starts_with("emu.module."))
                };
                if is_module {
                    self.mem_unmap(map_base, size)?;
                    self.memory.maps.remove(&map);
                }
            }
        }
        let module = result?;
        self.notify_module_change();
        Ok(module)
    }

    /// Call the module change listeners.
    fn notify_module_change(&mut self) {
        for (_, listener) in &self.module_change_listeners {
            listener();
        }
    }

    pub fn discard_module(&mut self, module: &Shared<RuntimeModule>) -> Result<()> {
        self.record_traces();
        self.remove_from_active_pebs(module)?;
        self.unregister_api_module(module)?;
        let (base, end) = {
            let module = module.borrow();
            (module.base, module.base + module.image_size)
        };
        self.module_loader.shared_peb_modules.remove(&base);
        self.modules.retain(|other| other != module);
        self.module_loader.guest_dependencies.retain(|other| other != module);
        if let Some(map) = self.get_address_map(base) {
            let (map_base, size) = {
                let map = map.borrow();
                (map.base, map.size)
            };
            self.mem_unmap(map_base, size)?;
            self.memory.maps.remove(&map);
        }
        self.module_loader.import_bindings.retain(|address, _| !(base..end).contains(address));
        self.notify_module_change();
        Ok(())
    }

    pub fn snapshot_peb_modules(&self) -> PebModuleSnapshot {
        self.get_loader_processes()
            .into_iter()
            .map(|process| {
                let modules = process.borrow().peb_modules().clone();
                (process, modules)
            })
            .collect()
    }

    fn rollback_peb_modules(&mut self, snapshot: &PebModuleSnapshot) -> Result<()> {
        for (process, original) in snapshot {
            let mut process = process.borrow_mut();
            let bases = process.peb_modules().keys().filter(|base| !original.contains_key(*base));
            for base in bases.copied().collect::<Vec<_>>() {
                process.remove_module_from_peb(self, base)?;
            }
        }
        Ok(())
    }

    /// Remove the module from one process after its initialization failed. Other processes keep it.
    pub fn remove_failed_module_from_peb(&mut self, module: &Shared<RuntimeModule>, pid: u32) -> Result<()> {
        module.borrow_mut().load_states.remove(&pid);
        let base = module.borrow().base;
        for process in self.get_loader_processes() {
            let mut process = process.borrow_mut();
            if process.id == pid {
                process.remove_module_from_peb(self, base)?;
            }
        }
        Ok(())
    }

    pub fn rollback_guest_load(&mut self, frame: &Shared<GuestCallbackFrame>) -> Result<()> {
        // Remove the modules that the load added to processes. Unmap a new image only if no process has it. Do not unmap
        // older images.
        let (snapshot, initializers, created_modules) = {
            let mut frame = frame.borrow_mut();
            let initializers = std::mem::take(&mut frame.initializers);
            frame.pending.retain(|(function, _)| !initializers.contains_key(function));
            let created_modules = std::mem::take(&mut frame.created_modules);
            (std::mem::take(&mut frame.peb_module_snapshot), initializers, created_modules)
        };
        self.rollback_peb_modules(&snapshot)?;
        for routine in initializers.values() {
            let mut module = routine.module.borrow_mut();
            let was_loaded = snapshot.iter().any(|(process, modules)| {
                process.borrow().id == routine.pid && modules.contains_key(&module.base)
            });
            if module.load_states.get(&routine.pid) == Some(&LoadState::Initializing) || !was_loaded {
                module.load_states.remove(&routine.pid);
            }
        }
        for module in created_modules.iter().rev() {
            let base = module.borrow().base;
            let processes = self.get_loader_processes();
            if !processes.iter().any(|process| process.borrow().peb_modules().contains_key(&base)) {
                self.discard_module(module)?;
            }
        }
        Ok(())
    }

    /// Get the DllMain and TLS callbacks of the DLLs that the current process has not initialized.
    ///
    /// The method sets the state of these DLLs to `Initializing`.
    pub fn collect_initializers(&mut self) -> Vec<InitRoutine> {
        let Some(process) = self.get_current_process() else { return Vec::new() };
        let process = process.borrow();
        let pid = process.id;
        let mut routines = Vec::new();
        for shared in &self.module_loader.guest_dependencies {
            let mut module = shared.borrow_mut();
            if !self.modules.contains(shared)
                || !process.peb_modules().contains_key(&module.base)
                || module.load_states.contains_key(&pid)
            {
                continue;
            }
            let mut functions: Vec<_> =
                module.get_tls_callbacks().iter().map(|function| (*function, false)).collect();
            if module.ep != 0 {
                functions.push((module.base.wrapping_add(module.ep), true));
            }
            let state = if functions.is_empty() { LoadState::ReadyToRun } else { LoadState::Initializing };
            module.load_states.insert(pid, state);
            let last = functions.len().wrapping_sub(1);
            routines.extend(functions.iter().enumerate().map(|(index, (address, is_entry_point))| {
                InitRoutine {
                    module: shared.clone(),
                    address: *address,
                    is_entry_point: *is_entry_point,
                    is_last: index == last,
                    pid,
                }
            }));
        }
        routines
    }
}

/// Record the end of an initializer, and return whether it succeeded.
///
/// A DllMain fails if it faults, or if the low byte of its result is zero. The Windows loader reads the BOOL result as a
/// BOOLEAN. A TLS callback fails only if it faults. When the last initializer of a module succeeds, set the state of the
/// module to `ReadyToRun`.
pub fn finish_initializer(routine: &InitRoutine, return_value: u64, faulted: bool) -> bool {
    if faulted || (routine.is_entry_point && return_value & 0xFF == 0) {
        return false;
    }
    if routine.is_last {
        routine.module.borrow_mut().load_states.insert(routine.pid, LoadState::ReadyToRun);
    }
    true
}

/// Clear the `Initializing` state of initializers that will not run.
///
/// A later load of the module runs them again.
pub fn cancel_initializers<'a>(routines: impl IntoIterator<Item = &'a InitRoutine>) {
    for routine in routines {
        let mut module = routine.module.borrow_mut();
        if module.load_states.get(&routine.pid) == Some(&LoadState::Initializing) {
            module.load_states.remove(&routine.pid);
        }
    }
}
