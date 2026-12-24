//! Build the COM interface vtables in guest memory.
use std::collections::HashMap;

use crate::{
    bail,
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::defs::{
        lookup::get_value,
        windows::com::{ComInterface, IFACE_TYPES, InterfaceField, get_vtable_size},
    },
};

const COM_API_MODULE: &str = "com_api";

#[derive(Default)]
pub struct Com {
    pub interfaces: HashMap<String, ComInterface>,
}

/// Get the names of the methods of an interface, as `Interface.Method`, in the order of the vtable.
fn get_methods(name: &str, iface: &[InterfaceField]) -> Result<Vec<String>> {
    let mut methods = Vec::new();
    for field in iface {
        match field {
            // An inherited interface, such as IUnknown.
            InterfaceField::Interface(parent) => {
                let Some(fields) = get_value(IFACE_TYPES, *parent) else {
                    bail!(Win32, "COM interface {name} inherits unsupported interface {parent}");
                };
                methods.extend(get_methods(parent, fields)?);
            }
            InterfaceField::Method(method) => methods.push(format!("{name}.{method}")),
        }
    }
    Ok(methods)
}

impl WindowsEmulator {
    /// Map a vtable for a COM interface, with one method address in each slot.
    ///
    /// A method without a handler gets an address too, so that a call to it goes through handler resolution like an API
    /// without a handler.
    ///
    /// # Errors
    /// `Win32`: if the interface is not known, or it inherits an interface that is not known.
    pub fn get_com_interface(&mut self, name: &str) -> Result<ComInterface> {
        let Some(iface) = get_value(IFACE_TYPES, name) else {
            bail!(Win32, "Invalid COM interface: {name}");
        };
        let mut interface = ComInterface::new(iface, name);
        let size = get_vtable_size(iface, self.ptr_size) as u64;
        interface.address = self.mem_alloc(size, &format!("emu.COM.{name}"))?;
        for (index, method) in get_methods(name, iface)?.iter().enumerate() {
            let address = self.add_callback(COM_API_MODULE, method)?;
            self.write_ptr(interface.address + (index * self.ptr_size) as u64, address)?;
        }
        Ok(interface)
    }
}
