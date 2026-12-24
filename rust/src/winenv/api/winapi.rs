//! The table of the API handler modules.
use std::{collections::HashMap, sync::LazyLock};

use crate::{
    windows::api_image::HandlerNames,
    winenv::api::{
        api::{ApiHandler, DataHook, FunctionHook},
        usermode,
    },
};

/// The hooks of one emulated DLL, by export name and by ordinal.
pub struct ApiModule {
    names: HandlerNames,
    functions: HashMap<&'static str, &'static FunctionHook>,
    ordinals: HashMap<u32, &'static FunctionHook>,
    data: HashMap<&'static str, &'static DataHook>,
}

impl ApiModule {
    fn new(module: &str) -> Self {
        let names = HandlerNames {
            module: module.to_owned(),
            functions: Default::default(),
            data: Default::default(),
        };
        Self { names, functions: HashMap::new(), ordinals: HashMap::new(), data: HashMap::new() }
    }

    fn add<T: ApiHandler>(&mut self) {
        self.names.functions.extend(T::functions().iter().map(|hook| (hook.name, hook.ordinal)));
        self.names.data.extend(T::data().iter().map(|hook| hook.name));
        for hook in T::functions() {
            self.functions.insert(hook.name, hook);
            if let Some(ordinal) = hook.ordinal {
                self.ordinals.insert(ordinal, hook);
            }
        }
        self.data.extend(T::data().iter().map(|hook| (hook.name, hook)));
    }

    /// Get the names of the hooks. The image of the DLL exports them.
    pub fn names(&self) -> &HandlerNames {
        &self.names
    }

    pub fn get_data_handler(&self, name: &str) -> Option<&'static DataHook> {
        self.data.get(name).copied()
    }

    /// Get the handler of an export name, or of an ordinal with the name `ordinal_<number>`.
    pub fn get_func_handler(&self, name: &str) -> Option<&'static FunctionHook> {
        let ordinal = name.strip_prefix("ordinal_").and_then(|digits| digits.parse::<u32>().ok());
        let handler = ordinal.and_then(|ordinal| self.ordinals.get(&ordinal));
        handler.or_else(|| self.functions.get(name)).copied()
    }
}

macro_rules! api_modules {
    (
        $($mode:ident::$module:ident::$handler:ident $(+ $shared:ident)*),* $(,)?
    ) => {
        static API_MODULES: LazyLock<HashMap<&'static str, ApiModule>> = LazyLock::new(|| {
            let mut modules: HashMap<&'static str, ApiModule> = HashMap::new();
            $(
                let module = modules
                    .entry(<$mode::$module::$handler>::NAME)
                    .or_insert_with(|| ApiModule::new(<$mode::$module::$handler>::NAME));
                $(module.add::<$shared>();)*
                module.add::<$mode::$module::$handler>();
            )*
            modules
        });
    };
}

api_modules! {
    usermode::wkscli::Wkscli,
}

/// Get the hooks of a DLL name without its extension. The case of the name does not matter.
pub fn get_api_module(name: &str) -> Option<&'static ApiModule> {
    API_MODULES.get(name.to_lowercase().as_str())
}

pub fn get_data_export_handler(module: &str, name: &str) -> Option<&'static DataHook> {
    get_api_module(module)?.get_data_handler(name)
}

pub fn get_export_func_handler(module: &str, name: &str) -> Option<&'static FunctionHook> {
    get_api_module(module)?.get_func_handler(name)
}
