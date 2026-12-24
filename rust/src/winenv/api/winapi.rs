//! The table of the API handler modules.
use std::{collections::HashMap, sync::LazyLock};

use crate::{
    errors::Result,
    windows::{api_image::HandlerNames, winemu::WindowsEmulator},
    winenv::api::{
        api::{ApiHandler, DataHook, FunctionHook},
        exception_apis::ExceptionApis,
        kernelmode, usermode,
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
    kernelmode::fwpkclnt::Fwpkclnt,
    kernelmode::hal::Hal,
    kernelmode::ndis::Ndis,
    kernelmode::netio::Netio,
    kernelmode::ntoskrnl::Ntoskrnl,
    kernelmode::usbd::Usbd,
    kernelmode::wdfldr::Wdfldr,
    usermode::advapi32::AdvApi32,
    usermode::advpack::Advpack,
    usermode::bcrypt::Bcrypt,
    usermode::bcryptprimitives::Bcryptprimitives,
    usermode::com_api::ComApi,
    usermode::comctl32::Comctl32,
    usermode::crypt32::Crypt32,
    usermode::d3d11::D3d11,
    usermode::ddraw::Ddraw,
    usermode::dnsapi::DnsApi,
    usermode::dxgi::Dxgi,
    usermode::gdi32::GDI32,
    usermode::gdiplus::Gdiplus,
    usermode::imagehlp::Imagehlp,
    usermode::iphlpapi::Iphlpapi,
    usermode::kernel32::Kernel32 + ExceptionApis,
    usermode::kernelbase::Kernelbase,
    usermode::lz32::Lz32,
    usermode::mfc42::Mfc42,
    usermode::mpr::Mpr,
    usermode::mscoree::Mscoree,
    usermode::msi::Msi,
    usermode::msimg32::Msimg32,
    usermode::msvbvm60::Msvbvm60,
    usermode::msvcrt::Msvcrt,
    usermode::msvfw32::Msvfw32,
    usermode::ncrypt::Ncrypt,
    usermode::netapi32::NetApi32,
    usermode::netutils::NetUtils,
    usermode::ntdll::Ntdll + ExceptionApis,
    usermode::ole32::Ole32,
    usermode::oleaut32::OleAut32,
    usermode::psapi::Psapi,
    usermode::rpcrt4::RPCRT4,
    usermode::secur32::Secur32,
    usermode::setupapi::SetupApi,
    usermode::sfc::Sfc,
    usermode::sfc_os::SfcOs,
    usermode::shcore::Shcore,
    usermode::shell32::Shell32,
    usermode::shlwapi::Shlwapi,
    usermode::urlmon::Urlmon,
    usermode::user32::User32,
    usermode::version::Version,
    usermode::winhttp::WinHttp,
    usermode::wininet::Wininet,
    usermode::winmm::Winmm,
    usermode::wkscli::Wkscli,
    usermode::ws2_32::Ws2_32,
    usermode::wtsapi32::WtsApi32,
}

/// Prepare the handlers of a DLL when the emulator loads it.
///
/// The netio handlers have callbacks from the start, so these callbacks have the same addresses in each run.
pub fn init_api_module(emu: &mut WindowsEmulator, name: &str) -> Result<()> {
    if name == kernelmode::netio::Netio::NAME {
        kernelmode::netio::init_provider_dispatch(emu)?;
    }
    Ok(())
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
