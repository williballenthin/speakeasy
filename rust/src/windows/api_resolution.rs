//! The results of the search for the code to run for an API call.
//!
//! The code is a handler, a user hook, a function from the signature database, a stub, or nothing. This module also has
//! the related names of an API whose handler can run for it.
use crate::{
    common::ApiHook,
    windows::common::get_dll_hosts,
    winenv::api::{api::FunctionHook, sigdb::FuncSig},
};

#[derive(Clone)]
pub enum ApiImplementation {
    /// The API has a handler.
    ///
    /// For an import by ordinal, `name` is the handler name. Otherwise it is the name that the guest called.
    Handler { hook: &'static FunctionHook, name: String },
    /// Speakeasy has no handler for the API, but the user added hooks for it.
    ///
    /// The user adds hooks with `add_api_hook`. The module and API names of a hook can have wildcards, so one hook can
    /// match many APIs. The hook takes the place of the handler: it gives the argument count and the calling convention,
    /// and the emulator gives its return value to the guest. The emulator runs only the hook that the user added last,
    /// because there is no handler for the hooks to call, and the hooks can give different argument counts.
    ///
    /// If the API has a handler, the result is `Handler`, and each hook for the API can call the handler.
    UserHook(Vec<ApiHook>),
    /// The API has no handler, but it is in the signature database.
    ///
    /// The declaration gives the arguments to log and the stack to clean up.
    Signature(&'static FuncSig),
    /// The API is not known, and `apis.stubs` is set.
    Stub,
    /// The API is not known.
    Unsupported,
}

fn get_nt_zw_alias(name: &str) -> Option<String> {
    let nt = name.strip_prefix("Zw").map(|name| format!("Nt{name}"));
    nt.or_else(|| name.strip_prefix("Nt").map(|name| format!("Zw{name}")))
}

/// Get other (dll, name) pairs whose handler can run for dll!name, best first.
///
/// For example: the name without the A or W suffix, the Zw name for an Nt name, or the modules that implement an API set.
pub fn get_handler_candidates(dll: &str, name: &str) -> Vec<(String, String)> {
    let mut seen = vec![(dll.to_lowercase(), name.to_owned())];
    let mut candidates = Vec::new();
    for (candidate_dll, candidate_name) in get_aliases(dll, name) {
        let key = (candidate_dll.to_lowercase(), candidate_name);
        if !seen.contains(&key) {
            candidates.push((candidate_dll, key.1.clone()));
            seen.push(key);
        }
    }
    candidates
}

fn get_aliases(dll: &str, name: &str) -> Vec<(String, String)> {
    let mut aliases = Vec::new();
    let mut push = |dll: &str, name: &str| aliases.push((dll.to_owned(), name.to_owned()));

    // One handler without the suffix can serve the A and the W variant
    let mut alias = name.strip_suffix(['A', 'W']).map(str::to_owned);
    // The private CRT exports _o_ copies of public CRT functions
    if let Some(public_name) = name.strip_prefix("_o_") {
        alias = Some(public_name.to_owned());
    }
    alias = alias.filter(|alias| !alias.is_empty());

    let lower_dll = dll.to_lowercase();
    // ntdll uses the ntoskrnl handler of an API, if one exists
    if lower_dll.starts_with("ntdll") {
        push("ntoskrnl", name);
        if let Some(alias) = get_nt_zw_alias(name).or(alias) {
            push("ntoskrnl", &alias);
        }
        // ntdll also exports a subset of the C runtime
        push("msvcrt", name);
        return aliases;
    }

    // One ntoskrnl handler serves both the Nt and the Zw name
    if lower_dll.starts_with("ntoskrnl") {
        alias = get_nt_zw_alias(name).or(alias);
    }

    if let Some(alias) = &alias {
        push(dll, alias);
    }
    for host in get_dll_hosts(dll) {
        push(host, name);
        if let Some(alias) = &alias {
            push(host, alias);
        }
        if host.eq_ignore_ascii_case("kernel32") {
            if name.starts_with("Reg") {
                push("advapi32", name);
                if let Some(alias) = &alias {
                    push("advapi32", alias);
                }
            } else if let Some(function) = name.strip_prefix("K32") {
                for function in [Some(function), alias.as_deref().and_then(|alias| alias.get(3..))] {
                    if let Some(function) = function.filter(|function| !function.is_empty()) {
                        push("psapi", function);
                    }
                }
            }
        }
    }
    aliases
}
