//! The `speakeasy` program.

#[cfg(not(target_family = "wasm"))]
fn main() {
    let args = std::env::args_os().map(|arg| arg.to_string_lossy().into_owned()).collect();
    std::process::exit(speakeasy::cli::main(args));
}

/// The command line needs processes and signals, which WebAssembly does not have. The crate in `wasm` is the program there.
#[cfg(target_family = "wasm")]
fn main() {
    eprintln!("error: the command line does not exist on this target");
    std::process::exit(1);
}
