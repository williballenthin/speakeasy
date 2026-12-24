//! The `speakeasy` program.

fn main() {
    let args = std::env::args_os().map(|arg| arg.to_string_lossy().into_owned()).collect();
    std::process::exit(speakeasy::cli::main(args));
}
