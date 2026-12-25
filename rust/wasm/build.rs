fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    // The default stack of 1 MB is too small for a run in user mode.
    println!("cargo:rustc-link-arg=-zstack-size={}", 8 << 20);
}
