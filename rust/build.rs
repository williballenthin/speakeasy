//! Embed into the binary the data that Speakeasy reads at run time, so the binary is one self-contained file.
use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    embed(
        &root.join("deps").join("sleigh-x86"),
        &["ldefs", "pspec", "cspec", "slaspec", "sinc"],
        "include_str",
        &out_dir.join("sleigh_files.rs"),
    );
}

/// Write `out`, Rust source for `FILES`: the name and contents of each file in `dir`
/// with one of the `extensions`, included with `include` (`include_str` or `include_bytes`).
fn embed(dir: &Path, extensions: &[&str], include: &str, out: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let mut names: Vec<String> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("{}: {e}", dir.display()))
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| extensions.iter().any(|e| name.ends_with(&format!(".{e}"))))
        .collect();
    names.sort();

    let ty = if include == "include_str" { "&str" } else { "&[u8]" };
    let mut src = format!("pub static FILES: &[(&str, {ty})] = &[\n");
    for name in names {
        src.push_str(&format!("    ({name:?}, {include}!({:?})),\n", dir.join(&name)));
    }
    src.push_str("];\n");
    fs::write(out, src).unwrap();
}
