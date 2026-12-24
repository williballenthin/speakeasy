//! Embed into the binary the data that Speakeasy reads at run time, so the binary is one self-contained file.
use std::{
    env, fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

use flate2::{Compression, read::GzDecoder, write::ZlibEncoder};

#[allow(dead_code)]
#[path = "src/winenv/api/signature_tables.rs"]
mod signature_tables;

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    embed(
        &root.join("deps").join("sleigh-x86"),
        &["ldefs", "pspec", "cspec", "slaspec", "sinc"],
        "include_str",
        &out_dir.join("sleigh_files.rs"),
    );
    let resources = root.join("..").join("speakeasy").join("resources").join("win32");
    embed_export_files(&resources, &out_dir);
    for name in ["win32json_signatures", "phnt_signatures"] {
        embed_signatures(&resources.join(format!("{name}.json.gz")), &out_dir.join(format!("{name}.bin")));
    }
}

/// Write `out`, Rust source for `FILES`: the name and contents of each file in `dir`
/// with one of the `extensions`, included with `include` (`include_str` or `include_bytes`).
fn embed(dir: &Path, extensions: &[&str], include: &str, out: &Path) {
    println!("cargo:rerun-if-changed={}", dir.display());
    let names = get_file_names(dir, extensions);
    let ty = if include == "include_str" { "&str" } else { "&[u8]" };
    let mut src = format!("pub static FILES: &[(&str, {ty})] = &[\n");
    for name in names {
        src.push_str(&format!("    ({name:?}, {include}!({:?})),\n", dir.join(&name)));
    }
    src.push_str("];\n");
    fs::write(out, src).unwrap();
}

/// Get the names of the files in `dir` with one of the `extensions`, sorted.
fn get_file_names(dir: &Path, extensions: &[&str]) -> Vec<String> {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display()));
    let mut names: Vec<String> = entries
        .map(|entry| entry.unwrap().file_name().into_string().unwrap())
        .filter(|name| extensions.iter().any(|e| name.ends_with(&format!(".{e}"))))
        .collect();
    names.sort();
    names
}

fn compress(data: &[u8]) -> Vec<u8> {
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::best());
    encoder.write_all(data).unwrap();
    encoder.finish().unwrap()
}

/// Write `export_files.rs`, the source of `FILES`: the compressed export manifests and ordinal names, sorted by names
/// such as `exports/x86/kernel32`.
fn embed_export_files(resources: &Path, out_dir: &Path) {
    let mut source = "static FILES: &[(&str, &[u8])] = &[\n".to_owned();
    for directory in ["exports/x64", "exports/x86", "ordinals/x64", "ordinals/x86"] {
        let path = resources.join(directory);
        println!("cargo:rerun-if-changed={}", path.display());
        if !path.is_dir() {
            continue;
        }
        for file_name in get_file_names(&path, &["json"]) {
            let name = format!("{directory}/{}", file_name.strip_suffix(".json").unwrap());
            let out = out_dir.join(format!("{}.zlib", name.replace('/', "-")));
            fs::write(&out, compress(&fs::read(path.join(&file_name)).unwrap())).unwrap();
            source.push_str(&format!("    ({name:?}, include_bytes!({out:?})),\n"));
        }
    }
    source.push_str("];\n");
    fs::write(out_dir.join("export_files.rs"), source).unwrap();
}

/// Write the compressed tables of a signature file. The file is empty if the checkout does not have the signature file.
fn embed_signatures(path: &Path, out: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-changed=src/winenv/api/signature_tables.rs");
    let mut tables = Vec::new();
    if path.exists() {
        let mut text = String::new();
        GzDecoder::new(fs::File::open(path).unwrap()).read_to_string(&mut text).unwrap();
        let document: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(document["format"], signature_tables::SUPPORTED_FORMAT, "{} has a different format", path.display());
        tables = compress(&signature_tables::encode_tables(&document));
    } else {
        println!("cargo:warning={} is missing: run `just gen-signatures`", path.display());
    }
    fs::write(out, tables).unwrap();
}
