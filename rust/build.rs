//! Embed into the binary the data that Speakeasy reads at run time, so the binary is one self-contained file.
use std::{
    env, fs,
    io::Read,
    path::{Path, PathBuf},
};

use flate2::read::GzDecoder;
use sleigh_data::Encoded;

#[allow(dead_code)]
#[path = "src/windows/export_format.rs"]
mod export_format;
#[allow(dead_code)]
#[path = "src/winenv/api/signature_tables.rs"]
mod signature_tables;
#[path = "src/engines/sleigh_compiler.rs"]
mod sleigh_compiler;
#[allow(dead_code)]
#[path = "src/engines/sleigh_data.rs"]
mod sleigh_data;

fn main() {
    let root = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    compile_specifications(
        &root.join("..").join("deps").join("open_sleigh").join("src").join("x86"),
        &out_dir,
    );
    let resources = root.join("..").join("speakeasy").join("resources").join("win32");
    embed_export_files(&resources, &out_dir);
    for name in ["win32json_signatures", "phnt_signatures"] {
        embed_signatures(&resources.join(format!("{name}.json.gz")), &out_dir.join(name));
    }
}

/// Write the compiled specifications `x86.sleigh` and `x86-64.sleigh`.
fn compile_specifications(directory: &Path, out_dir: &Path) {
    println!("cargo:rerun-if-changed={}", directory.display());
    if !directory.is_dir() {
        eprintln!(
            "error: the submodule deps/open_sleigh is missing: run `git submodule update --init deps/open_sleigh`"
        );
        std::process::exit(1);
    }
    println!("cargo:rerun-if-changed=src/engines/sleigh_compiler.rs");
    println!("cargo:rerun-if-changed=src/engines/sleigh_data.rs");
    for (name, is_64bit) in [("x86", false), ("x86-64", true)] {
        let mut data = Vec::new();
        sleigh_compiler::compile(directory, is_64bit).unwrap().encode(&mut data);
        fs::write(out_dir.join(format!("{name}.sleigh")), data).unwrap();
    }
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

/// Write `export_files.rs`, the source of `FILES`: the export manifests and the ordinal names in the form of
/// `export_format`, sorted by names such as `exports/x86/kernel32`.
fn embed_export_files(resources: &Path, out_dir: &Path) {
    let mut source = "static FILES: &[(&str, &str)] = &[\n".to_owned();
    println!("cargo:rerun-if-changed=src/windows/export_format.rs");
    for directory in ["exports/x64", "exports/x86", "ordinals/x64", "ordinals/x86"] {
        let path = resources.join(directory);
        println!("cargo:rerun-if-changed={}", path.display());
        if !path.is_dir() {
            continue;
        }
        for file_name in get_file_names(&path, &["json"]) {
            let name = format!("{directory}/{}", file_name.strip_suffix(".json").unwrap());
            let out = out_dir.join(format!("{}.txt", name.replace('/', "-")));
            let data = fs::read(path.join(&file_name)).unwrap();
            let text = if directory.starts_with("exports") {
                export_format::encode_manifest(&data)
            } else {
                export_format::encode_ordinal_names(&data)
            };
            fs::write(&out, text.unwrap_or_else(|e| panic!("{name}: {e}"))).unwrap();
            source.push_str(&format!("    ({name:?}, include_str!({out:?})),\n"));
        }
    }
    source.push_str("];\n");
    fs::write(out_dir.join("export_files.rs"), source).unwrap();
}

/// Write the tables and the text of a signature file. The files are empty if the checkout does not have the signature file.
fn embed_signatures(path: &Path, out: &Path) {
    println!("cargo:rerun-if-changed={}", path.display());
    println!("cargo:rerun-if-changed=src/winenv/api/signature_tables.rs");
    let (mut tables, mut strings) = Default::default();
    if path.exists() {
        let mut text = String::new();
        GzDecoder::new(fs::File::open(path).unwrap()).read_to_string(&mut text).unwrap();
        let document: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(
            document["format"],
            signature_tables::SUPPORTED_FORMAT,
            "{} has a different format",
            path.display()
        );
        (tables, strings) = signature_tables::encode_tables(&document);
    } else {
        println!("cargo:warning={} is missing: run `just gen-signatures`", path.display());
    }
    fs::write(out.with_extension("tables"), tables).unwrap();
    fs::write(out.with_extension("txt"), strings).unwrap();
}
