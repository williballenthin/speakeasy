//! The compilation of the x86 SLEIGH specifications with icicle's compiler. The build script and the tests use it.
use std::{fs, io, path::Path};

use anyhow::{Context, Result, anyhow};
use serde::Deserialize;
use sleigh_compile::ldef::LanguageDef;
use sleigh_parse::{FileLoader, Input};

use super::sleigh_data::Language;

/// The files with instructions that the engine does not have. They would make the compiled specification larger, and
/// the start of the engine slower.
const OMITTED_FILES: [&str; 10] = [
    "adx.sinc",
    "avx512.sinc",
    "avx512_manual.sinc",
    "cet.sinc",
    "clwb.sinc",
    "fma.sinc",
    "mpx.sinc",
    "sgx.sinc",
    "sha.sinc",
    "smx.sinc",
];

/// Gives the files of a specification to the parser. An omitted file is empty.
struct Loader(FileLoader);

impl Input for Loader {
    fn open(&mut self, name: &str) -> io::Result<String> {
        if OMITTED_FILES.contains(&name) { Ok(String::new()) } else { self.0.open(name) }
    }
}

/// The parts of a processor specification (`.pspec`) that the engine uses.
#[derive(Deserialize)]
struct ProcessorSpec {
    programcounter: Register,
    #[serde(default)]
    context_data: ContextData,
}

/// The part of a compiler specification (`.cspec`) that the engine uses.
#[derive(Deserialize)]
struct CompilerSpec {
    stackpointer: Register,
}

#[derive(Deserialize)]
struct Register {
    #[serde(rename = "@register")]
    register: String,
}

#[derive(Default, Deserialize)]
struct ContextData {
    context_set: Option<ContextSet>,
}

#[derive(Deserialize)]
struct ContextSet {
    #[serde(rename = "#content", default)]
    set: Vec<ContextValue>,
}

#[derive(Deserialize)]
struct ContextValue {
    #[serde(rename = "@name")]
    name: String,
    #[serde(rename = "@val")]
    val: u64,
}

/// Compile the specification of 32-bit or 64-bit x86 in `directory`.
pub fn compile(directory: &Path, is_64bit: bool) -> Result<Language> {
    let read = |name: &str| fs::read_to_string(directory.join(name)).with_context(|| format!("read {name}"));
    let id = if is_64bit { "x86:LE:64:default" } else { "x86:LE:32:default" };
    let definitions: LanguageDef = serde_xml_rs::from_str(&read("x86.ldefs")?).context("parse x86.ldefs")?;
    let language = definitions.find_match(id).ok_or_else(|| anyhow!("no language {id}"))?;
    let processor: ProcessorSpec = serde_xml_rs::from_str(&read(&language.processorspec)?)
        .context("parse the processor specification")?;
    let compiler = ["default", "gcc"]
        .iter()
        .find_map(|name| {
            language.compiler.iter().find(|compiler| compiler.id == *name || compiler.name == *name)
        })
        .ok_or_else(|| anyhow!("no compiler specification for {id}"))?;
    let compiler: CompilerSpec =
        serde_xml_rs::from_str(&read(&compiler.spec)?).context("parse the compiler specification")?;

    let mut parser = sleigh_parse::Parser::new(Loader(FileLoader::new(directory.to_owned())), &["ICICLE"]);
    let source = format!("{}.slaspec", language.slafile.trim_end_matches(".sla"));
    parser.include_file(source).map_err(|error| anyhow!("{}", parser.error_formatter(error)))?;
    let sleigh =
        sleigh_compile::build_inner(parser, false).map_err(|error| anyhow!("compile SLEIGH: {error}"))?;

    let mut context = 0;
    for value in processor.context_data.context_set.map(|context| context.set).unwrap_or_default() {
        let field = sleigh
            .get_context_field(&value.name)
            .ok_or_else(|| anyhow!("no context field {}", value.name))?;
        field.field.set(&mut context, value.val as i64);
    }
    Ok(Language {
        sleigh,
        context,
        program_counter: processor.programcounter.register,
        stack_pointer: compiler.stackpointer.register,
    })
}
