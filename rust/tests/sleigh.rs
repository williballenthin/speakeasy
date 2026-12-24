//! The compiled SLEIGH specifications in the binary.
use std::path::Path;

#[path = "../src/engines/sleigh_compiler.rs"]
mod sleigh_compiler;
use speakeasy::engines::{sleigh, sleigh_data};

use sleigh_data::{Encoded, Language};

#[test]
fn embedded_specifications_are_those_of_the_compiler() {
    let directory = Path::new(env!("CARGO_MANIFEST_DIR")).join("../deps/open_sleigh/src/x86");
    for is_64bit in [false, true] {
        let embedded = sleigh::get_language_data(is_64bit);
        let mut compiled = Vec::new();
        sleigh_compiler::compile(&directory, is_64bit).unwrap().encode(&mut compiled);
        assert!(embedded == compiled);

        let mut rest = embedded;
        let mut decoded = Vec::new();
        Language::decode(&mut rest).encode(&mut decoded);
        assert!(rest.is_empty());
        assert!(decoded == compiled);
    }
}
