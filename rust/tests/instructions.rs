//! Compare instructions with an Intel processor.
//!
//! `instructions/cases.jsonl.gz` has the state of the processor before and after each case, see `instructions/record.py`.
use std::{collections::BTreeMap, io::Read};

use serde::Deserialize;
use speakeasy::{
    common::{PERM_MEM_RW, PERM_MEM_RWX},
    engines::icicle_eng::{EmuEngine, EngineExit},
    winenv::arch,
};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x30000;
const HLT: u8 = 0xF4;
/// The exception flags of MXCSR. The engine does not set them.
const MXCSR_EXCEPTIONS: u128 = 0x3F;
const STATUS_FLAGS: u64 = 0xCD5;
const GENERAL_32: [&str; 8] = ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"];
const GENERAL_64: [&str; 16] = [
    "RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI", "R8", "R9", "R10", "R11", "R12", "R13", "R14",
    "R15",
];

/// The interpreter only, and the JIT only.
const TIERS: [Option<u32>; 2] = [None, Some(0)];

/// The cases that must differ from the results of the processor, by their machine code, and the reasons.
const KNOWN_DIFFERENCES: [(&str, &str); 21] = [
    ("660f38f6cd", ADX),
    ("f30f38f60e", ADX),
    ("c4e17844c2", MASK),
    ("c4e178903e", MASK),
    ("c4e17892f0", MASK),
    ("c4e17990db", MASK),
    ("c4e1799133", MASK),
    ("c4e17992c2", MASK),
    ("c4e17993fb", MASK),
    ("c4e17999fb", MASK),
    ("c4e17b92ed", MASK),
    ("c4e37930d225", MASK),
    ("c4e37931fb22", MASK),
    ("c4e37933f05f", MASK),
    ("c4e2790e23", VECTOR),
    ("c4e2790ff7", VECTOR),
    ("c4e27918da", VECTOR),
    ("c4e27958c1", VECTOR),
    ("c4e27959ef", VECTOR),
    ("c4e2797833", VECTOR),
    ("c4e27979f3", VECTOR),
];
const ADX: &str = "the processor of the engine does not have the ADX extension, and gives #UD";
const MASK: &str = "the processor of the engine does not have the AVX-512 extensions, and gives #UD";
const VECTOR: &str =
    "the engine has only the AVX instructions that are forms of SSE instructions, and gives #UD";

#[derive(Deserialize)]
struct Header {
    data: String,
}

#[derive(Deserialize)]
struct Case {
    text: String,
    bits: u32,
    code: String,
    /// The last registers of `general` and `ymm` are zero if the lists do not have them. The vector registers and the x87
    /// registers are hexadecimal numbers, and the x87 registers are in their physical order.
    general: Vec<u64>,
    ymm: Vec<String>,
    x87: Vec<String>,
    #[serde(flatten)]
    control: Control,
    result: Outcome,
}

#[derive(Deserialize)]
struct Control {
    flags: u64,
    mxcsr: u32,
    fcw: u16,
    fsw: u16,
    ftw: u16,
}

#[derive(Deserialize)]
struct Outcome {
    /// The registers that changed, by their numbers.
    general: BTreeMap<usize, u64>,
    ymm: BTreeMap<usize, String>,
    x87: BTreeMap<usize, String>,
    #[serde(flatten)]
    control: Control,
    /// The address and the value of each byte that changed.
    memory: Vec<(u64, u8)>,
}

type Registers = BTreeMap<String, u128>;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// Get the low 128 bits of a vector register. The engine has no upper halves.
fn parse_vector(text: &str) -> u128 {
    u128::from_str_radix(&text[32..], 16).unwrap()
}

fn parse_x87(text: &str) -> u128 {
    u128::from_str_radix(text, 16).unwrap()
}

fn get_general_names(bits: u32) -> &'static [&'static str] {
    if bits == 64 { &GENERAL_64 } else { &GENERAL_32 }
}

/// Get the register of the engine for a name that is not in the SLEIGH specification.
fn get_register(name: &str) -> Option<arch::Register> {
    Some(match name {
        "EFLAGS" => arch::X86_REG_EFLAGS,
        "FPCW" => arch::X86_REG_FPCW,
        "FPSW" => arch::X86_REG_FPSW,
        "FPTAG" => arch::X86_REG_FPTAG,
        _ => arch::X86_REG_FP0 + name.strip_prefix("FP")?.parse::<arch::Register>().ok()?,
    })
}

fn read(engine: &EmuEngine, name: &str) -> u128 {
    match get_register(name) {
        Some(register) => engine.reg_read_wide(register).unwrap(),
        None => engine.read_named(name).unwrap(),
    }
}

fn write(engine: &mut EmuEngine, name: &str, value: u128) {
    match get_register(name) {
        Some(register) => engine.reg_write_wide(register, value).unwrap(),
        None => engine.write_named(name, value).unwrap(),
    }
}

impl Control {
    fn add_to(&self, registers: &mut Registers) {
        let values = [
            ("EFLAGS", self.flags as u128),
            ("MXCSR", self.mxcsr as u128),
            ("FPCW", self.fcw as u128),
            ("FPSW", self.fsw as u128),
            ("FPTAG", self.ftw as u128),
        ];
        registers.extend(values.map(|(name, value)| (name.to_string(), value)));
    }
}

impl Case {
    fn get_registers(&self) -> Registers {
        let names = get_general_names(self.bits);
        let mut registers = Registers::new();
        for (i, name) in names.iter().enumerate() {
            registers.insert(name.to_string(), self.general.get(i).copied().unwrap_or(0) as u128);
            registers.insert(format!("XMM{i}"), self.ymm.get(i).map_or(0, |value| parse_vector(value)));
        }
        for (i, value) in self.x87.iter().enumerate() {
            registers.insert(format!("FP{i}"), parse_x87(value));
        }
        self.control.add_to(&mut registers);
        registers
    }

    /// Get the registers after the instructions.
    fn get_result(&self) -> Registers {
        let names = get_general_names(self.bits);
        let mut registers = self.get_registers();
        let result = &self.result;
        registers.extend(result.general.iter().map(|(i, value)| (names[*i].to_string(), *value as u128)));
        registers.extend(result.ymm.iter().map(|(i, value)| (format!("XMM{i}"), parse_vector(value))));
        registers.extend(result.x87.iter().map(|(i, value)| (format!("FP{i}"), parse_x87(value))));
        result.control.add_to(&mut registers);
        registers
    }
}

fn create_engine(bits: u32, tier: Option<u32>, size: usize) -> EmuEngine {
    let mut engine = EmuEngine::new(bits == 64).unwrap();
    engine.set_jit_threshold(tier);
    engine.mem_map(CODE, 0x1000, PERM_MEM_RWX).unwrap();
    engine.mem_map(DATA, size as u64, PERM_MEM_RW).unwrap();
    engine
}

/// Run a case, and describe how the result differs from that of the processor.
fn run(engine: &mut EmuEngine, case: &Case, data: &[u8]) -> Vec<String> {
    let mut code = unhex(&case.code);
    code.push(HLT);
    engine.reset_registers();
    engine.mem_write(CODE, &code).unwrap();
    engine.mem_write(DATA, data).unwrap();
    for (name, value) in &case.get_registers() {
        write(engine, name, *value);
    }
    let exit = engine.start(CODE, None, 0);
    if exit != EngineExit::Halt {
        return vec![format!("{exit:x?}")];
    }

    let mut differences = Vec::new();
    for (name, expected) in &case.get_result() {
        let mask = match name.as_str() {
            "EFLAGS" => STATUS_FLAGS as u128,
            "MXCSR" => !MXCSR_EXCEPTIONS,
            _ => u128::MAX,
        };
        let (actual, expected) = (read(engine, name) & mask, expected & mask);
        if actual != expected {
            differences.push(format!("{name}: {actual:x} is not {expected:x}"));
        }
    }
    let mut expected = data.to_vec();
    for (address, value) in &case.result.memory {
        expected[(address - DATA) as usize] = *value;
    }
    let mut actual = vec![0; data.len()];
    engine.mem_read_into(DATA, &mut actual).unwrap();
    for (i, (actual, expected)) in actual.iter().zip(&expected).enumerate() {
        if actual != expected {
            differences.push(format!("{:#x}: {actual:x} is not {expected:x}", DATA + i as u64));
        }
    }
    differences
}

#[test]
fn matches_an_intel_processor() {
    let mut text = String::new();
    let cases: &[u8] = include_bytes!("instructions/cases.jsonl.gz");
    flate2::read::GzDecoder::new(cases).read_to_string(&mut text).unwrap();
    let mut lines = text.lines();
    let header: Header = serde_json::from_str(lines.next().unwrap()).unwrap();
    let data = unhex(&header.data);
    let cases: Vec<Case> = lines.map(|line| serde_json::from_str(line).unwrap()).collect();
    assert!(!cases.is_empty());

    let mut failures = Vec::new();
    for tier in TIERS {
        let mut engines = [32, 64].map(|bits| create_engine(bits, tier, data.len()));
        for case in &cases {
            let differences = run(&mut engines[(case.bits == 64) as usize], case, &data);
            let is_known = KNOWN_DIFFERENCES.iter().any(|(code, _)| *code == case.code);
            if differences.is_empty() == is_known {
                let differences = differences.join("; ");
                failures.push(format!(
                    "{} ({}, {} bits, {tier:?}): {differences}",
                    case.text, case.code, case.bits
                ));
            }
        }
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
}
