//! Run the cases of `tests/engine/generate.py` in the engine, and compare the results with those of Unicorn.
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader},
};

use serde::Deserialize;
use speakeasy::{
    common::{InvalidAccess, PERM_MEM_RWX},
    engines::icicle_eng::{EmuEngine, EngineExit},
};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x30000;
const DATA_SIZE: u64 = 0x4000;

#[derive(Deserialize)]
struct Case {
    bits: u32,
    text: String,
    code: String,
    count: u64,
    undefined: u64,
    state: BTreeMap<String, String>,
    memory: Vec<(u64, String)>,
    result: Outcome,
}

#[derive(Deserialize)]
struct Outcome {
    registers: BTreeMap<String, u64>,
    xmm: Vec<String>,
    x87: Vec<String>,
    changes: Vec<(u64, u8)>,
    events: Vec<Vec<serde_json::Value>>,
    count: u64,
    accesses: Vec<(u64, u8)>,
}

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

fn read(engine: &EmuEngine, name: &str) -> u128 {
    match name {
        "EIP" | "RIP" => engine.pc() as u128,
        "EFLAGS" => engine.reg_read(speakeasy::winenv::arch::X86_REG_EFLAGS).unwrap() as u128,
        _ => engine.read_named(name).unwrap(),
    }
}

fn describe(exit: EngineExit) -> Vec<Vec<serde_json::Value>> {
    let event = match exit {
        EngineExit::Count => return vec![],
        EngineExit::Interrupt(n) => serde_json::json!(["interrupt", n]),
        EngineExit::InvalidInstruction => serde_json::json!(["invalid"]),
        EngineExit::InvalidMemory { access, address, size, value } => {
            let name = match access {
                InvalidAccess::Read => "read",
                InvalidAccess::Write => "write",
                InvalidAccess::Exec => "exec",
                InvalidAccess::PermRead => "read_prot",
                InvalidAccess::PermWrite => "write_prot",
                InvalidAccess::PermExec => "exec_prot",
            };
            serde_json::json!(["memory", name, address, size, value])
        }
        other => serde_json::json!([format!("{other:?}")]),
    };
    vec![event.as_array().unwrap().clone()]
}

fn main() {
    let path = std::env::args().nth(1).expect("the path of the cases");
    let filter = std::env::args().nth(2);
    let mut engines: BTreeMap<u32, EmuEngine> = BTreeMap::new();
    for bits in [32, 64] {
        let mut engine = EmuEngine::new(bits == 64).unwrap();
        engine.mem_map(CODE, 0x1000, PERM_MEM_RWX).unwrap();
        engine.mem_map(DATA, DATA_SIZE, PERM_MEM_RWX).unwrap();
        engines.insert(bits, engine);
    }
    let mut pristine: Option<Vec<u8>> = None;
    let (mut total, mut failed) = (0, 0);
    let mut by_text: BTreeMap<String, (u32, String)> = BTreeMap::new();
    for line in BufReader::new(std::fs::File::open(&path).unwrap()).lines() {
        let line = line.unwrap();
        if pristine.is_none() {
            pristine = Some(unhex(serde_json::from_str::<String>(&line).unwrap().as_str()));
            continue;
        }
        let case: Case = serde_json::from_str(&line).unwrap();
        if filter.as_ref().is_some_and(|f| !case.text.starts_with(f.as_str())) {
            continue;
        }
        total += 1;
        let engine = engines.get_mut(&case.bits).unwrap();
        let mut code = unhex(&case.code);
        code.extend([0x90; 16]);
        engine.mem_write(CODE, &code).unwrap();
        engine.mem_write(DATA, pristine.as_ref().unwrap()).unwrap();
        for (address, data) in &case.memory {
            engine.mem_write(*address, &unhex(data)).unwrap();
        }
        let mut before = vec![0; DATA_SIZE as usize];
        engine.mem_read_into(DATA, &mut before).unwrap();
        engine.reset_registers();
        for (name, value) in &case.state {
            engine.write_named(name, u128::from_str_radix(value, 16).unwrap()).unwrap();
        }
        engine.drain_accesses(|_, _, _| {});
        engine.drain_executions(|_, _| {});
        let started = engine.instruction_count();
        let exit = engine.start(CODE, None, case.count);
        let count = engine.instruction_count() - started;
        let mut problems = Vec::new();
        let mut check = |name: &str, expected: String, actual: String| {
            if expected != actual {
                problems.push(format!("{name}: expected {expected}, got {actual}"));
            }
        };
        check("events", format!("{:?}", case.result.events), format!("{:?}", describe(exit)));
        for (name, expected) in &case.result.registers {
            if name == "MXCSR" || name == "FPSW" || name == "FPCW" {
                continue;
            }
            let mask = if name == "EFLAGS" { !(case.undefined as u128) } else { !0 };
            let actual = read(engine, name);
            check(name, format!("{:x}", *expected as u128 & mask), format!("{:x}", actual & mask));
        }
        for (i, expected) in case.result.xmm.iter().enumerate() {
            check(&format!("xmm{i}"), expected.clone(), format!("{:x}", read(engine, &format!("XMM{i}"))));
        }
        for (i, expected) in case.result.x87.iter().enumerate().take(2) {
            check(&format!("st{i}"), expected.clone(), format!("{:x}", read(engine, &format!("ST{i}"))));
        }
        check("count", case.result.count.to_string(), count.to_string());
        let mut executed = 0;
        engine.drain_executions(|addresses, count| executed += addresses.len() as u64 * count);
        check("executions", case.result.count.to_string(), executed.to_string());
        let mut accesses = Vec::new();
        engine.drain_accesses(|address, is_write, count| {
            for i in 0..count as u64 {
                accesses.push((address + 8 * i, is_write as u8));
            }
        });
        check("accesses", format!("{:x?}", case.result.accesses), format!("{accesses:x?}"));
        let mut after = vec![0; DATA_SIZE as usize];
        engine.mem_read_into(DATA, &mut after).unwrap();
        let changes: Vec<(u64, u8)> = (0..DATA_SIZE as usize)
            .filter(|i| after[*i] != before[*i])
            .map(|i| (DATA + i as u64, after[i]))
            .collect();
        check("memory", format!("{:x?}", case.result.changes), format!("{changes:x?}"));
        if !problems.is_empty() {
            failed += 1;
            let mnemonic: Vec<&str> = case.text.split(' ').collect();
            let key = if ["rep", "repne", "lock", "repe"].contains(&mnemonic[0]) {
                format!("{} {} {}", case.bits, mnemonic[0], mnemonic[1])
            } else {
                format!("{} {}", case.bits, mnemonic[0])
            };
            let entry = by_text.entry(key).or_default();
            entry.0 += 1;
            if entry.0 == 1 || filter.is_some() {
                entry.1 += &format!("{} [{}] {}\n", case.text, case.code, problems.join("; "));
            }
        }
    }
    for (key, (count, example)) in &by_text {
        println!("{key} x{count}: {}", example.trim_end());
    }
    println!("{failed} of {total} cases differ");
}
