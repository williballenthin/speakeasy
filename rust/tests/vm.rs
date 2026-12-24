//! Tests of the control of the CPU engine: stops, faults, changes of code, and the two tiers.
//!
//! The scenarios and the cases come from Unicorn, see `tests/engine`.
use std::{collections::BTreeMap, io::Read};

use serde::Deserialize;
use serde_json::Value;
use speakeasy::{
    common::{InvalidAccess, PERM_MEM_EXEC, PERM_MEM_READ, PERM_MEM_RW, PERM_MEM_RWX, PERM_MEM_WRITE},
    engines::icicle_eng::{EmuEngine, EngineExit},
    winenv::arch,
};

#[path = "engine/replay.rs"]
mod replay;

const CODE: u64 = 0x10000;
const DATA: u64 = 0x30000;

/// The interpreter only, the JIT only, and the JIT for code that runs more than two times.
const TIERS: [Option<u32>; 3] = [None, Some(0), Some(2)];

fn unzip(data: &[u8]) -> String {
    let mut text = String::new();
    flate2::read::GzDecoder::new(data).read_to_string(&mut text).unwrap();
    text
}

#[derive(Deserialize)]
struct Scenario {
    name: String,
    bits: u32,
    steps: Vec<Step>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase", untagged)]
enum Step {
    Map { map: (u64, u64, u32) },
    Unmap { unmap: (u64, u64) },
    Protect { protect: (u64, u64, u32) },
    Write { write: (u64, String) },
    Set { set: (String, u64) },
    Descriptors { descriptors: (u64, u32) },
    Repair { repair: (u64, u64, u32) },
    Start { start: (u64, u64), result: Outcome },
}

#[derive(Debug, Deserialize, PartialEq)]
struct Outcome {
    events: Vec<Value>,
    registers: BTreeMap<String, u64>,
    flags: u64,
    count: u64,
    accesses: Vec<(u64, u8)>,
    data: Vec<(u64, String)>,
}

fn get_perms(bits: u32) -> u32 {
    let perms = [(1, PERM_MEM_READ), (2, PERM_MEM_WRITE), (4, PERM_MEM_EXEC)];
    perms.iter().filter(|(bit, _)| bits & bit != 0).fold(0, |perms, (_, perm)| perms | perm)
}

/// Run from an address to the end, and compare the result with `expected`.
fn run_step(
    engine: &mut EmuEngine,
    (address, count): (u64, u64),
    repairs: &mut Vec<(u64, u64, u32)>,
    expected: &Outcome,
) -> Outcome {
    engine.drain_accesses(|_, _, _| {});
    engine.drain_executions(|_, _| {});
    let started = engine.instruction_count();
    let mut events = Vec::new();
    let mut exit = engine.start(address, None, count);
    loop {
        if matches!(exit, EngineExit::Count | EngineExit::Halt) {
            break;
        }
        events.push(replay::describe(exit));
        let EngineExit::InvalidMemory { address, .. } = exit else { break };
        let Some(i) = repairs.iter().position(|(base, size, _)| (*base..base + size).contains(&address))
        else {
            break;
        };
        let (base, size, perms) = repairs.remove(i);
        engine.mem_map(base, size, get_perms(perms)).unwrap();
        exit = engine.resume();
    }
    let count = engine.instruction_count() - started;
    let mut executed = 0;
    engine.drain_executions(|addresses, count| executed += addresses.len() as u64 * count);
    assert_eq!(executed, count, "the executions of the addresses");
    let mut accesses = Vec::new();
    engine.drain_accesses(|address, is_write, count| {
        accesses.extend((0..count).map(|_| (address, is_write as u8)));
    });
    let read = |engine: &mut EmuEngine, address: u64, size: usize| {
        let mut data = vec![0; size];
        engine.mem_read_into(address, &mut data).unwrap();
        data.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    };
    Outcome {
        events,
        registers: expected.registers.keys().map(|n| (n.clone(), replay::read(engine, n) as u64)).collect(),
        flags: engine.reg_read(arch::X86_REG_EFLAGS).unwrap() & 0x7C4,
        count,
        accesses,
        data: expected.data.iter().map(|(a, text)| (*a, read(engine, *a, text.len() / 2))).collect(),
    }
}

#[test]
fn matches_unicorn_in_the_scenarios() {
    let scenarios: Vec<Scenario> =
        serde_json::from_str(&unzip(include_bytes!("engine/scenarios.json.gz"))).unwrap();
    let mut failures = Vec::new();
    for scenario in &scenarios {
        for tier in TIERS {
            let mut engine = EmuEngine::new(scenario.bits == 64).unwrap();
            engine.set_jit_threshold(tier);
            let mut repairs = Vec::new();
            for (i, step) in scenario.steps.iter().enumerate() {
                match step {
                    Step::Map { map: (base, size, perms) } => {
                        engine.mem_map(*base, *size, get_perms(*perms)).unwrap();
                    }
                    Step::Unmap { unmap: (base, size) } => engine.mem_unmap(*base, *size).unwrap(),
                    Step::Protect { protect: (base, size, perms) } => {
                        engine.mem_protect(*base, *size, get_perms(*perms)).unwrap();
                    }
                    Step::Write { write: (address, data) } => {
                        engine.mem_write(*address, &replay::unhex(data)).unwrap();
                    }
                    Step::Set { set: (name, value) } => replay::write(&mut engine, name, *value as u128),
                    Step::Descriptors { descriptors: (base, limit) } => engine.set_gdtr(*base, *limit),
                    Step::Repair { repair } => repairs.push(*repair),
                    Step::Start { start, result } => {
                        let actual = run_step(&mut engine, *start, &mut repairs, result);
                        if actual != *result {
                            let name = &scenario.name;
                            failures.push(format!("{name}, step {i}, {tier:?}:\n{result:x?}\n{actual:x?}"));
                        }
                    }
                }
            }
        }
    }
    assert!(failures.is_empty(), "{} differences:\n{}", failures.len(), failures.join("\n"));
}

/// The fixtures have some of the instructions and of the random programs that `generate.py` makes.
#[test]
fn matches_unicorn_in_instructions_and_programs() {
    let fixtures: [&[u8]; 2] =
        [include_bytes!("engine/instructions.jsonl.gz"), include_bytes!("engine/programs.jsonl.gz")];
    for fixture in fixtures {
        let report = replay::replay(&unzip(fixture), "");
        assert!(report.total > 0);
        assert!(
            report.failures.is_empty(),
            "{:#?}\ncases with a known difference: {:#?}",
            report.failures,
            report.explained
        );
    }
}

struct Guest {
    engine: EmuEngine,
}

impl Guest {
    /// A 32-bit guest with `code` at `CODE`, two pages of data at `DATA`, and the end of the stack at `DATA` + 0x1000.
    fn new(code: &str, tier: Option<u32>) -> Self {
        let mut engine = EmuEngine::new(false).unwrap();
        engine.set_jit_threshold(tier);
        engine.mem_map(CODE, 0x2000, PERM_MEM_RWX).unwrap();
        engine.mem_map(DATA, 0x2000, PERM_MEM_RW).unwrap();
        engine.mem_write(CODE, &replay::unhex(&code.replace(' ', ""))).unwrap();
        engine.reg_write(arch::X86_REG_ESP, DATA + 0x1000).unwrap();
        Self { engine }
    }

    fn get(&self, register: arch::Register) -> u64 {
        self.engine.reg_read(register).unwrap()
    }

    fn set(&mut self, register: arch::Register, value: u64) {
        self.engine.reg_write(register, value).unwrap();
    }
}

// 1: add eax, ecx; dec ecx; jnz 1b; hlt
const LOOP: &str = "01c8 49 75fb f4";

#[test]
fn stops_before_each_instruction_in_a_code_range() {
    for tier in TIERS {
        let mut guest = Guest::new(LOOP, tier);
        guest.set(arch::X86_REG_ECX, 4);
        // The code runs without the stop first.
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        guest.set(arch::X86_REG_ECX, 4);
        guest.set(arch::X86_REG_EAX, 0);
        guest.engine.set_code_stops(vec![(CODE + 2, CODE + 2)]);
        let mut exit = guest.engine.start(CODE, None, 0);
        for i in 0..4 {
            assert_eq!(exit, EngineExit::Code { address: CODE + 2 });
            assert_eq!(guest.get(arch::X86_REG_ECX), 4 - i);
            exit = guest.engine.resume();
        }
        assert_eq!(exit, EngineExit::Halt);
        assert_eq!(guest.get(arch::X86_REG_EAX), 10);

        // The range has the first two instructions, and the count is at its end.
        guest.engine.set_code_stops(vec![(CODE, CODE + 2)]);
        let started = guest.engine.instruction_count();
        assert_eq!(guest.engine.start(CODE, None, 2), EngineExit::Code { address: CODE });
        assert_eq!(guest.engine.resume(), EngineExit::Code { address: CODE + 2 });
        assert_eq!(guest.engine.resume(), EngineExit::Count);
        assert_eq!(guest.engine.instruction_count() - started, 2);

        guest.engine.set_code_stops(Vec::new());
        guest.set(arch::X86_REG_ECX, 4);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    }
}

#[test]
fn stops_at_a_code_range_after_the_owner_moves_the_pc() {
    for tier in TIERS {
        let mut guest = Guest::new(LOOP, tier);
        guest.set(arch::X86_REG_ECX, 1);
        guest.engine.set_code_stops(vec![(CODE + 5, CODE + 5)]);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Code { address: CODE + 5 });
        guest.engine.set_pc(CODE);
        guest.set(arch::X86_REG_ECX, 1);
        assert_eq!(guest.engine.resume(), EngineExit::Code { address: CODE + 5 });
        assert_eq!(guest.engine.resume(), EngineExit::Halt);
    }
}

#[test]
fn stops_when_the_guest_enters_a_block_range() {
    // call f; call f; hlt; f: mov ecx, 3; 1: dec ecx; jnz 1b; ret
    let code = "e806000000 e801000000 f4 b903000000 49 75fd c3";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        guest.engine.set_block_stops(vec![(CODE + 11, CODE + 19)]);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::WatchedBlock { address: CODE + 11 });
        assert_eq!(guest.engine.previous_address, CODE);
        assert_eq!(guest.engine.resume(), EngineExit::WatchedBlock { address: CODE + 11 });
        assert_eq!(guest.engine.previous_address, CODE + 5);
        assert_eq!(guest.engine.resume(), EngineExit::Halt);
    }
}

#[test]
fn stops_before_each_memory_access() {
    // add [ebx], eax; push eax; mov ecx, [ebx]; movdqu xmm0, [ebx]; hlt
    let code = "0103 50 8b0b f30f6f03 f4";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        guest.set(arch::X86_REG_EAX, 5);
        guest.set(arch::X86_REG_EBX, DATA);
        guest.engine.mem_write(DATA, &7_u32.to_le_bytes()).unwrap();
        guest.engine.set_access_stops(true);
        let mut stops = Vec::new();
        let mut exit = guest.engine.start(CODE, None, 0);
        while let EngineExit::Access { is_write, address, size, value } = exit {
            let mut data = [0; 4];
            guest.engine.mem_read_into(address, &mut data).unwrap();
            stops.push((guest.engine.pc() - CODE, is_write, address, size, value, u32::from_le_bytes(data)));
            exit = guest.engine.resume();
        }
        assert_eq!(exit, EngineExit::Halt);
        assert_eq!(guest.engine.instruction_count(), 5);
        assert_eq!(
            stops,
            [
                (0, false, DATA, 4, 0, 7),
                (0, true, DATA, 4, 12, 7),
                (2, true, DATA + 0xFFC, 4, 5, 0),
                (3, false, DATA, 4, 0, 12),
                (5, false, DATA, 8, 0, 12),
                (5, false, DATA + 8, 8, 0, 0),
            ]
        );
        guest.engine.set_access_stops(false);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    }
}

#[test]
fn stops_before_a_write_to_a_watched_range() {
    // 1: mov [edi], ecx; add edi, 4; dec ecx; jnz 1b; hlt
    let code = "890f 83c704 49 75f8 f4";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        guest.set(arch::X86_REG_EDI, DATA);
        guest.set(arch::X86_REG_ECX, 100);
        // The range starts in the middle of the 11th value, and has a part of the 12th.
        let range = (DATA + 42, DATA + 45);
        guest.engine.watch_writes(range.0, range.1);
        assert_eq!(
            guest.engine.start(CODE, None, 0),
            EngineExit::WatchedWrite { address: DATA + 40, size: 4 }
        );
        assert_eq!(guest.get(arch::X86_REG_ECX), 90);
        assert_eq!(guest.engine.pc(), CODE);
        // The guest writes when the range is not watched, and stops again after that.
        guest.engine.unwatch_writes(range.0, range.1);
        assert_eq!(guest.engine.start(CODE, None, 1), EngineExit::Count);
        guest.engine.watch_writes(range.0, range.1);
        assert_eq!(guest.engine.resume(), EngineExit::Count);
        let pc = guest.engine.pc();
        assert_eq!(guest.engine.start(pc, None, 0), EngineExit::WatchedWrite { address: DATA + 44, size: 4 });
        guest.engine.unwatch_writes(range.0, range.1);
        assert_eq!(guest.engine.resume(), EngineExit::Halt);
        let mut data = [0; 4];
        guest.engine.mem_read_into(DATA + 44, &mut data).unwrap();
        assert_eq!(u32::from_le_bytes(data), 89);
        assert_eq!(guest.engine.get_region(DATA).unwrap().perms, PERM_MEM_RW);
    }
}

#[test]
fn runs_the_code_before_a_page_that_is_not_mapped() {
    for tier in TIERS {
        let mut guest = Guest::new("", tier);
        guest.engine.mem_write(CODE + 0x1FFD, &replay::unhex("4040b8")).unwrap();
        let exit = guest.engine.start(CODE + 0x1FFD, None, 0);
        let address = CODE + 0x2000;
        assert_eq!(
            exit,
            EngineExit::InvalidMemory { access: InvalidAccess::Exec, address, size: 1, value: 0 }
        );
        assert_eq!(guest.engine.pc(), CODE + 0x1FFF);
        assert_eq!(guest.get(arch::X86_REG_EAX), 2);
        guest.engine.mem_map(address, 0x1000, PERM_MEM_RWX).unwrap();
        guest.engine.mem_write(address, &replay::unhex("44332211f4")).unwrap();
        assert_eq!(guest.engine.resume(), EngineExit::Halt);
        assert_eq!(guest.get(arch::X86_REG_EAX), 0x11223344);
    }
}

#[test]
fn runs_code_without_execute_permission_if_the_owner_allows_it() {
    for tier in TIERS {
        let mut guest = Guest::new(LOOP, tier);
        guest.set(arch::X86_REG_ECX, 5);
        guest.engine.mem_protect(CODE, 0x1000, PERM_MEM_RW).unwrap();
        let address = CODE;
        let fault = EngineExit::InvalidMemory { access: InvalidAccess::PermExec, address, size: 1, value: 0 };
        assert_eq!(guest.engine.start(CODE, None, 0), fault);
        guest.engine.allow_execution(CODE);
        assert_eq!(guest.engine.resume(), EngineExit::Halt);
        assert_eq!(guest.get(arch::X86_REG_EAX), 15);
        assert_eq!(guest.engine.get_region(CODE).unwrap().perms, PERM_MEM_RW);
        guest.engine.mem_protect(CODE, 0x1000, PERM_MEM_RW).unwrap();
        assert_eq!(guest.engine.start(CODE, None, 0), fault);
    }
}

#[test]
fn keeps_the_first_addresses_of_many_accesses_in_order() {
    // 1: mov eax, [esi]; mov [edi + ecx * 4], eax; dec ecx; jnz 1b; hlt
    let mut guest = Guest::new("8b06 89048f 49 75f8 f4", Some(16));
    guest.set(arch::X86_REG_ESI, DATA);
    guest.set(arch::X86_REG_EDI, DATA + 0x100);
    let mut counts = BTreeMap::new();
    let mut order = Vec::new();
    for _ in 0..200 {
        guest.set(arch::X86_REG_ECX, 1000);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    }
    guest.engine.drain_accesses(|address, is_write, count| {
        order.push((address, is_write));
        *counts.entry((address, is_write)).or_insert(0) += count;
    });
    assert_eq!(order[..3], [(DATA, false), (DATA + 0x100 + 4000, true), (DATA + 0x100 + 3996, true)]);
    assert_eq!(counts.len(), 1001);
    assert_eq!(counts[&(DATA, false)], 200_000);
    assert!(counts.iter().all(|((address, _), count)| *address == DATA || *count == 200));
}

#[test]
fn keeps_the_counts_of_code_that_changes_often() {
    // 1: inc byte [2f + 1]; jmp 2f; 2: mov al, 0; add ebx, eax; dec ecx; jnz 1b; hlt
    let code = "fe0509000100 eb00 b000 01c3 49 75f1 f4";
    let mut guest = Guest::new(code, None);
    guest.set(arch::X86_REG_ECX, 10_000);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    assert_eq!(guest.get(arch::X86_REG_EBX), (1..=10_000).map(|i| i & 0xFF).sum::<u64>());
    let mut executions = BTreeMap::new();
    guest.engine.drain_executions(|addresses, count| {
        addresses.iter().for_each(|address| *executions.entry(address - CODE).or_insert(0) += count);
    });
    let loop_counts: Vec<u64> = [0, 6, 8, 10, 12, 13].map(|offset| executions[&offset]).into();
    assert_eq!(loop_counts, [10_000; 6]);
    assert_eq!(executions[&15], 1);
}

#[test]
fn keeps_one_count_for_each_block_of_code_that_changes_often() {
    // 1: inc byte [2f + 1]; jmp 2f; 2: mov al, 0; dec ecx; jnz 1b; hlt
    let mut guest = Guest::new("fe0509000100 eb00 b000 49 75f3 f4", None);
    guest.set(arch::X86_REG_ECX, 50_000);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    let mut entries = 0;
    guest.engine.drain_executions(|_, _| entries += 1);
    assert!(entries < 10_000, "{entries} entries for one loop");
}

#[test]
fn stores_the_offset_of_an_x87_operand_without_the_segment_base() {
    const MSR_FS_BASE: u32 = 0xC000_0100;
    let mut engine = EmuEngine::new(true).unwrap();
    engine.mem_map(CODE, 0x1000, PERM_MEM_RWX).unwrap();
    engine.mem_map(DATA, 0x1000, PERM_MEM_RW).unwrap();
    // fld dword fs:[rsi]; fnstenv [rdi]; hlt
    engine.mem_write(CODE, &replay::unhex("64d906d937f4")).unwrap();
    engine.write_msr(MSR_FS_BASE, DATA);
    engine.reg_write(arch::AMD64_REG_RSI, 0x40).unwrap();
    engine.reg_write(arch::AMD64_REG_RDI, DATA + 0x100).unwrap();
    assert_eq!(engine.start(CODE, None, 0), EngineExit::Halt);
    let mut offset = [0; 4];
    engine.mem_read_into(DATA + 0x100 + 20, &mut offset).unwrap();
    assert_eq!(u32::from_le_bytes(offset), 0x40);
}

#[test]
fn stops_at_the_timeout_and_the_exit_event() {
    use std::{
        sync::{Arc, atomic::AtomicBool},
        time::Duration,
    };
    // 1: jmp 1b
    let mut guest = Guest::new("ebfe", Some(16));
    assert_eq!(guest.engine.start(CODE, Some(Duration::from_millis(20)), 0), EngineExit::Timeout);
    guest.engine.set_exit_event(Some(Arc::new(AtomicBool::new(true))));
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::ExitEvent);
}

#[test]
fn runs_a_vex_instruction_like_its_sse_form_on_a_copy_of_the_first_source() {
    // The immediate operand of the instructions that have one.
    const DAA: u8 = 0x27;
    const A: u128 = 0x4049_0FDB_3F9D_F3B6_C2F6_E979_0102_83FF;
    const B: u128 = 0xBFF0_0000_4000_0000_3F80_0000_7F01_0302;
    let maps: [(u8, &[u8]); 3] = [
        (
            1,
            &[
                0x14, 0x15, 0x54, 0x55, 0x57, 0x58, 0x5C, 0x60, 0x6D, 0x73, 0xC6, 0xD0, 0xDB, 0xDF, 0xEF,
                0xF2, 0xFE,
            ],
        ),
        (2, &[0x00, 0x02, 0x0B, 0x28, 0x2B, 0x37, 0x40, 0xDC, 0xDF]),
        (3, &[0x0B, 0x0E, 0x0F, 0x21, 0x40, 0x44]),
    ];
    let scalars = [(3, 0x10), (2, 0x11), (2, 0x51), (3, 0x5A), (2, 0x5E)];
    let packed =
        maps.into_iter().flat_map(|(map, opcodes)| opcodes.iter().map(move |opcode| (map, 1, *opcode)));
    for (map, prefix, opcode) in packed.chain(scalars.map(|(prefix, opcode)| (1, prefix, opcode))) {
        // The destination is XMM1, the first source is XMM2 and the second is XMM3 or XMM1.
        for second in [3, 1] {
            let (field, destination, copied) = match opcode {
                0x73 if map == 1 => (6, 1, second),
                _ => (1, 1, 2),
            };
            if field == 6 && second == 1 {
                continue;
            }
            let modrm =
                |reg: u8, rm: u8| if opcode == 0x11 { 0xC0 | rm << 3 | reg } else { 0xC0 | reg << 3 | rm };
            // In a shift by a constant, the field of the prefix is the destination.
            let first = if field == 6 { destination } else { copied };
            let vex =
                [0xC4, 0xE0 | map, (!first & 15) << 3 | prefix, opcode, modrm(field, second), DAA, 0xF4];
            let moved = if second == destination { 4 } else { second };
            let (target, source) = if field == 6 { (6, destination) } else { (destination, moved) };
            let escape: &[u8] = [&[0x0F][..], &[0x0F, 0x38], &[0x0F, 0x3A]][map as usize - 1];
            let mandatory = [0x66, 0xF3, 0xF2][prefix as usize - 1];
            // movaps xmm4, xmm1; movaps xmm1, first; the instruction
            let mut sse = vec![0x0F, 0x28, 0xE1, 0x0F, 0x28, 0xC8 | copied, mandatory];
            sse.extend(escape);
            sse.extend([opcode, modrm(target, source), DAA, 0xF4]);
            let results = [vex.to_vec(), sse].map(|code| {
                let text: String = code.iter().map(|byte| format!("{byte:02x}")).collect();
                let mut guest = Guest::new(&text, None);
                for (name, value) in [("XMM1", B ^ A >> 3), ("XMM2", A), ("XMM3", B)] {
                    guest.engine.write_named(name, value).unwrap();
                }
                assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt, "{text}");
                ["XMM1", "XMM2", "XMM3"].map(|name| guest.engine.read_named(name).unwrap())
            });
            assert_eq!(results[0], results[1], "map {map}, opcode {opcode:02x}, second source {second}");
        }
    }
}

#[test]
fn reports_the_descriptor_reads_when_the_owner_loads_a_segment_at_a_stop() {
    const GDT: u64 = DATA + 0x100;
    const SELECTOR: u64 = 8;
    let mut guest = Guest::new("90 90 f4", None);
    // A data segment, then one that is not present.
    for (index, descriptor) in [(1, 0x00CF_9300_0000_FFFF_u64), (2, 0x00CF_1300_0000_FFFF)] {
        guest.engine.mem_write(GDT + 8 * index, &descriptor.to_le_bytes()).unwrap();
    }
    guest.engine.set_gdtr(GDT, 0x1F);
    guest.set(arch::X86_REG_ES, SELECTOR);
    guest.engine.set_code_stops(vec![(CODE + 1, CODE + 1)]);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Code { address: CODE + 1 });
    guest.set(arch::X86_REG_DS, SELECTOR);
    assert!(guest.engine.reg_write(arch::X86_REG_ES, 2 * SELECTOR).is_err());
    assert_eq!(guest.get(arch::X86_REG_ES), SELECTOR);
    guest.engine.finish();
    guest.set(arch::X86_REG_FS, SELECTOR);
    let mut accesses = Vec::new();
    guest.engine.drain_accesses(|address, is_write, count| {
        accesses.extend(std::iter::repeat_n((address - GDT, is_write), count as usize));
    });
    assert_eq!(accesses, [(12, false), (8, false), (12, false), (20, false)]);
}

#[test]
fn counts_an_instruction_that_the_owner_skips() {
    let mut guest = Guest::new("40 41 f4", None);
    guest.engine.set_code_stops(vec![(CODE, CODE)]);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Code { address: CODE });
    guest.engine.count_skipped_instruction();
    guest.engine.set_pc(CODE + 1);
    assert_eq!(guest.engine.resume(), EngineExit::Halt);
    assert_eq!(guest.get(arch::X86_REG_EAX), 0);
    assert_eq!(guest.engine.instruction_count(), 3);
    let mut executions = BTreeMap::new();
    guest.engine.drain_executions(|addresses, count| {
        for address in addresses {
            *executions.entry(address - CODE).or_insert(0) += count;
        }
    });
    assert_eq!(executions, BTreeMap::from([(0, 1), (1, 1), (2, 1)]));
}

#[test]
fn copies_an_unaligned_buffer_with_a_page_of_zeros() {
    const SIZE: usize = 0x4100;
    let mut engine = EmuEngine::new(false).unwrap();
    engine.mem_map(DATA, 0x6000, PERM_MEM_RW).unwrap();
    let mut expected = vec![0; 0x6000];
    for (offset, factor) in [(0xF80, 7), (0xF40, 13)] {
        let mut data: Vec<u8> = (0..SIZE).map(|i| (i * factor) as u8 | 1).collect();
        let zeros = 0x3000 - offset;
        data[zeros..zeros + 0x1000].fill(0);
        engine.mem_write(DATA + offset as u64, &data).unwrap();
        expected[offset..offset + SIZE].copy_from_slice(&data);
        let mut actual = vec![0xAA; SIZE];
        engine.mem_read_into(DATA + offset as u64, &mut actual).unwrap();
        assert!(actual == data, "the buffer at offset 0x{offset:x}");
        let mut actual = vec![0xAA; 0x6000];
        engine.mem_read_into(DATA, &mut actual).unwrap();
        assert!(actual == expected, "all memory after the write at offset 0x{offset:x}");
    }
}
