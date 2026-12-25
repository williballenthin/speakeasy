//! Tests of the control of the CPU engine: stops, faults, changes of code, and the two tiers.
//!
//! The scenarios and the cases come from Unicorn, see `tests/engine`.
use std::{collections::BTreeMap, io::Read};

use serde::Deserialize;
use serde_json::Value;
use speakeasy::{
    common::{
        InvalidAccess, PERM_MEM_EXEC, PERM_MEM_NONE, PERM_MEM_READ, PERM_MEM_RW, PERM_MEM_RWX, PERM_MEM_WRITE,
    },
    engines::icicle_eng::{EmuEngine, EngineExit},
    winenv::arch,
};

#[path = "engine/replay.rs"]
mod replay;

const CODE: u64 = 0x10000;
const DATA: u64 = 0x30000;

/// The tiers, and whether the engine stops before each memory access.
const MODES: [(Option<u32>, bool); 4] = [(None, false), (None, true), (Some(0), false), (Some(2), false)];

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
    accesses: Vec<(u64, u8)>,
    data: Vec<(u64, String)>,
}

fn get_perms(bits: u32) -> u32 {
    let perms = [(1, PERM_MEM_READ), (2, PERM_MEM_WRITE), (4, PERM_MEM_EXEC)];
    perms.iter().filter(|(bit, _)| bits & bit != 0).fold(0, |perms, (_, perm)| perms | perm)
}

/// Run from an address to the end. The result has the memory accesses of `expected` if the engine does not stop at them.
fn run_step(
    engine: &mut EmuEngine,
    (address, count): (u64, u64),
    repairs: &mut Vec<(u64, u64, u32)>,
    stops_at_accesses: bool,
    expected: &Outcome,
) -> Outcome {
    engine.drain_executions(|_, _| {});
    let started = engine.instruction_count();
    let mut events = Vec::new();
    let mut accesses = Vec::new();
    let mut exit = engine.start(address, None, count);
    loop {
        if let EngineExit::Access { is_write, address, .. } = exit {
            accesses.push((address, is_write as u8));
            exit = engine.resume();
            continue;
        }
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
    let read = |engine: &mut EmuEngine, address: u64, size: usize| {
        let mut data = vec![0; size];
        engine.mem_read_into(address, &mut data).unwrap();
        data.iter().map(|byte| format!("{byte:02x}")).collect::<String>()
    };
    // Unicorn does not set all exception flags and C1 of the x87 status word.
    let get_register = |(name, expected): (&String, &u64)| {
        let value = replay::read(engine, name) as u64;
        let is_expected = name == "FPSW" && (value ^ expected) & !replay::STATUS_FLAGS == 0;
        (name.clone(), if is_expected { *expected } else { value })
    };
    Outcome {
        events,
        registers: expected.registers.iter().map(get_register).collect(),
        flags: engine.reg_read(arch::X86_REG_EFLAGS).unwrap() & 0x7C4,
        accesses: if stops_at_accesses { accesses } else { expected.accesses.clone() },
        data: expected.data.iter().map(|(a, text)| (*a, read(engine, *a, text.len() / 2))).collect(),
    }
}

/// The scenarios that must differ from the results of Unicorn, and the reasons.
const KNOWN_DIFFERENCES: [(&str, &str); 24] = [
    ("change_next_instruction", RESTART),
    ("change_own_loop", RESTART),
    ("exit_int1", "Unicorn gives an invalid instruction, and a processor gives the debug exception"),
    ("fault_add_0_False", READ_FIRST),
    ("fault_add_4_False", READ_FIRST),
    ("fault_add_None_False", READ_FIRST),
    ("fault_add_None_True", READ_FIRST),
    ("fault_xchg_0_False", READ_FIRST),
    ("fault_xchg_4_False", READ_FIRST),
    ("fault_xchg_None_False", READ_FIRST),
    ("fault_xchg_None_True", READ_FIRST),
    ("initial_emms_32", EXPONENT),
    ("initial_emms_64", EXPONENT),
    ("initial_fldcw_32", RESERVED),
    ("initial_fldcw_64", RESERVED),
    ("initial_fnstenv_32", RESERVED),
    ("initial_fnstenv_64", RESERVED),
    ("initial_free_32", EMPTY),
    ("initial_free_64", EMPTY),
    ("high_address_64", "Unicorn reports 52 bits of the address"),
    ("wait_fnsave_32", RESERVED),
    ("wait_fnsave_64", RESERVED),
    ("wait_fnstenv_32", RESERVED),
    ("wait_fnstenv_64", RESERVED),
];
const EMPTY: &str =
    "Unicorn copies the value of an empty x87 register, and a processor gives the default NaN";
const EXPONENT: &str =
    "Unicorn does not set the sign and the exponent of a register that an MMX instruction writes";
const RESERVED: &str =
    "Unicorn does not know the reserved bits of the x87 control word and of the environment";
const READ_FIRST: &str = "Unicorn reports the read of an instruction that changes a memory operand, and a processor \
                          reports a write";
const RESTART: &str =
    "Unicorn starts an instruction that changes its own block two times, and reports its accesses twice";

#[test]
fn matches_unicorn_in_the_scenarios() {
    let scenarios: Vec<Scenario> =
        serde_json::from_str(&unzip(include_bytes!("engine/scenarios.json.gz"))).unwrap();
    let mut failures = Vec::new();
    for scenario in &scenarios {
        let mut differences = Vec::new();
        for (tier, stops_at_accesses) in MODES {
            let mut engine = EmuEngine::new(scenario.bits == 64).unwrap();
            engine.set_jit_threshold(tier);
            engine.set_access_stops(stops_at_accesses);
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
                        let actual = run_step(&mut engine, *start, &mut repairs, stops_at_accesses, result);
                        if actual != *result {
                            let mode = format!("{tier:?}, {stops_at_accesses}");
                            differences.push(format!("step {i}, {mode}:\n{result:x?}\n{actual:x?}"));
                        }
                    }
                }
            }
        }
        let is_known = KNOWN_DIFFERENCES.iter().any(|(name, _)| *name == scenario.name);
        if differences.is_empty() == is_known {
            failures.push(format!("{}, {}", scenario.name, differences.join("\n")));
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
        Self::with_mode(code, tier, false)
    }

    fn new_64bit(code: &str, tier: Option<u32>) -> Self {
        Self::with_mode(code, tier, true)
    }

    fn with_mode(code: &str, tier: Option<u32>, is_64bit: bool) -> Self {
        let mut engine = EmuEngine::new(is_64bit).unwrap();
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
fn stops_before_each_access_to_watched_memory() {
    // 1: mov [edi], ecx; add edi, 4; dec ecx; jnz 1b; movsd; movdqu xmm0, [ebx]; push dword [ebx]; push fs; hlt
    let code = "890f 83c704 49 75f8 a5 f30f6f03 ff33 0fa0 f4";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        let stack = guest.get(arch::X86_REG_ESP);
        guest.set(arch::X86_REG_EDI, DATA);
        guest.set(arch::X86_REG_ECX, 100);
        guest.set(arch::X86_REG_ESI, DATA + 0x200);
        guest.set(arch::X86_REG_EBX, DATA + 0x208);
        guest.engine.watch_accesses(&[
            (DATA + 42, DATA + 45, true),
            (DATA + 40, DATA + 43, false),
            // the destination and the source of movsd
            (DATA + 400, DATA + 403, true),
            (DATA + 0x200, DATA + 0x200, false),
            // the second half of the source of movdqu, and the source of push
            (DATA + 0x208, DATA + 0x217, false),
            // the place of the selector
            (stack - 8, stack - 7, true),
        ]);
        let mut stops = Vec::new();
        let mut exit = guest.engine.start(CODE, None, 0);
        while let EngineExit::Access { is_write, address, size, value } = exit {
            stops.push((guest.engine.pc() - CODE, is_write, address, size, value));
            exit = guest.engine.resume();
        }
        assert_eq!(exit, EngineExit::Halt);
        assert_eq!(
            stops,
            [
                (0, true, DATA + 40, 4, 90),
                (0, true, DATA + 44, 4, 89),
                (8, false, DATA + 0x200, 4, 0),
                (8, true, DATA + 400, 4, 0),
                (9, false, DATA + 0x208, 8, 0),
                (9, false, DATA + 0x210, 8, 0),
                (13, false, DATA + 0x208, 4, 0),
                (15, true, stack - 8, 4, guest.get(arch::X86_REG_FS)),
            ]
        );
        assert_eq!(guest.engine.get_region(DATA).unwrap().perms, PERM_MEM_RW);

        // The stop after the instruction comes when the access is complete.
        guest.set(arch::X86_REG_EDI, DATA + 40);
        guest.set(arch::X86_REG_ECX, 7);
        assert!(matches!(guest.engine.start(CODE, None, 0), EngineExit::Access { .. }));
        guest.engine.stop_after_instruction();
        assert_eq!(guest.engine.resume(), EngineExit::Count);
        assert_eq!(guest.engine.pc(), CODE + 2);
        let mut data = [0; 4];
        guest.engine.mem_read_into(DATA + 40, &mut data).unwrap();
        assert_eq!(u32::from_le_bytes(data), 7);
    }
}

#[test]
fn stops_when_the_guest_leaves_a_range_of_code() {
    // jmp 8; nop...; 8: inc ecx; inc ecx; inc ecx; jmp 0
    let code = "eb06 909090909090 41 41 41 ebf3";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        guest.set(arch::X86_REG_EIP, CODE);
        for round in 1..5 {
            guest.engine.set_code_range(Some((CODE + 8, CODE + 9)));
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::LeftRange { address: CODE + 10 });
            assert_eq!(guest.get(arch::X86_REG_ECX), round * 3 - 1);
            guest.engine.set_code_range(Some((CODE + 8, CODE + 12)));
            assert_eq!(guest.engine.start(CODE + 10, None, 0), EngineExit::LeftRange { address: CODE });
        }
    }
}

/// The JIT has the loop and the function that it calls in one function before the range is set.
#[test]
fn stops_when_a_long_loop_leaves_a_range_of_code() {
    // 1: call f; jmp 1b; nop; f: inc ecx; ret
    let code = "e803000000 ebf9 90 41 c3";
    for tier in TIERS {
        let mut guest = Guest::new(code, tier);
        assert_eq!(guest.engine.start(CODE, None, 1_000_000), EngineExit::Count);
        for _ in 0..2 {
            guest.engine.set_code_range(Some((CODE, CODE + 6)));
            let (address, count) = (guest.get(arch::X86_REG_EIP), guest.get(arch::X86_REG_ECX));
            let exit = guest.engine.start(address, None, 1_000_001);
            assert_eq!(
                (exit, guest.get(arch::X86_REG_ECX)),
                (EngineExit::LeftRange { address: CODE + 8 }, count)
            );
            guest.engine.set_code_range(None);
            assert_eq!(guest.engine.start(CODE + 8, None, 1_000_002), EngineExit::Count);
        }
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

fn get_accesses(engine: &mut EmuEngine) -> BTreeMap<u64, (u64, u64)> {
    let mut counts = BTreeMap::new();
    engine.drain_accesses(|address, reads, writes| assert_eq!(counts.insert(address, (reads, writes)), None));
    counts
}

/// Run the loop of `counts_the_accesses_of_a_page_or_of_an_address` 100 times, and get the counts.
fn run_loop(guest: &mut Guest) -> BTreeMap<u64, (u64, u64)> {
    guest.set(arch::X86_REG_ECX, 100);
    let mut exit = guest.engine.start(CODE, None, 0);
    while let EngineExit::Access { .. } = exit {
        exit = guest.engine.resume();
    }
    assert_eq!(exit, EngineExit::Halt);
    get_accesses(&mut guest.engine)
}

#[test]
fn counts_the_accesses_of_a_page_or_of_an_address() {
    // 1: mov eax, [esi]; mov [edi + ecx * 4], eax; add [edi + 0x1000], eax; dec ecx; jnz 1b; hlt
    let code = "8b06 89048f 018700100000 49 75f2 f4";
    // The distance between two pages that use the same entry in the cache of the counters.
    const FAR: u64 = 0x40_0000;
    for (tier, stops_at_accesses) in MODES {
        let mut guest = Guest::new(code, tier);
        guest.engine.mem_map(DATA + FAR, 0x2000, PERM_MEM_RW).unwrap();
        guest.engine.set_access_stops(stops_at_accesses);
        guest.set(arch::X86_REG_ESI, DATA);
        guest.set(arch::X86_REG_EDI, DATA + FAR);
        let pages = [(DATA, (100, 0)), (DATA + FAR, (0, 100)), (DATA + FAR + 0x1000, (100, 100))];
        assert_eq!(run_loop(&mut guest), BTreeMap::from(pages));

        guest.engine.count_addresses(DATA + FAR + 8, 1);
        let mut addresses = BTreeMap::from([pages[0], pages[2]]);
        addresses.extend((1..=100).map(|i| (DATA + FAR + 4 * i, (0, 1))));
        assert_eq!(run_loop(&mut guest), addresses);

        guest.engine.mem_unmap(DATA + FAR, 0x1000).unwrap();
        guest.engine.mem_map(DATA + FAR, 0x1000, PERM_MEM_RW).unwrap();
        assert_eq!(run_loop(&mut guest), BTreeMap::from(pages));
    }
}

/// The JIT compiles the code of a loop into one function when the loop runs long enough, and drops the function when the
/// loop changes its own code.
#[test]
fn gives_the_same_results_and_counts_for_a_long_loop_in_each_tier() {
    // 1: push ecx; call f; xor edx, eax; call f; mov eax, g; call eax; test cx, cx; jnz 2f; inc byte [h + 2]
    // 2: pop ecx; dec ecx; jnz 1b; hlt
    // f: add ebx, [esp]; cmp bl, 0x80; ja 3f; mov eax, [esi]; xor eax, ebx; mov [esi], eax; 3: ret
    // g: add dword [edi + 4], 1; h: add ebx, 5; ret
    let code = "51e81e00000031c2e817000000b833000100ffd06685c97506fe0539000100594975ddf4 \
        031c2480fb8077068b0631d88906c3 8347040183c305c3";
    const ITERATIONS: u64 = 150_000;
    let results = [None, Some(2)].map(|tier| {
        let mut guest = Guest::new(code, tier);
        guest.engine.count_addresses(DATA + 0x1000, 1);
        for (register, value) in
            [(arch::X86_REG_ECX, ITERATIONS), (arch::X86_REG_ESI, DATA), (arch::X86_REG_EDI, DATA + 0x1000)]
        {
            guest.set(register, value);
        }
        // A part of the loop runs without functions for more than one block.
        let mut address = CODE;
        for is_enabled in [true, false, true] {
            guest.engine.set_function_merging(is_enabled);
            assert_eq!(guest.engine.start(address, None, 600_000), EngineExit::Count);
            address = guest.get(arch::X86_REG_EIP);
        }
        assert_eq!(guest.engine.start(address, None, 0), EngineExit::Halt);
        let mut executions = BTreeMap::new();
        guest.engine.drain_executions(|addresses, count| {
            addresses.iter().for_each(|address| *executions.entry(*address).or_insert(0) += count);
        });
        let registers = [arch::X86_REG_EAX, arch::X86_REG_EBX, arch::X86_REG_EDX].map(|r| guest.get(r));
        let mut data = vec![0; 0x2000];
        guest.engine.mem_read_into(DATA, &mut data).unwrap();
        (registers, data, guest.engine.instruction_count(), executions, get_accesses(&mut guest.engine))
    });
    assert!(results[0] == results[1]);
    let (_, data, _, executions, accesses) = &results[0];
    assert_eq!(data[0x1004..0x1008], (ITERATIONS as u32).to_le_bytes());
    assert_eq!(executions[&CODE], ITERATIONS);
    assert_eq!(accesses[&(DATA + 0x1004)], (ITERATIONS, ITERATIONS));
}

/// The accesses of a block are in one page, in two pages, or stop at a fault.
#[test]
fn counts_the_accesses_before_a_fault_in_the_middle_of_a_block() {
    // 1: inc dword [rsi]; mov [rsi + 0x20], eax; mov edx, [rsi + 0x40]; add esi, 8; jmp 1b
    let code = "ff06 894620 8b5640 83c608 ebf3";
    for (tier, is_64bit) in TIERS.iter().flat_map(|tier| [(*tier, false), (*tier, true)]) {
        let mut guest = Guest::with_mode(code, tier, is_64bit);
        guest.set(arch::X86_REG_ESI, DATA);
        let EngineExit::InvalidMemory { address, .. } = guest.engine.start(CODE, None, 0) else {
            panic!("the guest must stop at a fault");
        };
        assert_eq!(address, DATA + 0x2000);
        assert_eq!(guest.get(arch::X86_REG_ESI), DATA + 0x2000 - 0x40);
        let accesses = BTreeMap::from([(DATA, (1016, 1020)), (DATA + 0x1000, (1017, 1014))]);
        assert_eq!(get_accesses(&mut guest.engine), accesses);
    }
}

#[test]
fn counts_the_accesses_to_a_reservation_of_terabytes() {
    const BASE: u64 = 1 << 44;
    const STEP: u64 = 1 << 32;
    // 1: inc dword [rsi]; mov eax, [rsi + 0x14]; add rsi, rdi; dec ecx; jnz 1b; hlt
    let code = "ff06 8b4614 4801fe ffc9 75f4 f4";
    for tier in TIERS {
        let mut guest = Guest::new_64bit(code, tier);
        guest.engine.mem_map(BASE, 1 << 44, PERM_MEM_RW).unwrap();
        for _ in 0..2 {
            guest.set(arch::X86_REG_ECX, 100);
            guest.set(arch::AMD64_REG_RSI, BASE);
            guest.set(arch::AMD64_REG_RDI, STEP);
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
            let accesses = (0..100).map(|i| (BASE + i * STEP, (2, 1)));
            assert_eq!(get_accesses(&mut guest.engine), accesses.collect());
        }
    }
}

#[test]
fn stops_before_a_write_to_its_own_block() {
    // inc eax; mov [2f], ecx; mov edx, [esi]; 2: nop; nop; nop; nop; hlt
    let code = "40 890d09000100 8b16 90909090 f4";
    let mut guest = Guest::new(code, None);
    // The write changes each nop to inc ebx.
    guest.set(arch::X86_REG_ECX, 0x4343_4343);
    guest.set(arch::X86_REG_ESI, DATA);
    guest.engine.set_access_stops(true);
    let mut accesses = Vec::new();
    let mut exit = guest.engine.start(CODE, None, 0);
    while let EngineExit::Access { address, is_write, .. } = exit {
        accesses.push((address, is_write));
        // The owner reads the counts at each stop.
        get_accesses(&mut guest.engine);
        exit = guest.engine.resume();
    }
    assert_eq!(exit, EngineExit::Halt);
    assert_eq!(accesses, [(CODE + 9, true), (DATA, false)]);
    assert_eq!(guest.get(arch::X86_REG_EBX), 4);
}

#[test]
fn does_not_stop_at_the_second_half_of_an_access_whose_first_half_fails() {
    // movups xmm0, [ebx]; hlt
    let mut guest = Guest::new("0f1003 f4", None);
    guest.set(arch::X86_REG_EBX, DATA - 8);
    guest.engine.set_access_stops(true);
    let (access, address) = (InvalidAccess::Read, DATA - 8);
    let fault = EngineExit::InvalidMemory { access, address, size: 8, value: 0 };
    assert_eq!(guest.engine.start(CODE, None, 0), fault);
}

#[test]
fn gives_the_same_time_stamps_in_each_run() {
    // rdtsc; mov ebx, eax; nop; nop; rdtsc; hlt
    let results = TIERS.map(|tier| {
        let mut guest = Guest::new("0f31 89c3 90 90 0f31 f4", tier);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        (guest.get(arch::X86_REG_EBX), guest.get(arch::X86_REG_EAX))
    });
    let (first, second) = results[0];
    assert_eq!(second - first, 4);
    assert_eq!(results, [results[0]; 3]);
}

/// The expected results come from an Intel processor. Unicorn gives other results.
#[test]
fn computes_what_a_processor_computes() {
    // The 80-bit numbers at the address in EBX, and 0x10 bytes after it.
    type Numbers = [(u64, u16); 2];
    const LOAD: &str = "dbe3 db6b10 db2b";
    const STORE: &str = "db3b dd7b20";
    const PI: (u64, u16) = (0xC90F_DAA2_2168_C235, 0x4000);
    const X: u64 = 0xD49A_784B_CD1B_8AFE;
    // The name, the code between the load and the store, the numbers, the result, and the status word.
    const ONE: (u64, u16) = (1 << 63, 0x3FFF);
    let cases: [(&str, &str, Numbers, (u64, u16), u16); 9] = [
        ("fprem", "d9f8", [(X, 0x4030), PI], (0xB19D_6856_A777_FF00, 0x3FFB), 0x3800),
        ("fprem, not complete", "d9f8", [(X, 0x4080), PI], (0xCBE8_CA4E_5A2C_B2E4, 0x405E), 0x3C00),
        ("fprem1", "d9f5", [(X, 0x4005), PI], (0x8330_003B_31E1_AD28, 0xBFFE), 0x7800),
        ("fdiv, infinity by zero", "d8f1", [(1 << 63, 0x7FFF), (0, 0)], (1 << 63, 0x7FFF), 0x3800),
        ("fadd, denormal numbers", "d8c1", [(3, 0), (1, 0x8000)], (2, 0), 0x3802),
        ("fdiv, not exact", "d8f1", [ONE, (3 << 62, 0x4000)], (0xAAAA_AAAA_AAAA_AAAB, 0x3FFD), 0x3820),
        ("fsqrt of -1", "d9fa", [(1 << 63, 0xBFFF), ONE], (3 << 62, 0xFFFF), 0x3801),
        ("fstp, empty register", "ddd8 ddd8", [ONE, ONE], (3 << 62, 0xFFFF), 0x0841),
        (
            "fscale, precision of 53 bits",
            "66c7430c7f02 d96b0c d9fd",
            [(X, 0x4000), (1 << 63, 0x4000)],
            (X, 0x4002),
            0x3800,
        ),
    ];
    for (name, code, numbers, expected, status) in cases {
        let mut guest = Guest::new(&[LOAD, code, STORE, "f4"].concat(), None);
        guest.set(arch::X86_REG_EBX, DATA);
        for (address, (significand, exponent)) in [DATA, DATA + 0x10].into_iter().zip(numbers) {
            guest.engine.mem_write(address, &significand.to_le_bytes()).unwrap();
            guest.engine.mem_write(address + 8, &exponent.to_le_bytes()).unwrap();
        }
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        let mut read = |address| {
            let mut bytes = [0; 8];
            guest.engine.mem_read_into(address, &mut bytes).unwrap();
            u64::from_le_bytes(bytes)
        };
        let result = (read(DATA), read(DATA + 8) as u16);
        assert_eq!((result, read(DATA + 0x20) as u16), (expected, status), "{name}");
    }

    // mov eax, 0x7fffffff; add eax, 1; fld1; fldz; fcomi st(1); pushf; pop eax; emms; prefetchw eax; hlt
    let mut guest = Guest::new("b8ffffff7f 83c001 d9e8 d9ee dbf1 9c 58 0f77 0f0dc8 f4", None);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    assert_eq!(guest.get(arch::X86_REG_EAX), 3);
    assert_eq!(guest.get(arch::X86_REG_FPSW), 0);
}

/// The expected results come from an Intel processor. The manual leaves many of these flags undefined.
#[test]
fn sets_the_flags_that_a_processor_sets() {
    // The instruction, its code, ECX, and EAX and the flags after it: the flags are clear before, or all are set.
    type Case = (&'static str, &'static str, u64, [(u64, u64); 2]);
    const ALL: u64 = 0x8D5;
    #[rustfmt::skip]
    let cases: [Case; 44] = [
        ("imul ebx, 8 bits", "f6eb", 4, [(0x8765_FE11, 0x805), (0x8765_FE11, 0x805)]),
        ("imul ebx", "f7eb", 4, [(0x6CC6_D011, 0x805), (0x6CC6_D011, 0x805)]),
        ("imul eax, ebx", "0fafc3", 4, [(0x6CC6_D011, 0x805), (0x6CC6_D011, 0x805)]),
        ("imul ax, bx, 0x35", "666bc335", 4, [(0x8765_27E5, 0x801), (0x8765_27E5, 0x801)]),
        ("imul eax, ebx, 0x10000", "69c300000100", 4, [(0xDEF1_0000, 0x885), (0xDEF1_0000, 0x885)]),
        ("mul bl", "f6e3", 4, [(0x8765_1F11, 0x805), (0x8765_1F11, 0x805)]),
        ("mul ebx", "f7e3", 4, [(0x6CC6_D011, 0x805), (0x6CC6_D011, 0x805)]),
        ("div ebx", "31d2 f7f3", 4, [(0x0000_0000, 0x044), (0x0000_0000, 0x044)]),
        ("and eax, ebx", "21d8", 4, [(0x8224_4221, 0x084), (0x8224_4221, 0x084)]),
        ("test eax, ebx", "85d8", 4, [(0x8765_4321, 0x084), (0x8765_4321, 0x084)]),
        ("shl eax, 4", "c1e004", 4, [(0x7654_3210, 0x800), (0x7654_3210, 0x800)]),
        ("shl al, cl", "d2e0", 9, [(0x8765_4300, 0x044), (0x8765_4300, 0x044)]),
        ("shr eax, 4", "c1e804", 4, [(0x0876_5432, 0x800), (0x0876_5432, 0x800)]),
        ("sar eax, 4", "c1f804", 4, [(0xF876_5432, 0x080), (0xF876_5432, 0x080)]),
        ("rol eax, 1 (C1)", "c1c001", 4, [(0x0ECA_8643, 0x801), (0x0ECA_8643, 0x8D5)]),
        ("rol eax, 4", "c1c004", 4, [(0x7654_3218, 0x000), (0x7654_3218, 0x8D4)]),
        ("rol eax, cl", "d3c0", 4, [(0x7654_3218, 0x800), (0x7654_3218, 0x8D4)]),
        ("ror eax, 4", "c1c804", 4, [(0x1876_5432, 0x000), (0x1876_5432, 0x8D4)]),
        ("ror eax, cl", "d3c8", 4, [(0x1876_5432, 0x000), (0x1876_5432, 0x0D4)]),
        ("rcl eax, 4", "c1d004", 4, [(0x7654_3214, 0x800), (0x7654_321C, 0x8D4)]),
        ("rcr eax, 4", "c1d804", 4, [(0x2876_5432, 0x800), (0x3876_5432, 0x0D4)]),
        ("rcr al, 9", "c0d809", 4, [(0x8765_4321, 0x000), (0x8765_4321, 0x8D5)]),
        ("rcl ax, cl", "66d3d0", 18, [(0x8765_8642, 0x800), (0x8765_8643, 0x8D4)]),
        ("shld eax, ebx, 4", "0fa4d804", 4, [(0x7654_3219, 0x800), (0x7654_3219, 0x800)]),
        ("shrd eax, ebx, 4", "0facd804", 4, [(0x1876_5432, 0x000), (0x1876_5432, 0x000)]),
        ("shld ax, bx, 20", "660fa4d814", 4, [(0x8765_EF14, 0x885), (0x8765_EF14, 0x885)]),
        ("shrd ax, bx, cl", "660fadd8", 20, [(0x8765_1DEF, 0x800), (0x8765_1DEF, 0x800)]),
        ("bsf eax, ebx", "0fbcc3", 4, [(0x0000_0000, 0x004), (0x0000_0000, 0x004)]),
        ("bsr eax, ebx", "0fbdc3", 4, [(0x0000_001F, 0x000), (0x0000_001F, 0x000)]),
        ("bsf eax, ecx", "0fbcc1", 0, [(0x8765_4321, 0x044), (0x8765_4321, 0x044)]),
        ("bsr eax, ecx", "0fbdc1", 0, [(0x8765_4321, 0x044), (0x8765_4321, 0x044)]),
        ("tzcnt eax, ebx", "f30fbcc3", 4, [(0x0000_0000, 0x040), (0x0000_0000, 0x040)]),
        ("lzcnt eax, ecx", "f30fbdc1", 0, [(0x0000_0020, 0x001), (0x0000_0020, 0x001)]),
        ("bts eax, 5", "0fbae805", 4, [(0x8765_4321, 0x001), (0x8765_4321, 0x8D5)]),
        ("andn eax, ebx, eax", "c4e260f2c0", 4, [(0x0541_0100, 0x000), (0x0541_0100, 0x000)]),
        ("blsi eax, ebx", "c4e278f3db", 4, [(0x0000_0001, 0x001), (0x0000_0001, 0x001)]),
        ("bextr eax, ebx, eax", "c4e278f7c3", 4, [(0x0000_0000, 0x040), (0x0000_0000, 0x040)]),
        ("daa", "27", 4, [(0x8765_4321, 0x004), (0x8765_4387, 0x095)]),
        ("das", "2f", 4, [(0x8765_4321, 0x004), (0x8765_43BB, 0x095)]),
        ("aaa", "37", 4, [(0x8765_4301, 0x000), (0x8765_4407, 0x011)]),
        ("aas", "3f", 4, [(0x8765_4301, 0x000), (0x8765_420B, 0x011)]),
        ("aam", "d40a", 4, [(0x8765_0303, 0x004), (0x8765_0303, 0x004)]),
        ("aad", "d50a", 4, [(0x8765_00BF, 0x080), (0x8765_00BF, 0x080)]),
        ("bswap ax", "660fc8", 4, [(0x8765_0000, 0x000), (0x8765_0000, 0x8D5)]),
    ];
    for (name, code, count, expected) in cases {
        for tier in TIERS {
            let results = [0, ALL].map(|flags| {
                let mut guest = Guest::new(&format!("{code} f4"), tier);
                guest.set(arch::X86_REG_EAX, 0x8765_4321);
                guest.set(arch::X86_REG_EBX, 0x9ABC_DEF1);
                guest.set(arch::X86_REG_ECX, count);
                guest.set(arch::X86_REG_EFLAGS, flags | 0x202);
                assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
                (guest.get(arch::X86_REG_EAX), guest.get(arch::X86_REG_EFLAGS) & ALL)
            });
            assert!(results == expected, "{name}: got {results:X?}, expected {expected:X?}");
        }
    }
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

/// The expected results come from an Intel processor.
#[test]
fn raises_the_faults_of_a_processor() {
    const PROTECTION: EngineExit = EngineExit::Interrupt(13);
    const UNMAPPED: u64 = 0x5_0000;
    let fault = |access| EngineExit::InvalidMemory { access, address: UNMAPPED, size: 4, value: 0 };
    let too_long = format!("{} 90", "2e".repeat(15));
    // The instruction, its code, the exit, and the offset of the instruction that fails.
    let cases = [
        ("16 bytes", &*too_long, PROTECTION, 0),
        ("add [rsi], eax", "0106", fault(InvalidAccess::Write), 0),
        ("shl dword [rsi], 1", "d126", fault(InvalidAccess::Write), 0),
        ("cmp [rsi], eax", "3906", fault(InvalidAccess::Read), 0),
        ("jmp rcx, not canonical", "ffe1", PROTECTION, 0),
        ("call rcx, not canonical", "ffd1", PROTECTION, 0),
        ("ret, not canonical", "51 c3", PROTECTION, 1),
        ("movaps xmm0, [rbx+8]", "0f284308", PROTECTION, 0),
        ("paddd xmm0, [rbx+8]", "660ffe4308", PROTECTION, 0),
        ("wbinvd", "0f09", EngineExit::PrivilegedInstruction, 0),
        ("cli", "fa", EngineExit::PrivilegedInstruction, 0),
        ("movups xmm0, [rbx+8]; hlt", "0f104308 f4", EngineExit::Halt, 5),
    ];
    for (name, code, expected, offset) in cases {
        for tier in TIERS {
            let mut guest = Guest::new_64bit(code, tier);
            guest.engine.set_user_mode(true);
            guest.set(arch::AMD64_REG_RSI, UNMAPPED);
            guest.set(arch::AMD64_REG_RBX, DATA);
            guest.set(arch::AMD64_REG_RCX, 1 << 63);
            assert_eq!(guest.engine.start(CODE, None, 0), expected, "{name}");
            assert_eq!(guest.engine.pc(), CODE + offset, "{name}");
            let pushed = if name.starts_with("ret") { 8 } else { 0 };
            assert_eq!(guest.get(arch::AMD64_REG_RSP), DATA + 0x1000 - pushed, "{name}");
        }
    }
}

/// The expected results come from an Intel processor.
#[test]
fn ignores_the_operand_size_prefix_of_a_near_branch_in_64_bit_code() {
    for tier in TIERS {
        // call 1f; hlt; 1: inc ebx; jmp 2f; int3; 2: xor eax, eax; je 3f; int3; 3: ret. Each branch has the prefix 0x66.
        let mut guest =
            Guest::new_64bit("66e801000000 f4 ffc3 66e901000000 cc 31c0 660f8401000000 cc 66c3", tier);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        assert_eq!(guest.get(arch::AMD64_REG_RBX), 1);
        assert_eq!(guest.get(arch::AMD64_REG_RSP), DATA + 0x1000);
    }
}

/// The manual of Intel says that the stack segment, not the address size, selects ESP or SP.
#[test]
fn uses_the_whole_stack_pointer_with_an_address_size_prefix() {
    for tier in TIERS {
        // push 0x11223344; call 1f; hlt; 1: pop ecx; push dword [bx]; pop edx; pop ecx; mov esi, esp; leave; hlt
        let code = "676844332211 67e801000000 f4 6759 67ff37 675a 6759 89e6 67c9 f4";
        let mut guest = Guest::new(code, tier);
        guest.set(arch::X86_REG_EBP, DATA + 0x800);
        guest.engine.mem_map(0, 0x1000, PERM_MEM_RW).unwrap();
        guest.engine.mem_write(0x100, &0x5566_7788_u32.to_le_bytes()).unwrap();
        guest.set(arch::X86_REG_EBX, 0x100);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        assert_eq!(guest.get(arch::X86_REG_ECX), 0x1122_3344);
        assert_eq!(guest.get(arch::X86_REG_EDX), 0x5566_7788);
        assert_eq!(guest.get(arch::X86_REG_ESI), DATA + 0x1000);
        assert_eq!(guest.get(arch::X86_REG_ESP), DATA + 0x804);
    }
}

#[test]
fn keeps_the_stack_pointer_if_a_push_fails() {
    // push eax; push 1; push dword [ebx]; call to the next instruction; call; call ebx; push ax
    for code in ["50", "6a01", "ff33", "e800000000", "e810000000", "ffd3", "6650"] {
        for is_64bit in [false, true] {
            for tier in TIERS {
                let mut guest = Guest::with_mode(code, tier, is_64bit);
                guest.set(arch::X86_REG_EBX, DATA);
                guest.set(arch::X86_REG_ESP, DATA);
                let exit = guest.engine.start(CODE, None, 0);
                let is_write = matches!(exit, EngineExit::InvalidMemory { access: InvalidAccess::Write, .. });
                assert!(is_write, "{code}: {exit:?}");
                assert_eq!((guest.engine.pc(), guest.get(arch::X86_REG_ESP)), (CODE, DATA), "{code}");
            }
        }
    }
}

/// The operand of `0F 71 /0` must be a register, so the lifter stops before this instruction.
#[test]
fn stops_at_an_unknown_instruction_after_a_branch_to_it() {
    // call $+5; jz $+2; cmovz eax, ecx
    for code in ["e800000000", "7400", "0f44c1"] {
        let end = CODE + 2 + code.len() as u64 / 2;
        let is_call = code.starts_with("e8");
        for is_64bit in [false, true] {
            for tier in TIERS {
                let mut guest = Guest::with_mode(&format!("9090{code}0f710000"), tier, is_64bit);
                let stack = guest.get(arch::X86_REG_ESP);
                assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::InvalidInstruction, "{code}");
                assert_eq!((guest.engine.pc(), guest.engine.instruction_count()), (end, 4), "{code}");
                if is_call {
                    let pointer = stack - if is_64bit { 8 } else { 4 };
                    let mut address = [0; 4];
                    guest.engine.mem_read_into(pointer, &mut address).unwrap();
                    assert_eq!(guest.get(arch::X86_REG_ESP), pointer);
                    assert_eq!(u32::from_le_bytes(address) as u64, end);
                }
            }
        }
    }
}

/// The manual of Intel says that a 32-bit address in 64-bit code has zeros in the upper half.
#[test]
fn extends_a_32_bit_address_in_64_bit_code_with_zeros() {
    const HIGH: u64 = 0x8765_0000;
    const VALUE: u64 = 0x9000_0001;
    const SIGNED: u64 = 0xFFFF_FFFF_9000_0001;
    // The instruction with the operand [ebx], or [eip+13] in the last case, its code, and RAX after it.
    let cases = [
        ("mov eax, [ebx]", "678b03 f4", VALUE),
        ("movsxd rax, dword [ebx]", "67486303 f4", SIGNED),
        ("add [ebx], ecx; mov eax, edx", "67010b 89d0 f4", 0),
        ("lea rax, [ebx]", "67488d03 f4", HIGH),
        ("push qword [ebx]; pop rax", "67ff33 58 f4", VALUE),
        ("movsxd rax, dword [eip+13]", "674863050d000000 f4 000000000000000000000000 01000090", SIGNED),
    ];
    for (name, code, expected) in cases {
        for tier in TIERS {
            let mut guest = Guest::new_64bit(code, tier);
            guest.engine.mem_map(HIGH, 0x1000, PERM_MEM_RW).unwrap();
            guest.engine.mem_write(HIGH, &VALUE.to_le_bytes()).unwrap();
            guest.set(arch::AMD64_REG_RBX, HIGH);
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt, "{name}");
            assert_eq!(guest.get(arch::AMD64_REG_RAX), expected, "{name}");
        }
    }
}

/// The expected results come from an Intel processor.
#[test]
fn keeps_the_register_that_cmpxchg_does_not_write() {
    const OLD: u64 = 0x1111_1111_2222_2222;
    const NEW: u64 = 0x3333_3333_4444_4444;
    // RAX before, and RAX and RBX after `cmpxchg ebx, ecx`
    let cases = [(OLD, OLD, 0x4444_4444), (0x5555_5555_6666_6666, 0x2222_2222, OLD)];
    for (accumulator, expected_accumulator, expected) in cases {
        let mut guest = Guest::new_64bit("0fb1cb f4", None);
        guest.set(arch::AMD64_REG_RAX, accumulator);
        guest.set(arch::AMD64_REG_RBX, OLD);
        guest.set(arch::AMD64_REG_RCX, NEW);
        assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
        let result = (guest.get(arch::AMD64_REG_RAX), guest.get(arch::AMD64_REG_RBX));
        assert_eq!(result, (expected_accumulator, expected));
    }
}

#[test]
fn runs_far_transfers_and_stack_segment_loads_in_user_mode() {
    // A code segment and a data segment of privilege level 3, with the selectors 0x0B and 0x13
    let descriptors = [0, 0x00CF_FB00_0000_FFFF_u64, 0x00CF_F300_0000_FFFF];
    // push cs; push 1f; retf; int3; 1: mov eax, ss; mov ss, eax; inc ebx; nop; hlt
    let mut guest = Guest::new("0e 6809000100 cb cccc 8cd0 8ed0 43 90 f4", None);
    guest.engine.mem_write(DATA, &descriptors.map(u64::to_le_bytes).concat()).unwrap();
    guest.engine.set_gdtr(DATA, 23);
    guest.set(arch::X86_REG_CS, 0x0B);
    guest.set(arch::X86_REG_SS, 0x13);
    assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
    assert_eq!(guest.get(arch::X86_REG_EBX), 1);

    // The single step exception comes after the instruction that follows the load of SS.
    guest.set(arch::X86_REG_EFLAGS, 0x302);
    assert_eq!(guest.engine.start(CODE + 11, None, 0), EngineExit::Interrupt(1));
    assert_eq!(guest.engine.pc(), CODE + 14);
}

#[test]
fn shows_a_write_through_a_view_in_the_other_view_at_once() {
    const VIEW: u64 = 0x50000;
    for tier in TIERS {
        // mov [VIEW + 6], ecx; nop; nop; nop; nop; mov eax, [VIEW + 6]; hlt
        let mut guest = Guest::new("890d06000500 90909090 a106000500 f4", tier);
        guest.engine.mem_map(VIEW, 0x2000, PERM_MEM_RW).unwrap();
        guest.engine.share_pages(VIEW, CODE, 0x2000).unwrap();
        // The write changes each nop to inc ebx, and the next one changes them back.
        for (code, count) in [(0x4343_4343, 4), (0x9090_9090, 0)] {
            guest.set(arch::X86_REG_EBX, 0);
            guest.set(arch::X86_REG_ECX, code);
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
            assert_eq!((guest.get(arch::X86_REG_EBX), guest.get(arch::X86_REG_EAX)), (count, code));
        }

        let read = |engine: &mut EmuEngine, address: u64| {
            let mut data = [0; 2];
            engine.mem_read_into(address, &mut data).unwrap();
            data
        };
        guest.engine.mem_write(CODE + 0xFFF, &[1, 2]).unwrap();
        assert_eq!(read(&mut guest.engine, VIEW + 0xFFF), [1, 2]);

        // Each view has its own protection.
        guest.engine.mem_protect(VIEW, 0x1000, PERM_MEM_READ).unwrap();
        let (access, address) = (InvalidAccess::PermWrite, VIEW + 6);
        let fault = EngineExit::InvalidMemory { access, address, size: 4, value: 0x9090_9090 };
        assert_eq!(guest.engine.start(CODE, None, 0), fault);

        guest.engine.mem_unmap(CODE, 0x2000).unwrap();
        assert_eq!(read(&mut guest.engine, VIEW + 0xFFF), [1, 2]);
        assert_eq!(read(&mut guest.engine, VIEW), [0x89, 0x0D]);
    }
}

#[test]
fn gives_the_pages_that_changed_since_the_last_call() {
    const VIEW: u64 = 0x50000;
    for tier in TIERS {
        // mov [esi], ecx; hlt
        let mut guest = Guest::new("890e f4", tier);
        guest.engine.take_changed_pages();
        let run = |guest: &mut Guest, address: u64| {
            guest.set(arch::X86_REG_ESI, address);
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt);
            guest.engine.take_changed_pages()
        };
        assert_eq!(run(&mut guest, DATA + 4), [DATA]);
        assert_eq!(run(&mut guest, DATA + 4), [DATA]);
        assert_eq!(run(&mut guest, DATA + 0xFFE), [DATA, DATA + 0x1000]);
        assert!(guest.engine.take_changed_pages().is_empty());

        // The owner writes data, and a page of zeros over data.
        guest.engine.mem_write(DATA + 0x1010, &[1]).unwrap();
        assert_eq!(guest.engine.take_changed_pages(), [DATA + 0x1000]);
        guest.engine.mem_write(DATA, &[0; 0x1000]).unwrap();
        assert_eq!(guest.engine.take_changed_pages(), [DATA]);

        // Each view of a shared page can change through the other view.
        guest.engine.mem_map(VIEW, 0x1000, PERM_MEM_RW).unwrap();
        guest.engine.share_pages(VIEW, DATA, 0x1000).unwrap();
        assert_eq!(run(&mut guest, VIEW), [DATA, VIEW]);
        guest.engine.mem_write(DATA, &[2]).unwrap();
        guest.engine.mem_unmap(DATA, 0x1000).unwrap();
        assert!(guest.engine.take_changed_pages().contains(&VIEW));
        assert!(guest.engine.take_changed_pages().is_empty());
    }
}

#[test]
fn a_change_of_an_unused_page_does_not_change_other_pages() {
    const PAGES: [u64; 4] = [0x50000, 0x51000, 0x60000, 0x61000];
    let read = |engine: &mut EmuEngine, address: u64| {
        let mut data = [0; 4];
        engine.mem_read_into(address, &mut data).unwrap();
        data
    };
    for tier in TIERS {
        for perms in [PERM_MEM_READ, PERM_MEM_RW] {
            // mov eax, [ecx]; mov [esi], eax; hlt
            let mut guest = Guest::new("8b01 8906 f4", tier);
            for page in PAGES {
                guest.engine.mem_map(page, 0x1000, perms).unwrap();
                assert_eq!(read(&mut guest.engine, page), [0; 4]);
            }
            guest.engine.mem_write(PAGES[0], b"AAAA").unwrap();
            assert_eq!(PAGES.map(|page| read(&mut guest.engine, page)), [*b"AAAA", [0; 4], [0; 4], [0; 4]]);

            guest.engine.mem_protect(PAGES[1], 0x1000, PERM_MEM_NONE).unwrap();
            guest.set(arch::X86_REG_ECX, PAGES[2]);
            guest.set(arch::X86_REG_ESI, DATA);
            assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt, "{tier:?} {perms}");
            if perms == PERM_MEM_RW {
                guest.set(arch::X86_REG_ESI, PAGES[3]);
                assert_eq!(guest.engine.start(CODE, None, 0), EngineExit::Halt, "{tier:?} {perms}");
            }
        }
    }
}
