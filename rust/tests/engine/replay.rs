//! Run the cases of `generate.py` in each mode of the engine, and compare the results with those of Unicorn.
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    sync::atomic::{AtomicUsize, Ordering},
};

use serde::Deserialize;
use serde_json::{Value, json};
use speakeasy::{
    common::{InvalidAccess, PERM_MEM_RWX},
    engines::{
        decode::{Decoded, OpcodeMap, decode},
        icicle_eng::{EmuEngine, EngineExit},
        vector::needs_alignment,
    },
    winenv::arch,
};

const CODE: u64 = 0x10000;
const DATA: u64 = 0x30000;
const DATA_SIZE: u64 = 0x4000;
const TEB: u64 = 0x40000;
const GDT: u64 = 0x50000;
const INPUT: u32 = 0x1234_5678;
/// The limit for a case with one instruction, if an event or a `hlt` stops it.
const COMPILED_LIMIT: u64 = 10_000;

#[derive(Deserialize)]
struct Header {
    memory: String,
    selectors: HashMap<u32, HashMap<String, u64>>,
}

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
    events: Vec<Value>,
    accesses: Vec<(u64, u8)>,
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// A difference of one part of the result.
struct Problem {
    part: String,
    expected: String,
    actual: String,
}

/// The `nop` instructions after the code of a case.
const PADDING: [u8; 16] = [0x90; 16];

/// The exception flags, the error summary, the busy flag and C1 of the x87 status word.
pub const STATUS_FLAGS: u64 = 0x82FF;

/// Whether two 80-bit numbers are denormal, or nearly.
fn are_smallest(a: &str, b: &str) -> bool {
    [a, b].iter().all(|text| u128::from_str_radix(text, 16).unwrap_or(0) >> 64 & 0x7FFF <= 2)
}

/// Get the reason why the engine gives another result than Unicorn.
fn explain(case: &Case, code: &Decoded, problem: &Problem, problems: &[Problem]) -> Option<&'static str> {
    const ALIGNMENT: &str = "Unicorn does not check the alignment of a memory operand";
    const READ_FIRST: &str = "Unicorn reports the read of an instruction that changes a memory operand, and a processor \
                              reports a write";
    const LEVEL: &str =
        "Unicorn runs the guest at privilege level 0, and the engine at the level of the code selector";
    const STACK: &str = "Unicorn does not detect an overflow or an underflow of the x87 stack";
    const EXCEPTIONS: &str = "Unicorn does not set all exception flags and C1 of the x87 status word";
    const CANONICAL: &str =
        "Unicorn goes to an address that is not canonical, and on a processor the branch fails";
    const FAR: &str = "Unicorn uses 16 bits of the stack pointer for a far return in 64-bit code without \
                       a REX.W prefix";
    const DATA_SEGMENT: &str = "Unicorn does not know the descriptor of a data segment that the host sets in 64-bit \
                                code, and clears the segment on a return to another privilege level";
    const RET: &str =
        "Unicorn extends the sign of the number of bytes that `ret` releases, and Intel does not";
    const TIME: &str = "the time stamp counter runs";
    const HYPERVISOR: &str = "the engine does not tell the guest that there is a hypervisor";
    const TRANSACTION: &str = "Unicorn runs the TSX instructions as `mov`, and Intel gives #UD without TSX";
    const INVALID: &str = "Unicorn loads the operand of an invalid instruction before it gives #UD";
    const LOCKED_NEG: &str =
        "Unicorn reads the operand of `lock neg` twice, and computes the sign from the old value";
    const FISTTP: &str =
        "Unicorn gives the largest integer for a value that is too large, and Intel gives 0x80000000";
    const FPREM: &str =
        "Unicorn computes a remainder with 64-bit numbers, and the result of a processor is exact";
    const HALF: &str = "Unicorn reads 16 bytes for an operand of 4 or 8 bytes";
    const LOW_HALF: &str = "Unicorn reads 8 bytes for the MMX forms of `punpckl`, and Intel reads 4";
    const SCALE: &str =
        "Unicorn rounds the result of `fscale` to the precision of the control word, and Intel does not";
    const BCD: &str =
        "Unicorn stores digits of a value that `fbstp` cannot convert, and Intel gives a fixed value";
    const MMX: &str =
        "Unicorn resets the top of the stack before an MMX instruction fails, and Intel changes nothing";

    const FLAGS: &str =
        "Unicorn does not always report the carry, adjust and overflow flags correctly in a run with a count";
    const LOWEST_BIT: &str = "Unicorn inverts the carry flag of `blsi`";
    const HIGH_BITS: &str =
        "Unicorn clears the highest bit for `bzhi` if the index is not smaller than the size";
    const DEPOSIT: &str =
        "Unicorn does not clear the upper half of the result of `pdep` with a size of 4 bytes";
    const DENORMAL: &str = "Unicorn gives wrong sums of the smallest 80-bit numbers";
    const FLOAT_STATE: &str = "Unicorn does not stop the instructions that store an 80-bit value or the x87 state at a failed \
                               access, and changes the registers";

    const LOCK: &str = "Unicorn ignores a LOCK prefix before some instructions, and Intel gives #UD";
    const SHORT_BRANCH: &str = "Unicorn uses 16 bits of the target of a near branch with an operand size prefix in 64-bit code, and Intel \
         ignores the prefix";
    const OVERRIDE: &str = "Unicorn uses the last segment override in 64-bit code, and Intel ignores those for CS, \
                            DS, ES and SS";
    const HIGH_BYTE: &str = "Unicorn uses SPL in place of AH for `lahf` and `sahf` with a REX prefix";
    const ENVIRONMENT: &str = "Unicorn uses an x87 environment of 56 bytes with a REX.W prefix";
    const ORDERED: &str = "Unicorn does not find a part of a string at the end of a vector";
    const SSE4A: &str = "Unicorn runs the SSE4a instructions, which Intel processors do not have";
    const SSSE3: &str = "Unicorn does not change to the MMX state for the SSSE3 instructions";
    const HORIZONTAL: &str = "Unicorn computes the horizontal operations from a changed operand if both operands are the same register";
    const MASKED_STORE: &str = "Unicorn continues a masked store after a byte that it cannot write";
    const OWN_CODE: &str = "a masked store that changes its own code starts again after a stop";
    const MASKS: &str = "Unicorn runs an AVX-512 mask instruction as the instruction that has the opcode without a VEX prefix";
    const UPPER: &str = "Unicorn runs `vzeroupper` and `vzeroall` as `emms`";
    const NO_PREFIX: &str = "Unicorn ignores an operand size prefix before `movhlps`, `movlhps` and `movnti`, and Intel gives #UD";
    const SWAPPED: &str =
        "Unicorn reports the value of a failed store before it changes the order of the bytes";
    const RANDOM: &str = "the value is random";
    const ADDRESS: &str = "Unicorn reports 52 bits of an address";
    const EXPONENT: &str =
        "Unicorn does not set the sign and the exponent of a register that an MMX instruction writes";
    const RESERVED: &str = "Unicorn loads the reserved bits of the x87 control word";
    const ENVIRONMENT_HALVES: &str =
        "Unicorn clears the reserved halves of the x87 environment, and Intel sets them";
    const MMX_MEMORY: &str =
        "Unicorn changes to the MMX state for `cvtpi2ps` and `cvtpi2pd` with a memory operand";
    const PREDICATE: &str = "Unicorn gives #UD for the reserved bits of a predicate, and Intel ignores them";
    const NO_FETCH: &str = "the count ends before the processor fetches the next instruction";
    const INT1: &str = "Unicorn does not know `int1`, and Intel gives the debug exception";
    const STRING_INPUT: &str = "Unicorn reports the access of a string input twice";
    const BCD_ORDER: &str = "Unicorn accesses each byte of a decimal number";
    const SQUARE_ROOT: &str = "Unicorn sets C2 for the root of a negative number";
    const EXTRACT: &str = "Unicorn takes the parts of infinities and NaNs like those of a number";
    const LOGARITHM: &str =
        "the last bits differ, or the operand has no logarithm and Unicorn changes nothing";
    const X87_COMPARE: &str =
        "Unicorn does not clear the overflow, sign and adjust flags in an x87 comparison";
    const SHIFT: &str =
        "the overflow flag of a shift comes from the first step by one bit, and Unicorn uses the last one";
    const EMMS: &str = "Unicorn does not reset the top of the stack for `emms`";

    let name = case
        .text
        .split(' ')
        .find(|word| !matches!(*word, "bnd" | "lock" | "repz" | "rep" | "repe" | "repne" | "notrack"))?;
    let part = problem.part.as_str();
    let number = |text: &str| u64::from_str_radix(text, 16).unwrap_or(0);
    let difference = number(&problem.expected) ^ number(&problem.actual);
    let last_event = |kind: &str| case.result.events.last().is_some_and(|event| event[0] == kind);
    let events = problems.iter().find(|problem| problem.part == "events");
    let events =
        events.map_or_else(|| json!(case.result.events).to_string(), |problem| problem.actual.clone());
    let is_protection_fault = events.ends_with(r#"["interrupt",13]]"#);
    let is_stack_fault =
        problems.iter().any(|problem| problem.part == "FPSW" && number(&problem.actual) & 0x41 == 0x41);
    let prefixes = unhex(&case.code);
    let has_operand_prefix = prefixes.iter().take(code.prefix_count).any(|byte| *byte == 0x66);
    let is_x87_number = part.strip_prefix("FP").is_some_and(|index| index.parse::<u8>().is_ok());
    match name.strip_prefix('v').filter(|_| code.vex.is_some()).unwrap_or(name) {
        _ if code.has_lock
            && code.map == OpcodeMap::OneByte
            && matches!(code.opcode, 0x70..=0x7F | 0xD8..=0xDF) =>
        {
            Some(LOCK)
        }
        _ if code.is_64bit && has_operand_prefix && is_near_branch(code) => Some(SHORT_BRANCH),
        _ if is_protection_fault && needs_alignment(code) => Some(ALIGNMENT),
        "lds" | "lss" if is_protection_fault || last_event("interrupt") => Some(LEVEL),
        _ if is_protection_fault && last_event("memory") && is_near_branch(code) => Some(CANONICAL),
        _ if part == "events"
            && code.is_read_modify_write()
            && problem.actual.replace("write", "read") == problem.expected =>
        {
            Some(READ_FIRST)
        }
        _ if is_stack_fault && (is_x87_number || matches!(part, "FPSW" | "FPTAG")) => Some(STACK),
        _ if part == "memory" && case.count > 1 && has_default_values(&problem.actual) => Some(STACK),
        _ if part == "FPSW" && difference & !STATUS_FLAGS == 0 => Some(EXCEPTIONS),
        _ if has_mmx_exponent(problem) => Some(EXPONENT),
        _ if part == "FPTAG" && problems.iter().any(has_mmx_exponent) && has_special_tags(problem) => {
            Some(EXPONENT)
        }
        _ if part == "FPCW" && number(&problem.actual) == clear_reserved_bits(number(&problem.expected)) => {
            Some(RESERVED)
        }
        _ if part == "memory" && case.count > 1 && is_stored_control_word(problem) => Some(RESERVED),
        "fnsave" | "fnstenv" if part == "memory" && has_reserved_halves(problem) => Some(ENVIRONMENT_HALVES),
        "cvtpi2ps" | "cvtpi2pd" if matches!(part, "FPSW" | "FPTAG") && code.is_memory() => Some(MMX_MEMORY),
        _ if code.map == OpcodeMap::TwoByte && code.opcode == 0xC2 && last_event("invalid") => {
            Some(PREDICATE)
        }
        _ if part == "events" && is_fetch_after_the_end(case, &problem.actual) => Some(NO_FETCH),
        _ if part == "events" && has_short_address(&case.result.events, &problem.actual) => Some(ADDRESS),
        "int1" => Some(INT1),
        "insb" | "insw" | "insd" if part == "accesses" => Some(STRING_INPUT),
        "fbld" | "fbstp" if matches!(part, "accesses" | "events") => Some(BCD_ORDER),
        "emms" if part == "FPSW" => Some(EMMS),
        "fcomi" | "fcompi" | "fucomi" | "fucompi" if part == "EFLAGS" && difference & !0x890 == 0 => {
            Some(X87_COMPARE)
        }
        "fsqrt" if part == "FPSW" && difference & !STATUS_FLAGS == 0x400 => Some(SQUARE_ROOT),
        "fxtract" if part.starts_with("FP") => Some(EXTRACT),
        "fyl2x" | "fyl2xp1" | "f2xm1" if part.starts_with("FP") => Some(LOGARITHM),
        "sal" | "shl" | "shr"
            if part == "EFLAGS" && difference == 0x800 && !matches!(code.opcode, 0xD0 | 0xD1) =>
        {
            Some(SHIFT)
        }
        "retf" | "iret" | "iretd" if case.bits == 64 && code.operand_size < 8 => Some(FAR),
        "retfq" | "iretq" if matches!(part, "DS" | "ES") && problem.expected == "0" => Some(DATA_SEGMENT),
        "retf" | "retfq" if code.immediate < 0 && matches!(part, "ESP" | "RSP" | "accesses" | "events") => {
            Some(RET)
        }
        "ret" if matches!(part, "ESP" | "RSP") && code.immediate < 0 => {
            (number(&problem.actual).wrapping_sub(number(&problem.expected)) == 0x1_0000).then_some(RET)
        }
        "rdtsc" | "rdtscp" if matches!(part, "EAX" | "EDX" | "RAX" | "RDX") => Some(TIME),
        "cpuid" if matches!(part, "ECX" | "RCX") && difference == 1 << 31 => Some(HYPERVISOR),
        _ if code.vex.is_some() && name.starts_with('k') => Some(MASKS),
        "zeroupper" | "zeroall" => Some(UPPER),
        "xbegin" | "xabort" => Some(TRANSACTION),
        "vmwrite" if code.has_operand_prefix => Some(SSE4A),
        "movhlps" | "movlhps" | "movnti" if code.has_operand_prefix => Some(NO_PREFIX),
        _ if part == "accesses" && last_event("invalid") && case.count == 1 && problem.actual == "[]" => {
            Some(INVALID)
        }
        _ if part == "events" && code.is_memory() && problem.actual == r#"[["invalid"]]"# => {
            (last_event("memory") && case.result.events[0][1] == "read").then_some(INVALID)
        }
        "neg" if code.has_lock && matches!(part, "accesses" | "EFLAGS") => Some(LOCKED_NEG),
        "blsi" if part == "EFLAGS" && difference == 1 => Some(LOWEST_BIT),
        "bzhi" if difference & !0x8000_0000_8000_00C4 == 0 => Some(HIGH_BITS),
        "pdep" if part.starts_with('R') && difference & 0xFFFF_FFFF == 0 => Some(DEPOSIT),
        "fscale" if part.starts_with("FP") => Some(SCALE),
        "fbstp" if part == "memory" => Some(BCD),
        "fisttp" if matches!(part, "memory" | "events") => Some(FISTTP),
        "fprem" | "fprem1" if part.starts_with("FP") => Some(FPREM),
        "cvtps2pd" | "cvtps2pi" | "cvttps2pi" | "cvtdq2pd" | "roundss" | "roundsd"
            if code.is_memory() && (part == "accesses" || part == "events" && last_event("memory")) =>
        {
            Some(HALF)
        }
        _ if code.map == OpcodeMap::TwoByte && matches!(code.opcode, 0x60..=0x62) && part == "events" => {
            Some(LOW_HALF)
        }
        _ if code.map == OpcodeMap::TwoByte && code.opcode == 0x0F && matches!(part, "FPSW" | "FPTAG") => {
            Some(MMX)
        }
        _ if code.is_64bit && has_ignored_override(case, code) => Some(OVERRIDE),
        "lahf" | "sahf" if code.rex != 0 => Some(HIGH_BYTE),
        _ if code.map == OpcodeMap::Map38
            && matches!(code.opcode, 0x01..=0x03 | 0x05..=0x07)
            && !code.is_memory()
            && code.reg_index() == code.rm()
            && (part.starts_with("XMM") || part == format!("FP{}", code.reg())) =>
        {
            Some(HORIZONTAL)
        }
        "pcmpestri" | "pcmpestrm" | "pcmpistri" | "pcmpistrm" if code.immediate >> 2 & 3 == 3 => {
            Some(ORDERED)
        }
        "extrq" | "insertq" => Some(SSE4A),
        "movbe" if part == "events" && is_swapped(&case.result.events, &problem.actual) => Some(SWAPPED),
        "maskmovq" | "maskmovdqu" if last_event("memory") => Some(MASKED_STORE),
        "maskmovq" | "maskmovdqu"
            if case.result.accesses.iter().any(|(a, _)| (CODE..CODE + 0x1000).contains(a)) =>
        {
            Some(OWN_CODE)
        }
        _ if matches!(part, "FPSW" | "FPTAG") && matches!(code.map, OpcodeMap::Map38 | OpcodeMap::Map3A) => {
            Some(SSSE3)
        }
        "rdrand" | "rdseed" if part.starts_with(['E', 'R']) && part != "EFLAGS" => Some(RANDOM),
        _ if code.rex & 8 != 0
            && code.map == OpcodeMap::OneByte
            && matches!(code.opcode, 0xD9 | 0xDD)
            && matches!(code.reg(), 4 | 6) =>
        {
            Some(ENVIRONMENT)
        }
        _ if matches!(part, "FPSW" | "FPTAG") && last_event("memory") && code.map != OpcodeMap::OneByte => {
            Some(MMX)
        }
        _ if is_x87_number && are_smallest(&problem.expected, &problem.actual) => Some(DENORMAL),
        _ if part == "EFLAGS" && case.count > 1 && difference & !0x811 == 0 => Some(FLAGS),
        _ if part == "memory"
            && case.count > 1
            && case.text.contains("pushf")
            && has_other_flags(problem) =>
        {
            Some(FLAGS)
        }
        _ if last_event("memory") && is_float_store(code) => Some(FLOAT_STATE),
        _ => None,
    }
}

/// Whether the only difference of an x87 register is that all bits of the exponent are set, and perhaps the sign.
fn has_mmx_exponent(problem: &Problem) -> bool {
    const LOW: u128 = u64::MAX as u128;
    let number = |text: &str| u128::from_str_radix(text, 16).unwrap_or(0);
    problem.part.strip_prefix("FP").is_some_and(|index| index.parse::<u8>().is_ok())
        && number(&problem.actual) & !(1 << 79) == number(&problem.expected) & LOW | 0x7FFF << 64
}

/// Whether the engine gives the tag of a NaN to each register whose tag differs.
fn has_special_tags(problem: &Problem) -> bool {
    let number = |text: &str| u16::from_str_radix(text, 16).unwrap_or(0);
    let (expected, actual) = (number(&problem.expected), number(&problem.actual));
    (0..8).map(|i| (expected >> (2 * i) & 3, actual >> (2 * i) & 3)).all(|(a, b)| a == b || b == 2)
}

/// Whether the last event is the fetch of an instruction that the count does not have.
fn is_fetch_after_the_end(case: &Case, actual: &str) -> bool {
    let Some((last, first)) = case.result.events.split_last() else { return false };
    last[0] == "memory"
        && last[1] == "exec"
        && serde_json::to_string(first).is_ok_and(|first| first == actual)
}

/// Whether the only difference is that the expected addresses have 52 bits.
fn has_short_address(expected: &[Value], actual: &str) -> bool {
    let mut actual: Vec<Value> = serde_json::from_str(actual).unwrap();
    for event in actual.iter_mut().filter(|event| event[0] == "memory") {
        event[2] = json!(event[2].as_u64().unwrap() & ((1 << 52) - 1));
    }
    expected == actual
}

/// Whether the only difference is the order of the bytes of the value of a failed store.
fn is_swapped(expected: &[Value], actual: &str) -> bool {
    let actual: Vec<Value> = serde_json::from_str(actual).unwrap();
    let ([expected], [actual]) = (expected, actual.as_slice()) else { return false };
    let get =
        |event: &Value| Some((event[1].clone(), event[2].clone(), event[3].as_u64()?, event[4].as_u64()?));
    let (Some(expected), Some(actual)) = (get(expected), get(actual)) else { return false };
    let (size, value) = (expected.2, expected.3);
    (1..=8).contains(&size)
        && value.swap_bytes() >> (64 - 8 * size) == actual.3
        && (expected.0, expected.1, size) == (actual.0, actual.1, actual.2)
}

/// Whether the bytes in memory can be from the default NaN or from the integer for a value without a result.
fn has_default_values(actual: &str) -> bool {
    let bytes = actual.trim_matches(['[', ']', '(', ')']).split("), (");
    bytes.into_iter().all(|byte| matches!(byte.split(", ").nth(1), Some("0" | "80" | "c0" | "ff")))
}

/// Whether the bytes in memory differ only in halves that are zero in Unicorn and 0xFFFF in the engine.
fn has_reserved_halves(problem: &Problem) -> bool {
    problem.expected.replace(", 0)", ", ff)") == problem.actual
        && problem.expected.matches(", 0)").count() == 8
}

/// Get the values of the bytes in memory from the text of a difference.
fn get_bytes(text: &str) -> Vec<u8> {
    let values =
        text.split([',', ' ', '(', ')', '[', ']']).filter(|word| !word.is_empty()).skip(1).step_by(2);
    values.map(|value| u8::from_str_radix(value, 16).unwrap()).collect()
}

/// Get the value of the x87 control word after a load.
fn clear_reserved_bits(control: u64) -> u64 {
    control & 0x1F3F | 0x40
}

/// Whether the two bytes that differ are an x87 control word without its reserved bits.
fn is_stored_control_word(problem: &Problem) -> bool {
    let get_word = |text: &str| Some(u16::from_le_bytes(get_bytes(text).try_into().ok()?) as u64);
    get_word(&problem.expected).map(clear_reserved_bits) == get_word(&problem.actual)
        && get_word(&problem.actual).is_some()
}

/// Whether the bytes in memory differ only in the carry, adjust and overflow flags of a stored EFLAGS.
fn has_other_flags(problem: &Problem) -> bool {
    let bytes = get_bytes(&problem.expected).into_iter().zip(get_bytes(&problem.actual));
    let mut differences = bytes.map(|(expected, actual)| expected ^ actual);
    differences.all(|difference| difference == 0x08 || difference & !0x11 == 0)
}

fn is_near_branch(code: &Decoded) -> bool {
    match (code.map, code.opcode) {
        (OpcodeMap::OneByte, 0x70..=0x7F | 0xC2 | 0xC3 | 0xE0..=0xE3 | 0xE8 | 0xE9 | 0xEB) => true,
        (OpcodeMap::OneByte, 0xFF) => matches!(code.reg(), 2 | 4),
        (OpcodeMap::TwoByte, 0x80..=0x8F) => true,
        _ => false,
    }
}

/// Whether an override for FS or GS has another segment override after it.
fn has_ignored_override(case: &Case, code: &Decoded) -> bool {
    let bytes = unhex(&case.code);
    let prefixes = &bytes[..code.prefix_count.min(bytes.len())];
    let is_after = |at: usize| prefixes[at..].iter().any(|byte| matches!(byte, 0x26 | 0x2E | 0x36 | 0x3E));
    case.count == 1 && prefixes.iter().position(|byte| matches!(byte, 0x64 | 0x65)).is_some_and(is_after)
}

/// Whether Unicorn runs the instruction in a function that does not stop at a failed store.
fn is_float_store(code: &Decoded) -> bool {
    code.is_memory()
        && match (code.map, code.opcode) {
            (OpcodeMap::OneByte, 0xDB) => code.reg() == 7,
            (OpcodeMap::OneByte, 0xDF) => code.reg() == 6,
            (OpcodeMap::OneByte, 0xD9 | 0xDD) => matches!(code.reg(), 4 | 6),
            (OpcodeMap::TwoByte, 0xAE) => code.reg() < 2,
            _ => false,
        }
}

fn get_register(name: &str) -> Option<arch::Register> {
    Some(match name {
        "EFLAGS" => arch::X86_REG_EFLAGS,
        "FPSW" => arch::X86_REG_FPSW,
        "FPTAG" => arch::X86_REG_FPTAG,
        "FPCW" => arch::X86_REG_FPCW,
        "EIP" => arch::X86_REG_EIP,
        "RIP" => arch::AMD64_REG_RIP,
        "ES" => arch::X86_REG_ES,
        "CS" => arch::X86_REG_CS,
        "SS" => arch::X86_REG_SS,
        "DS" => arch::X86_REG_DS,
        "FS" => arch::X86_REG_FS,
        "GS" => arch::X86_REG_GS,
        _ => arch::X86_REG_FP0 + name.strip_prefix("FP")?.parse::<arch::Register>().ok()?,
    })
}

pub fn read(engine: &EmuEngine, name: &str) -> u128 {
    match get_register(name) {
        Some(register) => engine.reg_read_wide(register).unwrap(),
        None => engine.read_named(name).unwrap(),
    }
}

pub fn write(engine: &mut EmuEngine, name: &str, value: u128) {
    match get_register(name) {
        Some(register) => engine.reg_write_wide(register, value).unwrap(),
        None => engine.write_named(name, value).unwrap(),
    }
}

pub fn describe(exit: EngineExit) -> Value {
    match exit {
        EngineExit::Interrupt(number) => json!(["interrupt", number]),
        EngineExit::InvalidInstruction => json!(["invalid"]),
        EngineExit::InvalidMemory { access, address, size, value } => {
            let name = match access {
                InvalidAccess::Read => "read",
                InvalidAccess::Write => "write",
                InvalidAccess::Exec => "exec",
                InvalidAccess::PermRead => "read_prot",
                InvalidAccess::PermWrite => "write_prot",
                InvalidAccess::PermExec => "exec_prot",
            };
            json!(["memory", name, address, size, value])
        }
        EngineExit::Syscall => json!(["syscall"]),
        EngineExit::Sysenter => json!(["sysenter"]),
        other => json!([format!("{other:?}")]),
    }
}

/// Run a case to its end, and get the events and the reported accesses.
fn run(engine: &mut EmuEngine, count: u64) -> (Vec<Value>, Vec<(u64, u8)>) {
    let mut events = Vec::new();
    let mut accesses = Vec::new();
    let mut exit = engine.start(CODE, None, count);
    loop {
        match exit {
            EngineExit::Count | EngineExit::Halt => return (events, accesses),
            EngineExit::Access { is_write, address, .. } => accesses.push((address, is_write as u8)),
            EngineExit::In { port, size } => {
                events.push(json!(["in", port, size]));
                engine.finish_in(INPUT, size);
            }
            EngineExit::Out { port, size, value } => {
                events.push(json!(["out", port, size, value]));
                engine.finish_out(size);
            }
            exit => {
                events.push(describe(exit));
                if let EngineExit::Syscall | EngineExit::Sysenter = exit {
                    engine.skip_instruction();
                }
                return (events, accesses);
            }
        }
        exit = engine.resume();
    }
}

/// How the engine runs a case.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Mode {
    Interpreter,
    Jit,
    /// The interpreter, with a stop before each memory access.
    AccessStops,
}

/// The reads and the writes of a page.
type AccessCounts = BTreeMap<u64, (u64, u64)>;

struct Machine<'a> {
    mode: Mode,
    engine: EmuEngine,
    memory: &'a [u8],
    descriptors: Vec<u8>,
    selectors: &'a HashMap<String, u64>,
}

impl<'a> Machine<'a> {
    fn new(bits: u32, mode: Mode, header: &'a Header, memory: &'a [u8]) -> Self {
        let mut engine = EmuEngine::new(bits == 64).unwrap();
        engine.set_jit_threshold((mode == Mode::Jit).then_some(0));
        engine.set_access_stops(mode == Mode::AccessStops);
        for (base, size) in [(CODE, 0x1000), (DATA, DATA_SIZE), (TEB, 0x1000), (GDT, 0x1000)] {
            engine.mem_map(base, size, PERM_MEM_RWX).unwrap();
        }
        let is_32bit = bits == 32;
        let (data, code, teb) = if is_32bit { (4, 3, 7) } else { (16, 17, 15) };
        let mut descriptors = [0_u64; 31];
        for (index, base, access) in [(data, 0, 0xF6), (code, 0, 0xFE), (18, 0, 0x96), (teb, TEB, 0xF6)] {
            let descriptor: u64 =
                0xF000 | (base & 0xFF_FFFF) << 16 | access << 40 | 0xFF << 48 | 4 << 52 | base >> 24 << 56;
            descriptors[index] = descriptor;
        }
        descriptors[19] = 0x00CF_9300_0000_FFFF;
        engine.set_gdtr(GDT, 31 * 8 - 1);
        let descriptors = descriptors.iter().flat_map(|descriptor| descriptor.to_le_bytes()).collect();
        Self { mode, engine, memory, descriptors, selectors: &header.selectors[&bits] }
    }

    /// Run a case. Return the differences, and the counts of the memory accesses.
    fn check(&mut self, case: &Case) -> (Vec<Problem>, AccessCounts) {
        let is_jit = self.mode == Mode::Jit;
        let engine = &mut self.engine;
        let mut code = unhex(&case.code);
        // Compiled code cannot stop after one instruction, so a `hlt` stops it.
        let end = CODE + code.len() as u64;
        let pc = case.result.registers.get("EIP").or(case.result.registers.get("RIP")).copied();
        let has_halt = is_jit
            && case.count == 1
            && case.result.events.is_empty()
            && pc == Some(end)
            && code.last() != Some(&0xF4);
        let is_port_event = |event: &Value| event[0] == "in" || event[0] == "out";
        let is_stopped =
            is_jit && case.count == 1 && case.result.events.last().is_some_and(|event| !is_port_event(event));
        let extra = has_halt as u64;
        if has_halt {
            code.push(0xF4);
        }
        code.extend(PADDING);
        code.resize(0x1000, 0);
        engine.mem_write(CODE, &code).unwrap();
        let mut before = self.memory.to_vec();
        for (address, data) in &case.memory {
            let data = unhex(data);
            let start = (address - DATA) as usize;
            before[start..start + data.len()].copy_from_slice(&data);
        }
        engine.mem_write(DATA, &before).unwrap();
        engine.mem_write(GDT, &self.descriptors).unwrap();
        engine.mem_write(TEB, &[0; 0x1000]).unwrap();
        engine.reset_registers();
        for (name, value) in self.selectors {
            write(engine, name, *value as u128);
        }
        // The write of a selector marks its descriptor as accessed.
        engine.mem_write(GDT, &self.descriptors).unwrap();
        for (name, value) in &case.state {
            write(engine, name, u128::from_str_radix(value, 16).unwrap());
        }
        engine.drain_accesses(|_, _, _| {});
        let (events, accesses) =
            run(engine, if has_halt || is_stopped { COMPILED_LIMIT } else { case.count });

        let mut problems = Vec::new();
        let mut compare = |name: &str, expected: String, actual: String| {
            if expected != actual {
                problems.push(Problem { part: name.to_string(), expected, actual });
            }
        };
        compare("events", json!(case.result.events).to_string(), json!(events).to_string());
        for (name, expected) in &case.result.registers {
            let mask = if name == "EFLAGS" { !(case.undefined as u128) } else { !0 };
            let expected = if matches!(name.as_str(), "EIP" | "RIP") { *expected + extra } else { *expected };
            compare(
                name,
                format!("{:x}", expected as u128 & mask),
                format!("{:x}", read(engine, name) & mask),
            );
        }
        for (i, expected) in case.result.xmm.iter().enumerate() {
            compare(&format!("XMM{i}"), expected.clone(), format!("{:x}", read(engine, &format!("XMM{i}"))));
        }
        for (i, expected) in case.result.x87.iter().enumerate() {
            compare(&format!("FP{i}"), expected.clone(), format!("{:x}", read(engine, &format!("FP{i}"))));
        }
        if self.mode == Mode::AccessStops {
            compare("accesses", format!("{:x?}", case.result.accesses), format!("{accesses:x?}"));
        }
        let mut counts = AccessCounts::new();
        engine.drain_accesses(|page, reads, writes| {
            counts.insert(page, (reads, writes));
        });
        let mut after = vec![0; before.len()];
        engine.mem_read_into(DATA, &mut after).unwrap();
        for (address, value) in &case.result.changes {
            before[(address - DATA) as usize] = *value;
        }
        let different: Vec<usize> = (0..before.len()).filter(|i| after[*i] != before[*i]).collect();
        let values = |memory: &[u8]| -> Vec<(u64, u8)> {
            different.iter().map(|i| (DATA + *i as u64, memory[*i])).collect()
        };
        compare("memory", format!("{:x?}", values(&before)), format!("{:x?}", values(&after)));
        (problems, counts)
    }
}

/// Get the name for the group of an instruction in the report.
fn get_group(case: &Case) -> String {
    let words: Vec<&str> = case.text.split(' ').collect();
    match words[0] {
        "rep" | "repne" | "repe" | "lock" => format!("{} {} {}", case.bits, words[0], words[1]),
        name => format!("{} {name}", case.bits),
    }
}

/// The result of `replay`.
pub struct Report {
    /// The number of cases.
    pub total: usize,
    /// For each group of instructions, the differences without an explanation.
    pub failures: BTreeMap<String, Vec<String>>,
    /// The number of cases for each reason of a difference.
    pub explained: BTreeMap<&'static str, usize>,
}

/// Run the cases in the output of `generate.py` whose text starts with `filter`.
pub fn replay(text: &str, filter: &str) -> Report {
    let mut lines = text.lines();
    let header: Header = serde_json::from_str(lines.next().expect("a header")).unwrap();
    let memory = unhex(&header.memory);
    let lines: Vec<&str> = lines.collect();

    const CHUNK: usize = 64;
    let next = AtomicUsize::new(0);
    let work = || {
        let mut machines: HashMap<(u32, Mode), Machine> = HashMap::new();
        let mut total = 0;
        let mut failures = Vec::new();
        let mut explained: BTreeMap<&'static str, usize> = BTreeMap::new();
        loop {
            let start = next.fetch_add(CHUNK, Ordering::Relaxed);
            let Some(chunk) = lines.get(start..lines.len().min(start + CHUNK)).filter(|c| !c.is_empty())
            else {
                return (total, failures, explained);
            };
            for (i, line) in chunk.iter().enumerate() {
                let case: Case = serde_json::from_str(line).unwrap();
                if !case.text.starts_with(filter) {
                    continue;
                }
                total += 1;
                let mut unexplained = Vec::new();
                let mut reasons = BTreeSet::new();
                let mut first_counts = None;
                for mode in [Mode::Interpreter, Mode::Jit, Mode::AccessStops] {
                    let machine = machines
                        .entry((case.bits, mode))
                        .or_insert_with(|| Machine::new(case.bits, mode, &header, &memory));
                    let (mut problems, counts) = machine.check(&case);
                    let expected = first_counts.get_or_insert_with(|| counts.clone());
                    if *expected != counts {
                        problems.push(Problem {
                            part: "counts".to_string(),
                            expected: format!("{expected:x?}"),
                            actual: format!("{counts:x?}"),
                        });
                    }
                    let changes_tables =
                        ["wrmsr", "lgdt", "lidt"].iter().any(|name| case.text.starts_with(name));
                    // The instruction that failed.
                    let offset = if case.count == 1 { 0 } else { machine.engine.pc().wrapping_sub(CODE) };
                    let mut bytes = unhex(&case.code);
                    bytes.extend(PADDING);
                    let bytes = bytes.get(offset as usize..).unwrap_or_default();
                    let decoded = decode(bytes, case.bits == 64).unwrap_or_default();
                    for problem in &problems {
                        match explain(&case, &decoded, problem, &problems) {
                            Some(reason) => {
                                reasons.insert(reason);
                            }
                            None => {
                                let Problem { part, expected, actual } = problem;
                                let mode = match mode {
                                    Mode::Interpreter => "",
                                    Mode::Jit => "compiled ",
                                    Mode::AccessStops => "with stops ",
                                };
                                unexplained.push(format!("{mode}{part}: expected {expected}, got {actual}"));
                            }
                        }
                    }
                    if changes_tables {
                        machines.remove(&(case.bits, mode));
                    }
                }
                if !unexplained.is_empty() {
                    let line = format!("{} [{}] {}", case.text, case.code, unexplained.join("; "));
                    failures.push((start + i, get_group(&case), line));
                } else {
                    for reason in reasons {
                        *explained.entry(reason).or_insert(0) += 1;
                    }
                }
            }
        }
    };
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get());
    let results: Vec<_> = if threads == 1 {
        // WebAssembly has no threads.
        vec![work()]
    } else {
        std::thread::scope(|scope| {
            let handles: Vec<_> = (0..threads).map(|_| scope.spawn(work)).collect();
            handles.into_iter().map(|handle| handle.join().unwrap()).collect()
        })
    };

    let total: usize = results.iter().map(|(total, ..)| total).sum();
    let mut explained: BTreeMap<&'static str, usize> = BTreeMap::new();
    for (reason, count) in results.iter().flat_map(|(.., explained)| explained) {
        *explained.entry(reason).or_insert(0) += count;
    }
    let mut failures: Vec<_> = results.into_iter().flat_map(|(_, failures, _)| failures).collect();
    failures.sort();
    let mut groups: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (_, group, line) in &failures {
        groups.entry(group.clone()).or_default().push(line.clone());
    }
    Report { total, failures: groups, explained }
}
