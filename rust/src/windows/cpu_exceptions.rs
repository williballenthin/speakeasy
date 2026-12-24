//! CPU exceptions as Windows reports them to user mode.
//!
//! The engine reports interrupts, invalid instructions and IN/OUT with its own rules for where the program counter
//! points. This module converts each of these events to the exception code, ExceptionAddress, parameters and context
//! instruction pointer that a Windows exception handler sees. The conversion follows Wine
//! (dlls/ntdll/unix/signal_x86_64.c), which copies the quirks that anti-debugging code uses.
use crate::{
    common::is_canonical,
    winenv::{arch, defs::nt::ddk},
};

pub const STATUS_GUARD_PAGE_VIOLATION: u32 = 0x80000001;
pub const STATUS_ARRAY_BOUNDS_EXCEEDED: u32 = 0xC000008C;
pub const STATUS_ASSERTION_FAILURE: u32 = 0xC0000420;

pub const INT_DIVIDE_ERROR: u32 = 0x00;

// Interrupt gates that user mode can use. Any other `int n` is a general protection fault.
pub const INT_BREAKPOINT: u32 = 0x03;
pub const INT_OVERFLOW: u32 = 0x04;
/// `bound` raises this fault, but `int 5` is not a user mode gate.
const INT_BOUND_RANGE: u32 = 0x05;
pub const INT_ASSERTION: u32 = 0x2C;
pub const INT_DEBUG_SERVICE: u32 = 0x2D;

/// Get the gates for system calls, which the emulator does not send to exception handlers.
///
/// 0x29 is __fastfail and 0x2e is KiSystemService, and on x86 0x2a is KiGetTickCount and 0x2b is KiCallbackReturn.
pub fn get_system_gates(architecture: u32) -> &'static [u32] {
    if architecture == arch::ARCH_AMD64 { &[0x29, 0x2E] } else { &[0x29, 0x2A, 0x2B, 0x2E] }
}

/// The first parameter of an access violation.
pub const ACCESS_CODES: [(&str, u64); 3] = [("read", 0), ("write", 1), ("fetch", 8)];

/// With these debug service codes in rax, `int 2d` raises no exception when no debugger is attached.
const DEBUG_SERVICE_NO_EXCEPTION: [u64; 4] = [1, 3, 4, 5];

pub fn get_access_code(access_type: Option<&str>) -> u64 {
    ACCESS_CODES.iter().find(|(name, _)| Some(*name) == access_type).map_or(0, |(_, code)| *code)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CpuException {
    pub code: u32,
    /// ExceptionAddress.
    pub address: u64,
    /// The instruction pointer in the context of the exception.
    pub pc: u64,
    pub params: Vec<u64>,
}

impl CpuException {
    pub fn new(code: u32, address: u64, pc: u64) -> Self {
        Self { code, address, pc, params: Vec::new() }
    }

    fn with_params(self, params: &[u64]) -> Self {
        Self { params: params.to_vec(), ..self }
    }
}

/// Get the exception for an interrupt that the engine reports.
///
/// `pc` is the program counter, which is after an `int n` instruction or at a faulting instruction. `code_bytes` are the
/// two bytes before `pc`. `trap_flag` tells a single step from `int 1`.
///
/// The result is `None` when Windows raises no exception. Then execution continues at `skip_debug_service(pc)`.
pub fn from_interrupt(
    intno: u32,
    pc: u64,
    code_bytes: &[u8],
    rax: u64,
    trap_flag: bool,
) -> Option<CpuException> {
    let before = pc.wrapping_sub(2);
    Some(match intno {
        INT_DIVIDE_ERROR => CpuException::new(ddk::STATUS_INTEGER_DIVIDE_BY_ZERO, pc, pc),
        // `int 1` is not a user mode gate
        1 if !trap_flag && code_bytes == b"\xcd\x01" => general_protection(before),
        // The pc is after the stepped instruction
        1 => CpuException::new(ddk::STATUS_SINGLE_STEP, pc, pc),
        INT_BREAKPOINT => {
            // The kernel moves the address back one byte: to `int3`, or into the middle of `int 3`
            let address = pc.wrapping_sub(1);
            CpuException::new(ddk::STATUS_BREAKPOINT, address, address).with_params(&[0])
        }
        // `into` or `int 4`: the pc is after the instruction
        INT_OVERFLOW => CpuException::new(ddk::STATUS_INTEGER_OVERFLOW, pc, pc),
        INT_DEBUG_SERVICE if DEBUG_SERVICE_NO_EXCEPTION.contains(&rax) => return None,
        // The kernel skips the byte after `int 2d`, then backs up one for the breakpoint
        INT_DEBUG_SERVICE => {
            CpuException::new(ddk::STATUS_BREAKPOINT, pc.wrapping_add(1), pc).with_params(&[rax])
        }
        INT_ASSERTION => CpuException::new(STATUS_ASSERTION_FAILURE, before, before),
        // `int n` through a gate that user mode may not use
        _ if code_bytes == [0xCD, intno as u8] => general_protection(before),
        INT_BOUND_RANGE => CpuException::new(STATUS_ARRAY_BOUNDS_EXCEEDED, pc, pc),
        // A fault such as #GP: the pc is at the faulting instruction
        _ => general_protection(pc),
    })
}

/// Get the address of the instruction that raised an interrupt that the engine reports.
///
/// After `int n`, `int3` and `into`, the pc is at the next instruction. After a fault, the pc is at the faulting
/// instruction, and after a single step, the pc is at the next instruction to run. `code_bytes` are the two bytes before
/// `pc`, or one byte at the start of a region.
pub fn get_interrupt_instruction(intno: u32, pc: u64, code_bytes: &[u8]) -> u64 {
    match (intno, code_bytes) {
        (_, [.., 0xCD, number]) if *number as u32 == intno => pc.wrapping_sub(2),
        (INT_BREAKPOINT, [.., 0xCC]) | (INT_OVERFLOW, [.., 0xCE]) => pc.wrapping_sub(1),
        _ => pc,
    }
}

/// Get the address where execution continues after an `int 2d` that raises no exception.
pub fn skip_debug_service(pc: u64) -> u64 {
    pc.wrapping_add(1)
}

pub fn general_protection(pc: u64) -> CpuException {
    CpuException::new(ddk::STATUS_ACCESS_VIOLATION, pc, pc).with_params(&[0, u64::MAX])
}

/// Get the exception for an instruction at `pc` that the engine cannot execute.
pub fn from_invalid_instruction(pc: u64, code_bytes: &[u8]) -> CpuException {
    // icebp: a debug trap after the instruction
    if code_bytes.first() == Some(&0xF1) {
        return CpuException::new(ddk::STATUS_SINGLE_STEP, pc.wrapping_add(1), pc.wrapping_add(1));
    }
    CpuException::new(ddk::STATUS_ILLEGAL_INSTRUCTION, pc, pc)
}

pub fn privileged_instruction(pc: u64) -> CpuException {
    CpuException::new(ddk::STATUS_PRIVILEGED_INSTRUCTION, pc, pc)
}

/// Get the access violation, or the guard page violation, of an access to `address` by the instruction at `pc`.
///
/// The processor raises a general protection fault for an address that is not canonical.
pub fn memory_fault(pc: u64, address: u64, access_type: Option<&str>, code: u32) -> CpuException {
    if !is_canonical(address) {
        return general_protection(pc);
    }
    CpuException::new(code, pc, pc).with_params(&[get_access_code(access_type), address])
}
