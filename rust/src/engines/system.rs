//! The instructions that the engine runs itself.
//!
//! These instructions need the operating environment: descriptor tables, model specific registers, ports, or an exit to
//! the emulator. The lifter replaces their p-code with an exit, and `EmuEngine::run_system_instruction` runs them.
//!
//! An instruction changes registers only after its last memory access. If an access fails, or if the emulator wants to
//! see it first, the instruction starts again later.
use icicle_cpu::mem::perm;

use super::{
    decode::{self, CS, DS, DecodeError, Decoded, ES, FS, GS, OpcodeMap, SS},
    icicle_eng::{EmuEngine, EngineExit},
    softfloat::F80,
    x87::{self, MemoryUse},
};
use crate::common::InvalidAccess;

const CARRY_FLAG: u64 = 1;
const INTERRUPT_FLAG: u64 = 0x200;
const ARITHMETIC_FLAGS: u64 = 0x8D5;
const CR0: u64 = 0x11;
const MXCSR_MASK: u32 = 0xFFFF;

/// The parts of the extended state that `xsave` and `xrstor` know.
const X87_PART: u64 = 1;
const SSE_PART: u64 = 2;
const EXTENDED_STATE: u64 = X87_PART | SSE_PART;

pub const DIVIDE_ERROR: u32 = 0;
pub const DEBUG_EXCEPTION: u32 = 1;
const OVERFLOW: u32 = 4;
const BOUND_RANGE: u32 = 5;
const SEGMENT_NOT_PRESENT: u32 = 11;
pub const GENERAL_PROTECTION: u32 = 13;

const ACCUMULATOR: usize = 0;
const COUNTER: usize = 1;
const DATA: usize = 2;
const BASE: usize = 3;
const STACK_POINTER: usize = 4;
const SOURCE_INDEX: usize = 6;
const DESTINATION_INDEX: usize = 7;

const PRESENT: u64 = 1 << 47;
const NOT_SYSTEM: u64 = 1 << 44;
const CODE: u64 = 1 << 43;
const CONFORMING: u64 = 1 << 42;
const READABLE_OR_WRITABLE: u64 = 1 << 41;
const ACCESSED: u64 = 1 << 40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SystemInstruction {
    /// `int n`, `int1` and `int3`: the interrupt number.
    Interrupt(u8),
    Into,
    Halt,
    /// `in`: the port, or `None` for DX, and the size in bytes.
    In(Option<u8>, u8),
    Out(Option<u8>, u8),
    Syscall,
    Sysenter,
    Cpuid,
    Undefined,
    Rdtsc,
    Rdtscp,
    ReadMsr,
    WriteMsr,
    /// `mov sreg, r/m16`: the segment register number.
    MoveToSegment(u8),
    PopSegment(u8),
    /// `lds`, `les`, `lss`, `lfs` and `lgs`.
    LoadFarPointer(u8),
    StoreGdt,
    StoreIdt,
    LoadGdt,
    LoadIdt,
    StoreLdt,
    StoreTask,
    StoreMachineStatus,
    /// `lmsw`, which changes nothing.
    LoadMachineStatus,
    /// `cli` and `sti`: the new value of the interrupt flag.
    SetInterruptFlag(bool),
    /// `clts`, `invd`, `wbinvd`, `invlpg`, `swapgs`, and the moves to control registers and debug registers. They change
    /// only state that the engine does not model.
    ChangeMachineState,
    /// `rdpmc`. The processor has no performance counters.
    ReadPerformanceCounter,
    /// `lldt` and `ltr`, which accept only a null selector: the guest has no descriptors for them.
    LoadSystemSegment,
    /// `sysexit`. It fails, as it does without a code segment in the model-specific registers.
    Sysexit,
    /// `lar`, `lsl`, `verr` and `verw`.
    LoadAccessRights,
    LoadLimit,
    VerifyRead,
    VerifyWrite,
    FarJump,
    FarCall,
    FarReturn,
    InterruptReturn,
    Bound,
    GetExtendedControl,
    /// `xsetbv`, which changes nothing.
    SetExtendedControl,
    /// `rdfsbase` and `rdgsbase`: the segment register number.
    ReadSegmentBase(u8),
    WriteSegmentBase(u8),
    ReadControl(u8),
    ReadDebug(u8),
    SaveX87State,
    RestoreX87State,
    SaveFloatState,
    RestoreFloatState,
    SaveExtendedState,
    RestoreExtendedState,
    /// `rdrand` and `rdseed`.
    Random,
    /// `cmpxchg16b`.
    CompareExchange16,
    /// `maskmovq` and `maskmovdqu`.
    MaskedMove,
}

fn is_control_register(number: u8) -> bool {
    matches!(number, 0 | 2 | 3 | 4 | 8)
}

/// Whether an instruction changes only state that the engine does not model.
pub fn is_ignored(decoded: &Decoded) -> bool {
    let (reg, is_memory) = (decoded.reg(), decoded.is_memory());
    decoded.map == OpcodeMap::TwoByte
        && decoded.vex.is_none()
        && match decoded.opcode {
            // hints, and the instructions of the MPX and CET extensions
            0x0D | 0x18..=0x1F => true,
            0xAE if is_memory => reg == 7 && !decoded.has_operand_prefix,
            0xAE => reg >= 5,
            _ => false,
        }
}

/// Whether an opcode with a VEX prefix is an instruction of the processor. It has the BMI extensions, and the forms of
/// the SSE instructions with vectors of 128 bits.
fn has_vex_form(decoded: &Decoded) -> bool {
    let has_66 = decoded.has_operand_prefix && decoded.repeat.is_none();
    let has_prefix = decoded.has_operand_prefix || decoded.repeat.is_some();
    let is_empty = decoded.map == OpcodeMap::TwoByte && decoded.opcode == 0x77;
    if decoded.vex.is_some_and(|vex| vex.is_256bit) && !is_empty {
        return false;
    }
    match (decoded.map, decoded.opcode) {
        (OpcodeMap::Map38, 0xF2 | 0xF3 | 0xF5..=0xF7) | (OpcodeMap::Map3A, 0xF0) => true,
        (OpcodeMap::TwoByte, 0x2A | 0x2C | 0x2D) => decoded.repeat.is_some(),
        (OpcodeMap::TwoByte, 0x77) => !has_prefix,
        (OpcodeMap::TwoByte, 0x60..=0x76 | 0x7C..=0x7F | 0xC4 | 0xC5 | 0xD0..=0xFE) => has_prefix,
        (OpcodeMap::TwoByte, 0x10..=0x17 | 0x28..=0x2F | 0x50..=0x5F | 0xC2 | 0xC6) => true,
        (
            OpcodeMap::Map38,
            0x00..=0x0B
            | 0x17
            | 0x1C..=0x1E
            | 0x20..=0x25
            | 0x28..=0x2B
            | 0x30..=0x35
            | 0x37..=0x41
            | 0xDB..=0xDF,
        ) => has_66,
        (
            OpcodeMap::Map3A,
            0x08..=0x0F | 0x14..=0x17 | 0x20..=0x22 | 0x40..=0x42 | 0x44 | 0x60..=0x63 | 0xDF,
        ) => has_66,
        _ => false,
    }
}

impl SystemInstruction {
    /// Get the kind of an instruction. Return `None` if the engine does not run it.
    pub fn from_decoded(decoded: &Decoded) -> Option<Self> {
        if decoded.has_lock && !decoded.can_have_lock() {
            return Some(Self::Undefined);
        }
        match decoded.map {
            _ if decoded.vex.is_some() && !has_vex_form(decoded) => Some(Self::Undefined),
            OpcodeMap::TwoByte if decoded.vex.is_some() && decoded.opcode == 0xF7 => {
                Some(if decoded.is_memory() { Self::Undefined } else { Self::MaskedMove })
            }
            _ if decoded.vex.is_some() => None,
            OpcodeMap::OneByte => Self::from_one_byte_opcode(decoded),
            OpcodeMap::TwoByte => Self::from_two_byte_opcode(decoded),
            // `invept`, `invvpid`, `invpcid`, `movdir64b` and `movdiri` belong to extensions that the processor does
            // not have.
            OpcodeMap::Map38 if matches!(decoded.opcode, 0x80..=0x82 | 0xF8 | 0xF9) => Some(Self::Undefined),
            _ => None,
        }
    }

    fn from_one_byte_opcode(decoded: &Decoded) -> Option<Self> {
        let (reg, is_memory, is_64bit) = (decoded.reg(), decoded.is_memory(), decoded.is_64bit);
        let port_size = if decoded.opcode & 1 == 0 { 1 } else { decoded.operand_size.min(4) };
        Some(match decoded.opcode {
            0xCC => Self::Interrupt(3),
            0xCD => Self::Interrupt(decoded.immediate as u8),
            0xF1 => Self::Interrupt(DEBUG_EXCEPTION as u8),
            0xCE if !is_64bit => Self::Into,
            0xF4 => Self::Halt,
            0xFA | 0xFB => Self::SetInterruptFlag(decoded.opcode == 0xFB),
            0xE4 | 0xE5 => Self::In(Some(decoded.immediate as u8), port_size),
            0xE6 | 0xE7 => Self::Out(Some(decoded.immediate as u8), port_size),
            0xEC | 0xED | 0x6C | 0x6D => Self::In(None, port_size),
            0xEE | 0xEF | 0x6E | 0x6F => Self::Out(None, port_size),
            0x07 if !is_64bit => Self::PopSegment(ES),
            0x17 if !is_64bit => Self::PopSegment(SS),
            0x1F if !is_64bit => Self::PopSegment(DS),
            0x8E => Self::MoveToSegment(reg),
            0x8C if reg > GS => Self::Undefined,
            0xC4 | 0xC5 if !is_64bit && is_memory => {
                Self::LoadFarPointer(if decoded.opcode == 0xC4 { ES } else { DS })
            }
            0x62 if !is_64bit => Self::Bound,
            0x9A if !is_64bit => Self::FarCall,
            0xEA if !is_64bit => Self::FarJump,
            0xCA | 0xCB => Self::FarReturn,
            0xCF => Self::InterruptReturn,
            0xFF if reg == 3 && is_memory => Self::FarCall,
            0xFF if reg == 5 && is_memory => Self::FarJump,
            0xFF if matches!(reg, 3 | 5 | 7) => Self::Undefined,
            0xFE if reg > 1 => Self::Undefined,
            0xF6 | 0xF7 if reg == 1 => Self::Undefined,
            0x8F | 0xC6 | 0xC7 if reg != 0 => Self::Undefined,
            0xD8..=0xDF if is_memory => match x87::get_memory_use(decoded.opcode, reg) {
                None => Self::Undefined,
                Some(MemoryUse::Environment) if reg == 4 => Self::RestoreX87State,
                Some(MemoryUse::Environment) => Self::SaveX87State,
                _ => return None,
            },
            0xD8..=0xDF if !x87::has_register_form(decoded.opcode, decoded.modrm?) => Self::Undefined,
            _ => return None,
        })
    }

    fn from_two_byte_opcode(decoded: &Decoded) -> Option<Self> {
        let (reg, is_memory) = (decoded.reg(), decoded.is_memory());
        let has_prefix = decoded.has_operand_prefix || decoded.repeat.is_some();
        Some(match decoded.opcode {
            0x05 => Self::Syscall,
            0x34 => Self::Sysenter,
            0x35 => Self::Sysexit,
            0xA2 => Self::Cpuid,
            0x04 | 0x07 | 0x0A..=0x0C | 0x0E | 0x0F | 0x24..=0x27 | 0x36..=0x37 | 0x39 | 0x3B..=0x3F => {
                Self::Undefined
            }
            0x78..=0x7B | 0xA6 | 0xA7 | 0xAA | 0xB9 | 0xFF => Self::Undefined,
            0x02 => Self::LoadAccessRights,
            0x03 => Self::LoadLimit,
            0x20 | 0x22 if !is_control_register(decoded.reg_index()) => Self::Undefined,
            0x06 | 0x08 | 0x09 | 0x22 | 0x23 => Self::ChangeMachineState,
            0x20 => Self::ReadControl(decoded.reg_index()),
            0x21 => Self::ReadDebug(decoded.reg_index()),
            0x30 => Self::WriteMsr,
            0x31 => Self::Rdtsc,
            0x32 => Self::ReadMsr,
            0x33 => Self::ReadPerformanceCounter,
            0xA1 => Self::PopSegment(FS),
            0xA9 => Self::PopSegment(GS),
            0xB2 | 0xB4 | 0xB5 => match decoded.opcode {
                _ if !is_memory => Self::Undefined,
                0xB2 => Self::LoadFarPointer(SS),
                0xB4 => Self::LoadFarPointer(FS),
                _ => Self::LoadFarPointer(GS),
            },
            0x77 if has_prefix => Self::Undefined,
            0xBA if reg < 4 => Self::Undefined,
            0xC7 if is_memory && reg == 1 && decoded.operand_size == 8 => Self::CompareExchange16,
            0xC7 if is_memory && reg != 1 => Self::Undefined,
            // `sfence`
            0xAE if decoded.modrm == Some(0xF8) && decoded.has_operand_prefix => Self::Undefined,
            0xAE if is_memory && reg == 0 => Self::SaveFloatState,
            0xAE if is_memory && reg == 1 => Self::RestoreFloatState,
            0xAE if !is_memory && reg < 4 => match (decoded.repeat, reg) {
                (Some(0xF3), 0 | 1) if decoded.is_64bit => Self::ReadSegmentBase(FS + reg),
                (Some(0xF3), _) if decoded.is_64bit => Self::WriteSegmentBase(FS + reg - 2),
                _ => Self::Undefined,
            },
            0xAE if is_memory && !has_prefix => match reg {
                4 | 6 => Self::SaveExtendedState,
                5 => Self::RestoreExtendedState,
                _ => return None,
            },
            // `clwb`, `clflushopt`, `ptwrite` and `rdpid` belong to extensions that the processor does not have.
            0xAE if (!is_memory || reg >= 4) && !is_ignored(decoded) => Self::Undefined,
            0xC7 if reg >= 6 && decoded.repeat.is_none() => Self::Random,
            0xC7 if !is_memory => Self::Undefined,
            0xF7 if !is_memory && decoded.repeat.is_none() => Self::MaskedMove,
            0xF7 => Self::Undefined,
            0x00 => match reg {
                0 => Self::StoreLdt,
                1 => Self::StoreTask,
                2 | 3 => Self::LoadSystemSegment,
                4 => Self::VerifyRead,
                5 => Self::VerifyWrite,
                _ => Self::Undefined,
            },
            0x01 => match (reg, is_memory) {
                _ if decoded.modrm == Some(0xF9) => Self::Rdtscp,
                _ if matches!(decoded.modrm, Some(0xD0 | 0xD1)) && has_prefix => Self::Undefined,
                _ if decoded.modrm == Some(0xD0) => Self::GetExtendedControl,
                _ if decoded.modrm == Some(0xD1) => Self::SetExtendedControl,
                _ if decoded.modrm == Some(0xF8) && decoded.is_64bit => Self::ChangeMachineState,
                (7, true) => Self::ChangeMachineState,
                (0, true) => Self::StoreGdt,
                (1, true) => Self::StoreIdt,
                (2, true) => Self::LoadGdt,
                (3, true) => Self::LoadIdt,
                (4, _) => Self::StoreMachineStatus,
                (6, _) => Self::LoadMachineStatus,
                _ => Self::Undefined,
            },
            _ => return None,
        })
    }

    /// Whether only the operating system can run the instruction. The emulator decides this for `hlt`, `in` and `out`.
    fn is_privileged(self) -> bool {
        matches!(
            self,
            Self::ReadMsr
                | Self::WriteMsr
                | Self::LoadGdt
                | Self::LoadIdt
                | Self::LoadMachineStatus
                | Self::LoadSystemSegment
                | Self::SetExtendedControl
                | Self::ReadControl(_)
                | Self::ReadDebug(_)
                | Self::SetInterruptFlag(_)
                | Self::ChangeMachineState
                | Self::ReadPerformanceCounter
        )
    }

    /// Whether the processor raises no single step exception after the instruction, so that the guest can load the
    /// stack pointer next.
    fn delays_trap(self) -> bool {
        matches!(self, Self::MoveToSegment(SS) | Self::PopSegment(SS))
    }
}

/// How far the current system instruction got before it stopped.
#[derive(Default)]
pub(super) struct Progress {
    /// Whether the instruction must run again, and counts already.
    pub is_pending: bool,
    /// The number of the next memory access.
    next_access: usize,
    /// The number of accesses that count already, and that the emulator saw if it wants to.
    announced: usize,
}

/// A descriptor of the global descriptor table.
#[derive(Clone, Copy)]
struct Descriptor(u64);

impl Descriptor {
    fn has(self, bits: u64) -> bool {
        self.0 & bits != 0
    }

    fn level(self) -> u16 {
        (self.0 >> 45 & 3) as u16
    }

    fn base(self) -> u64 {
        self.0 >> 16 & 0xFF_FFFF | self.0 >> 56 << 24
    }

    fn limit(self) -> u32 {
        let limit = (self.0 & 0xFFFF | self.0 >> 32 & 0xF_0000) as u32;
        if self.has(1 << 55) { limit << 12 | 0xFFF } else { limit }
    }

    fn system_type(self) -> u64 {
        self.0 >> 40 & 15
    }
}

fn is_null(selector: u16) -> bool {
    selector & !3 == 0
}

const FAULT: EngineExit = EngineExit::Interrupt(GENERAL_PROTECTION);

impl EmuEngine {
    /// Get the instruction at the PC.
    pub(super) fn decode_at_pc(&self) -> Result<Decoded, DecodeError> {
        let mut bytes = [0; 16];
        self.vm.peek(self.pc(), &mut bytes);
        decode::decode(&bytes, self.is_64bit)
    }

    /// Run the instruction at the PC. Return `None` if the guest can continue.
    pub(super) fn run_system_instruction(&mut self) -> Option<EngineExit> {
        self.progress.next_access = 0;
        let mut delays_trap = false;
        let result = match self.decode_at_pc() {
            Err(DecodeError::TooLong) => Err(FAULT),
            Err(DecodeError::Truncated) => Err(EngineExit::InvalidInstruction),
            Ok(decoded) => match SystemInstruction::from_decoded(&decoded) {
                Some(instruction) if self.is_user_mode && instruction.is_privileged() => {
                    Err(EngineExit::PrivilegedInstruction)
                }
                Some(instruction) => {
                    delays_trap = instruction.delays_trap();
                    let next = self.pc().wrapping_add(decoded.length as u64);
                    self.try_system_instruction(instruction, &decoded).map(|target| target.unwrap_or(next))
                }
                None => Err(EngineExit::InvalidInstruction),
            },
        };
        let is_access = matches!(result, Err(EngineExit::InvalidMemory { .. } | EngineExit::Access { .. }));
        if !is_access {
            self.progress = Progress::default();
        }
        self.progress.is_pending = is_access;
        match result {
            Ok(target) => {
                self.vm.set_pc(target);
                (self.traps && !delays_trap).then_some(EngineExit::Interrupt(DEBUG_EXCEPTION))
            }
            Err(exit) => Some(exit),
        }
    }

    /// Undo the last instruction if it is a near branch that went to `target`. Move the PC to it.
    ///
    /// The processor checks the target before the branch changes a register.
    pub(super) fn undo_branch(&mut self, target: u64) -> bool {
        let Some(address) = self.vm.last_instruction() else { return false };
        let mut bytes = [0; 16];
        self.vm.peek(address, &mut bytes);
        let Ok(decoded) = decode::decode(&bytes, self.is_64bit) else { return false };
        let stack = self.read_varnode(self.general[STACK_POINTER]) as u64;
        let next = address.wrapping_add(decoded.length as u64);
        let (slot, old_stack, value) = match (decoded.map, decoded.opcode, decoded.reg()) {
            (OpcodeMap::OneByte, 0xC2 | 0xC3, _) => {
                let slot = stack.wrapping_sub(8 + decoded.immediate as u16 as u64);
                (slot, slot, target)
            }
            (OpcodeMap::OneByte, 0xFF, 2) => (stack, stack.wrapping_add(8), next),
            (OpcodeMap::OneByte, 0xFF, 4) => {
                self.set_pc(address);
                return true;
            }
            _ => return false,
        };
        let mut found = [0; 8];
        if !self.vm.read(slot, &mut found) || u64::from_le_bytes(found) != value {
            return false;
        }
        self.write_varnode(self.general[STACK_POINTER], old_stack as u128);
        self.set_pc(address);
        true
    }

    /// Move the PC after the instruction at the PC.
    pub fn skip_instruction(&mut self) {
        let length = self.decode_at_pc().map_or(0, |decoded| decoded.length);
        self.set_pc(self.pc().wrapping_add(length as u64));
    }

    /// Give the value of an `in` instruction to the guest, and move the PC after the instruction.
    pub fn finish_in(&mut self, value: u32, size: u32) {
        self.is_trap_pending = self.traps;
        let Ok(decoded) = self.decode_at_pc() else { return };
        if decoded.is_port_string() {
            let address = self.read_general(DESTINATION_INDEX, decoded.address_size);
            // The instruction checked the destination before its exit.
            self.vm.write(self.mask_pointer(address), &value.to_le_bytes()[..size as usize]);
            self.advance_string_instruction(DESTINATION_INDEX, size, &decoded);
            return;
        }
        self.write_general(ACCUMULATOR, size as u8, value as u64);
        self.skip_instruction();
    }

    /// Move the PC after an `out` instruction.
    pub fn finish_out(&mut self, size: u32) {
        self.is_trap_pending = self.traps;
        match self.decode_at_pc() {
            Ok(decoded) if decoded.is_port_string() => {
                self.advance_string_instruction(SOURCE_INDEX, size, &decoded);
            }
            _ => self.skip_instruction(),
        }
    }

    /// Move the index register after one step of `ins` or `outs`. A repeated instruction checks its counter again.
    fn advance_string_instruction(&mut self, index: usize, size: u32, decoded: &Decoded) {
        let step = if self.read_flags() & 0x400 != 0 { (size as u64).wrapping_neg() } else { size as u64 };
        let value = self.read_general(index, decoded.address_size).wrapping_add(step);
        self.write_general(index, decoded.address_size, value);
        if decoded.repeat.is_some() {
            let count = self.read_general(COUNTER, decoded.address_size).wrapping_sub(1);
            self.write_general(COUNTER, decoded.address_size, count);
        } else {
            self.skip_instruction();
        }
    }

    fn read_general(&self, index: usize, size: u8) -> u64 {
        self.read_varnode(self.general[index].truncate(size)) as u64
    }

    /// Write a general purpose register. A write of 4 bytes clears the high half.
    fn write_general(&mut self, index: usize, size: u8, value: u64) {
        let register = self.general[index];
        match size {
            4 | 8 => {
                self.write_varnode(register, if size == 4 { value & 0xFFFF_FFFF } else { value } as u128)
            }
            _ => self.write_varnode(register.truncate(size), value as u128),
        }
    }

    fn mask_pointer(&self, address: u64) -> u64 {
        if self.is_64bit { address } else { address & 0xFFFF_FFFF }
    }

    /// Check a memory access, and count it. Return an exit if the access fails, or if the emulator wants to see it.
    fn check_access(
        &mut self,
        address: u64,
        size: u32,
        is_write: bool,
        value: u64,
    ) -> Result<(), EngineExit> {
        let index = self.progress.next_access;
        self.progress.next_access += 1;
        let needed = if is_write { perm::WRITE } else { perm::READ };
        let last = self.mask_pointer(address.wrapping_add(size as u64 - 1));
        for at in [address, last] {
            let region = self.vm.region_at(at).copied();
            if region.is_some_and(|region| region.perms & needed != 0) {
                continue;
            }
            let access = match (is_write, region.is_some()) {
                (true, true) => InvalidAccess::PermWrite,
                (true, false) => InvalidAccess::Write,
                (false, true) => InvalidAccess::PermRead,
                (false, false) => InvalidAccess::Read,
            };
            let address = if at == address { address } else { last & !0xfff };
            return Err(EngineExit::InvalidMemory { access, address, size, value });
        }
        if index >= self.progress.announced {
            self.progress.announced = index + 1;
            self.vm.count_access(address, is_write);
            if self.stops_at_accesses || self.vm.is_access_watched(address, last, is_write) {
                return Err(EngineExit::Access { is_write, address, size, value });
            }
        }
        Ok(())
    }

    fn guest_read<const N: usize>(&mut self, address: u64, size: usize) -> Result<[u8; N], EngineExit> {
        let address = self.mask_pointer(address);
        self.check_access(address, size as u32, false, 0)?;
        let mut buffer = [0; N];
        self.vm.read(address, &mut buffer[..size]);
        Ok(buffer)
    }

    fn guest_read_integer(&mut self, address: u64, size: u8) -> Result<u64, EngineExit> {
        Ok(u64::from_le_bytes(self.guest_read(address, size as usize)?))
    }

    fn guest_write(&mut self, address: u64, data: &[u8]) -> Result<(), EngineExit> {
        let address = self.mask_pointer(address);
        let value = data.iter().rev().fold(0, |value, byte| value << 8 | *byte as u64);
        self.check_access(address, data.len() as u32, true, value)?;
        self.vm.write(address, data);
        Ok(())
    }

    /// Check a write that comes later. The value is not known.
    fn guest_write_check(&mut self, address: u64, size: u8) -> Result<(), EngineExit> {
        self.check_access(self.mask_pointer(address), size as u32, true, 0)
    }

    fn guest_write_integer(&mut self, address: u64, size: u8, value: u64) -> Result<(), EngineExit> {
        self.guest_write(address, &value.to_le_bytes()[..size as usize])
    }

    /// Get the address of the memory operand of the instruction at the PC.
    fn get_operand_address(&self, decoded: &Decoded) -> u64 {
        let operand = decoded.memory.unwrap_or_default();
        let read =
            |index: Option<u8>| index.map_or(0, |i| self.read_varnode(self.general[i as usize]) as u64);
        let mut address = (operand.displacement as u64)
            .wrapping_add(read(operand.base))
            .wrapping_add(read(operand.index).wrapping_mul(operand.scale as u64));
        if operand.rip_relative {
            address = address.wrapping_add(self.pc() + decoded.length as u64);
        }
        address &= u64::MAX >> (64 - 8 * decoded.address_size as u32);
        self.get_linear_address(address, decoded)
    }

    fn get_linear_address(&self, offset: u64, decoded: &Decoded) -> u64 {
        let base = match decoded.segment {
            Some(segment @ (FS | GS)) => {
                self.read_varnode(self.segment_bases[(segment - FS) as usize]) as u64
            }
            _ => 0,
        };
        self.mask_pointer(offset.wrapping_add(base))
    }

    /// Read the register or memory operand of the ModRM byte.
    fn read_operand(&mut self, decoded: &Decoded, size: u8) -> Result<u64, EngineExit> {
        if decoded.is_memory() {
            let address = self.get_operand_address(decoded);
            self.guest_read_integer(address, size)
        } else {
            Ok(self.read_general(decoded.rm() as usize, size))
        }
    }

    fn read_descriptor(&mut self, selector: u16) -> Option<Descriptor> {
        let offset = (selector & !7) as u32;
        if selector & 4 != 0 || is_null(selector) || offset + 7 > self.gdtr.limit {
            return None;
        }
        let mut bytes = [0; 8];
        self.vm
            .read(self.gdtr.base + offset as u64, &mut bytes)
            .then(|| Descriptor(u64::from_le_bytes(bytes)))
    }

    /// Read a descriptor as the guest.
    fn guest_read_descriptor(&mut self, selector: u16) -> Result<Option<Descriptor>, EngineExit> {
        let descriptor = self.read_descriptor(selector);
        if descriptor.is_some() {
            let address = self.gdtr.base + (selector & !7) as u64;
            self.check_access(address, 4, false, 0)?;
            self.check_access(address + 4, 4, false, 0)?;
        }
        Ok(descriptor)
    }

    /// Get the privilege level of the guest.
    fn privilege_level(&self) -> u16 {
        self.read_varnode(self.segments[CS as usize]) as u16 & 3
    }

    /// Load a segment register, with the checks of the processor.
    fn load_segment(&mut self, segment: u8, selector: u16) -> Result<(), EngineExit> {
        let level = self.privilege_level();
        let mut base = 0;
        if is_null(selector) {
            if segment == SS && !(self.is_64bit && level != 3 && selector & 3 == level) {
                return Err(FAULT);
            }
        } else {
            let descriptor = self.guest_read_descriptor(selector)?.ok_or(FAULT)?;
            check_segment(segment, selector, descriptor, level)?;
            if !descriptor.has(ACCESSED) {
                let address = self.gdtr.base + (selector & !7) as u64 + 4;
                self.guest_write_integer(address, 4, (descriptor.0 | ACCESSED) >> 32)?;
            }
            base = descriptor.base();
        }
        self.write_varnode(self.segments[segment as usize], selector as u128);
        if segment >= FS {
            self.write_varnode(self.segment_bases[(segment - FS) as usize], base as u128);
        }
        Ok(())
    }

    /// Load a segment register for the owner of the engine. Return false if the processor does not accept the selector.
    ///
    /// In 64-bit code, only FS and GS have a base, and the others get the selector alone.
    pub(super) fn set_segment(&mut self, segment: u8, selector: u16) -> bool {
        let has_descriptor = !self.is_64bit || segment >= FS;
        let mut base = 0;
        if has_descriptor && is_null(selector) {
            if segment == SS {
                return false;
            }
        } else if has_descriptor {
            // The owner can load CS with a data segment.
            let checked = if segment == CS { DS } else { segment };
            let is_valid =
                |descriptor: &Descriptor| check_segment(checked, selector, *descriptor, selector & 3).is_ok();
            let Some(descriptor) = self.read_descriptor(selector).filter(is_valid) else { return false };
            base = descriptor.base();
        }
        self.write_varnode(self.segments[segment as usize], selector as u128);
        if segment >= FS {
            self.write_varnode(self.segment_bases[(segment - FS) as usize], base as u128);
        }
        true
    }

    /// Check the code segment of a far jump or a far call. Return the new selector.
    fn check_code_segment(&mut self, selector: u16) -> Result<u16, EngineExit> {
        let level = self.privilege_level();
        let descriptor = self.guest_read_descriptor(selector)?.ok_or(FAULT)?;
        let is_allowed = if descriptor.has(CONFORMING) {
            descriptor.level() <= level
        } else {
            selector & 3 <= level && descriptor.level() == level
        };
        if !descriptor.has(CODE) || !descriptor.has(NOT_SYSTEM) || !is_allowed {
            return Err(FAULT);
        }
        if !descriptor.has(PRESENT) {
            return Err(EngineExit::Interrupt(SEGMENT_NOT_PRESENT));
        }
        Ok(selector & !3 | level)
    }

    /// Get the descriptor that `lar`, `lsl`, `verr` and `verw` look at, if the guest can use it.
    fn read_accessible_descriptor(&mut self, selector: u16) -> Result<Option<Descriptor>, EngineExit> {
        let descriptor = self.guest_read_descriptor(selector)?;
        Ok(descriptor.filter(|descriptor| {
            let is_conforming =
                descriptor.has(CODE) && descriptor.has(CONFORMING) && descriptor.has(NOT_SYSTEM);
            is_conforming || descriptor.level() >= selector & 3
        }))
    }

    fn write_zero_flag(&mut self, value: bool) {
        let flags = self.read_flags();
        self.write_flags(flags & !0x40 | if value { 0x40 } else { 0 });
    }

    /// Get the selector and the offset of a far pointer operand.
    fn read_far_pointer(&mut self, decoded: &Decoded) -> Result<(u16, u64), EngineExit> {
        if !decoded.is_memory() {
            return Ok((decoded.second_immediate, decoded.immediate as u64));
        }
        let address = self.get_operand_address(decoded);
        let size = decoded.operand_size;
        let offset = self.guest_read_integer(address, size)?;
        let selector = self.guest_read_integer(address.wrapping_add(size as u64), 2)?;
        Ok((selector as u16, offset))
    }

    /// Run an instruction. Return the PC after it, or `None` for the next instruction.
    fn try_system_instruction(
        &mut self,
        instruction: SystemInstruction,
        decoded: &Decoded,
    ) -> Result<Option<u64>, EngineExit> {
        use SystemInstruction::*;

        let next = self.pc().wrapping_add(decoded.length as u64);
        let low = |engine: &Self, index: usize| engine.read_general(index, 4) as u32;
        let port_number = |engine: &Self, port: Option<u8>| match port {
            Some(port) => port as u32,
            None => low(engine, DATA) & 0xFFFF,
        };
        match instruction {
            Interrupt(number) => {
                self.set_pc(next);
                return Err(EngineExit::Interrupt(number as u32));
            }
            Into => {
                if self.read_flags() & 0x800 != 0 {
                    self.set_pc(next);
                    return Err(EngineExit::Interrupt(OVERFLOW));
                }
            }
            Halt => {
                self.set_pc(next);
                return Err(EngineExit::Halt);
            }
            In(..) | Out(..) if decoded.is_repeated_string() && self.is_counter_zero(decoded) => {}
            In(port, size) => {
                if decoded.is_port_string() {
                    // The processor checks the destination before it reads the port.
                    let address = self.read_general(DESTINATION_INDEX, decoded.address_size);
                    self.guest_write_check(address, size)?;
                }
                return Err(EngineExit::In { port: port_number(self, port), size: size as u32 });
            }
            Out(port, size) => {
                let value = if decoded.is_port_string() {
                    let offset = self.read_general(SOURCE_INDEX, decoded.address_size);
                    let address = self.get_linear_address(offset, decoded);
                    self.guest_read_integer(address, size)? as u32
                } else {
                    self.read_general(ACCUMULATOR, size) as u32
                };
                return Err(EngineExit::Out { port: port_number(self, port), size: size as u32, value });
            }
            Syscall => return Err(EngineExit::Syscall),
            Sysenter => return Err(EngineExit::Sysenter),
            Undefined | ReadPerformanceCounter => return Err(EngineExit::InvalidInstruction),
            ChangeMachineState => {}
            SetInterruptFlag(is_enabled) => {
                let flags = self.read_flags() & !INTERRUPT_FLAG;
                self.write_flags(flags | if is_enabled { INTERRUPT_FLAG } else { 0 });
            }
            Sysexit => return Err(FAULT),
            LoadSystemSegment => {
                let selector = self.read_operand(decoded, 2)? as u16;
                if !is_null(selector) {
                    self.guest_read_descriptor(selector)?;
                    return Err(FAULT);
                }
            }
            LoadMachineStatus => {
                self.read_operand(decoded, 2)?;
            }
            Cpuid => {
                let [eax, ebx, ecx, edx] = get_cpuid(low(self, ACCUMULATOR), low(self, COUNTER));
                for (index, value) in [(ACCUMULATOR, eax), (BASE, ebx), (COUNTER, ecx), (DATA, edx)] {
                    self.write_general(index, 4, value as u64);
                }
            }
            Rdtsc | Rdtscp => {
                self.write_data_and_accumulator(self.read_tsc());
                if instruction == Rdtscp {
                    self.write_general(COUNTER, 4, 0);
                }
            }
            ReadMsr => self.write_data_and_accumulator(self.read_msr(low(self, COUNTER))),
            WriteMsr => {
                let value = (low(self, DATA) as u64) << 32 | low(self, ACCUMULATOR) as u64;
                self.write_msr(low(self, COUNTER), value);
            }
            GetExtendedControl => {
                if low(self, COUNTER) != 0 {
                    return Err(FAULT);
                }
                self.write_data_and_accumulator(super::x86::XCR0);
            }
            SetExtendedControl => {
                const X87_STATE: u32 = 1;
                const VECTOR_STATE: u32 = 6;

                let value = low(self, ACCUMULATOR);
                let is_valid = value & !(X87_STATE | VECTOR_STATE) == 0
                    && value & X87_STATE != 0
                    && value & VECTOR_STATE != 4;
                if low(self, COUNTER) != 0 || low(self, DATA) != 0 || !is_valid {
                    return Err(FAULT);
                }
            }
            ReadSegmentBase(segment) => {
                let base = self.read_varnode(self.segment_bases[(segment - FS) as usize]) as u64;
                self.write_general(decoded.rm() as usize, decoded.operand_size.max(4), base);
            }
            WriteSegmentBase(segment) => {
                let base = self.read_general(decoded.rm() as usize, decoded.operand_size.max(4));
                self.write_varnode(self.segment_bases[(segment - FS) as usize], base as u128);
            }
            ReadControl(number) => {
                let value = match number {
                    0 => CR0,
                    4 => 0x5_0200,
                    _ => 0,
                };
                self.write_general(decoded.rm() as usize, if self.is_64bit { 8 } else { 4 }, value);
            }
            ReadDebug(number) => {
                let value = match number {
                    4 | 6 => 0xFFFF_0FF0,
                    5 | 7 => 0x400,
                    _ => 0,
                };
                self.write_general(decoded.rm() as usize, if self.is_64bit { 8 } else { 4 }, value);
            }
            MoveToSegment(segment) => {
                if segment == CS || segment > GS {
                    return Err(EngineExit::InvalidInstruction);
                }
                let selector = self.read_operand(decoded, 2)?;
                self.load_segment(segment, selector as u16)?;
            }
            PopSegment(segment) => {
                let size = decoded.stack_size();
                let stack = self.read_general(STACK_POINTER, self.general[STACK_POINTER].size);
                let selector = self.guest_read_integer(stack, size)?;
                self.load_segment(segment, selector as u16)?;
                self.write_varnode(self.general[STACK_POINTER], stack.wrapping_add(size as u64) as u128);
            }
            LoadFarPointer(segment) => {
                let (selector, offset) = self.read_far_pointer(decoded)?;
                self.load_segment(segment, selector)?;
                self.write_general(decoded.reg_index() as usize, decoded.operand_size, offset);
            }
            LoadAccessRights | LoadLimit | VerifyRead | VerifyWrite => {
                let selector = self.read_operand(decoded, 2)? as u16;
                let descriptor = self.read_accessible_descriptor(selector)?;
                let value = descriptor.and_then(|d| inspect_descriptor(instruction, d));
                self.write_zero_flag(value.is_some());
                if let (LoadAccessRights | LoadLimit, Some(value)) = (instruction, value) {
                    self.write_general(decoded.reg_index() as usize, decoded.operand_size, value as u64);
                }
            }
            FarJump | FarCall => {
                let (selector, offset) = self.read_far_pointer(decoded)?;
                let selector = self.check_code_segment(selector)?;
                let size = decoded.operand_size;
                if instruction == FarCall {
                    let stack = self.read_general(STACK_POINTER, self.general[STACK_POINTER].size);
                    let segment = self.read_varnode(self.segments[CS as usize]) as u64;
                    self.guest_write_integer(stack.wrapping_sub(size as u64), size, segment)?;
                    let stack = stack.wrapping_sub(2 * size as u64);
                    self.guest_write_integer(stack, size, next)?;
                    self.write_varnode(self.general[STACK_POINTER], stack as u128);
                }
                self.write_varnode(self.segments[CS as usize], selector as u128);
                return Ok(Some(truncate(offset, size)));
            }
            FarReturn | InterruptReturn => return self.return_far(instruction, decoded).map(Some),
            Bound => {
                if !decoded.is_memory() {
                    return Err(EngineExit::InvalidInstruction);
                }
                let size = decoded.operand_size;
                let address = self.get_operand_address(decoded);
                let extend = |value: u64| if size == 2 { value as i16 as i64 } else { value as i32 as i64 };
                let lower = extend(self.guest_read_integer(address, size)?);
                let upper = extend(self.guest_read_integer(address.wrapping_add(size as u64), size)?);
                let index = extend(self.read_general(decoded.reg_index() as usize, size));
                if index < lower || index > upper {
                    return Err(EngineExit::Interrupt(BOUND_RANGE));
                }
            }
            StoreGdt | StoreIdt => {
                let table = if instruction == StoreGdt { self.gdtr } else { self.idtr };
                let address = self.get_operand_address(decoded);
                self.guest_write_integer(address, 2, table.limit as u64)?;
                let is_short = decoded.has_operand_prefix && !self.is_64bit;
                let base = if is_short { table.base & 0xFF_FFFF } else { table.base };
                self.guest_write_integer(address.wrapping_add(2), if self.is_64bit { 8 } else { 4 }, base)?;
            }
            LoadGdt | LoadIdt => {
                let address = self.get_operand_address(decoded);
                let limit = self.guest_read_integer(address, 2)? as u32;
                let base =
                    self.guest_read_integer(address.wrapping_add(2), if self.is_64bit { 8 } else { 4 })?;
                if instruction == LoadGdt { self.set_gdtr(base, limit) } else { self.set_idtr(base, limit) }
            }
            StoreLdt | StoreTask | StoreMachineStatus => {
                let value = if instruction == StoreMachineStatus { CR0 } else { 0 };
                if decoded.is_memory() {
                    let address = self.get_operand_address(decoded);
                    self.guest_write_integer(address, 2, value)?;
                } else {
                    // In 32-bit code, `smsw` keeps the upper half of the register.
                    let keeps_half = instruction == StoreMachineStatus && !self.is_64bit;
                    let size = if keeps_half { 2 } else { decoded.operand_size };
                    self.write_general(decoded.rm() as usize, size, value);
                }
            }
            SaveX87State => {
                let address = self.get_operand_address(decoded);
                self.save_x87_environment(address, decoded)?;
                if decoded.opcode == 0xDD {
                    let start = address.wrapping_add(environment_size(decoded));
                    self.save_x87_registers(start, 10)?;
                    self.x87.reset(&mut self.vm.cpu);
                } else {
                    self.x87.mask_exceptions(&mut self.vm.cpu);
                }
            }
            RestoreX87State => {
                let address = self.get_operand_address(decoded);
                let environment = self.load_x87_environment(address, decoded)?;
                let mut registers = None;
                if decoded.opcode == 0xDD {
                    let start = address.wrapping_add(environment_size(decoded));
                    registers = Some(self.load_x87_registers(start, 10)?);
                }
                let [control, status, tags] = environment;
                self.write_x87_state(control, status, tags, registers);
            }
            SaveFloatState => self.save_float_state(decoded)?,
            RestoreFloatState => self.restore_float_state(decoded)?,
            Random => {
                let value = self.get_random_value();
                self.write_general(decoded.rm() as usize, decoded.operand_size, value);
                self.write_flags(self.read_flags() & !ARITHMETIC_FLAGS | CARRY_FLAG);
            }
            CompareExchange16 => self.compare_and_exchange(decoded)?,
            MaskedMove => self.move_masked(decoded)?,
            SaveExtendedState => self.save_extended_state(decoded)?,
            RestoreExtendedState => self.restore_extended_state(decoded)?,
        }
        Ok(None)
    }

    fn is_counter_zero(&self, decoded: &Decoded) -> bool {
        self.read_general(COUNTER, decoded.address_size) == 0
    }

    fn write_data_and_accumulator(&mut self, value: u64) {
        self.write_general(ACCUMULATOR, 4, value & 0xFFFF_FFFF);
        self.write_general(DATA, 4, value >> 32);
    }

    /// Run `retf` or `iret`. Return the new PC.
    fn return_far(&mut self, instruction: SystemInstruction, decoded: &Decoded) -> Result<u64, EngineExit> {
        let is_interrupt = instruction == SystemInstruction::InterruptReturn;
        let size = decoded.operand_size;
        let mut stack = self.read_general(STACK_POINTER, self.general[STACK_POINTER].size);
        let mut pop = |engine: &mut Self| {
            let value = engine.guest_read_integer(stack, size)?;
            stack = stack.wrapping_add(size as u64);
            Ok(value)
        };
        let target = pop(self)?;
        let selector = pop(self)? as u16;
        let flags = if is_interrupt { Some(pop(self)?) } else { None };
        let descriptor = self.guest_read_descriptor(selector)?.ok_or(FAULT)?;
        let level = selector & 3;
        let is_code = descriptor.has(CODE) && descriptor.has(NOT_SYSTEM);
        let is_allowed = if descriptor.has(CONFORMING) {
            descriptor.level() <= level
        } else {
            descriptor.level() == level
        };
        if !is_code || !is_allowed || level < self.privilege_level() {
            return Err(FAULT);
        }
        if !descriptor.has(PRESENT) {
            return Err(EngineExit::Interrupt(SEGMENT_NOT_PRESENT));
        }
        let released = if is_interrupt { 0 } else { decoded.immediate as u16 as u64 };
        stack = stack.wrapping_add(released);
        let mut new_stack = None;
        if level != self.privilege_level() || is_interrupt && self.is_64bit {
            let mut pop = |engine: &mut Self| {
                let value = engine.guest_read_integer(stack, size)?;
                stack = stack.wrapping_add(size as u64);
                Ok(value)
            };
            let pointer = pop(self)?;
            let segment = pop(self)? as u16;
            let is_same_level = segment & 3 == level || is_null(segment);
            let descriptor = if is_same_level { self.guest_read_descriptor(segment)? } else { None };
            let is_valid = match descriptor {
                _ if is_null(segment) => self.is_64bit && level != 3,
                Some(descriptor) => {
                    let is_data = descriptor.has(NOT_SYSTEM) && !descriptor.has(CODE);
                    is_data && descriptor.has(READABLE_OR_WRITABLE) && descriptor.level() == level
                }
                None => false,
            };
            if !is_valid {
                return Err(FAULT);
            }
            new_stack = Some((segment, pointer.wrapping_add(released)));
        }
        if let Some((segment, pointer)) = new_stack {
            self.write_varnode(self.segments[SS as usize], segment as u128);
            stack = pointer;
            self.clear_inner_segments(level);
        }
        self.write_varnode(self.segments[CS as usize], selector as u128);
        self.write_varnode(self.general[STACK_POINTER], stack as u128);
        if let Some(flags) = flags {
            let mask = if size == 2 { 0x7FD5 } else { 0x25_7FD5 };
            let old = self.read_flags();
            self.write_flags(old & !mask | flags & mask);
        }
        Ok(truncate(target, size))
    }

    /// Clear the data segments that a less privileged level cannot use, after a return to it.
    fn clear_inner_segments(&mut self, level: u16) {
        for segment in [ES, DS, FS, GS] {
            let selector = self.read_varnode(self.segments[segment as usize]) as u16;
            let Some(descriptor) = self.read_descriptor(selector) else { continue };
            if descriptor.level() < level && !(descriptor.has(CODE) && descriptor.has(CONFORMING)) {
                self.write_varnode(self.segments[segment as usize], 0);
                if segment >= FS {
                    self.write_varnode(self.segment_bases[(segment - FS) as usize], 0);
                }
            }
        }
    }

    fn save_x87_environment(&mut self, address: u64, decoded: &Decoded) -> Result<(), EngineExit> {
        let x87 = self.x87;
        let read = |engine: &Self, register| engine.read_varnode(register) as u64;
        let (control, status) = (read(self, x87.control), read(self, x87.status));
        let (instruction, data) = (read(self, x87.instruction_pointer), read(self, x87.data_pointer));
        let (code, segment) = (read(self, x87.code_selector), read(self, x87.data_selector));
        let tags = x87.compute_tags(&self.vm.cpu) as u64;
        let size = if decoded.operand_size == 2 { 2 } else { 4 };
        // The processor sets the reserved upper halves.
        let [control, status, tags, segment] =
            [control, status, tags, segment].map(|word| 0xFFFF_0000 | word);
        for (i, value) in [control, status, tags, instruction, code, data, segment].into_iter().enumerate() {
            self.guest_write_integer(address.wrapping_add(i as u64 * size as u64), size, value)?;
        }
        Ok(())
    }

    /// Read the control word, the status word and the tags of an environment.
    fn load_x87_environment(&mut self, address: u64, decoded: &Decoded) -> Result<[u16; 3], EngineExit> {
        let stride = if decoded.operand_size == 2 { 2 } else { 4 };
        let mut words = [0; 3];
        for (i, word) in words.iter_mut().enumerate() {
            *word = self.guest_read_integer(address.wrapping_add(i as u64 * stride), 2)? as u16;
        }
        Ok(words)
    }

    /// Write the registers, from the top of the stack, with `stride` bytes for each.
    fn save_x87_registers(&mut self, address: u64, stride: u64) -> Result<(), EngineExit> {
        let top = self.read_x87_top();
        for i in 0..8 {
            let value = self.x87.read_register(&self.vm.cpu, top + i);
            let at = address.wrapping_add(i as u64 * stride);
            self.guest_write_integer(at, 8, value.significand())?;
            self.guest_write_integer(at.wrapping_add(8), 2, value.high() as u64)?;
        }
        Ok(())
    }

    fn load_x87_registers(&mut self, address: u64, stride: u64) -> Result<[F80; 8], EngineExit> {
        let mut registers = [F80::ZERO; 8];
        for (i, register) in registers.iter_mut().enumerate() {
            let at = address.wrapping_add(i as u64 * stride);
            let significand = self.guest_read_integer(at, 8)?;
            *register = F80::new(self.guest_read_integer(at.wrapping_add(8), 2)? as u16, significand);
        }
        Ok(registers)
    }

    fn write_x87_state(&mut self, control: u16, status: u16, tags: u16, registers: Option<[F80; 8]>) {
        let x87 = self.x87;
        x87.write_control(&mut self.vm.cpu, control);
        let status = x87::summarize_errors(status, control);
        self.write_varnode(x87.status, status as u128);
        x87.write_tags(&mut self.vm.cpu, tags);
        let top = self.read_x87_top();
        for (i, value) in registers.into_iter().flatten().enumerate() {
            x87.write_register(&mut self.vm.cpu, top + i, value);
        }
    }

    /// Write the x87 part of the area of `fxsave` and `xsave`.
    fn save_x87_area(&mut self, address: u64) -> Result<(), EngineExit> {
        let x87 = self.x87;
        let tags = self.read_varnode(x87.tags) as u16;
        let valid = (0..8).filter(|i| tags >> (2 * i) & 3 == 0).fold(0, |valid, i| valid | 1 << i);
        let (control, status) = (self.read_varnode(x87.control) as u64, self.read_varnode(x87.status) as u64);
        for (offset, size, value) in [(0, 2, control), (2, 2, status), (4, 2, valid), (8, 8, 0), (16, 8, 0)] {
            self.guest_write_integer(address.wrapping_add(offset), size, value)?;
        }
        self.save_x87_registers(address.wrapping_add(32), 16)
    }

    /// Write MXCSR and the SSE registers.
    fn save_sse_area(&mut self, address: u64) -> Result<(), EngineExit> {
        let mxcsr = self.read_varnode(self.mxcsr) as u64;
        self.guest_write_integer(address.wrapping_add(24), 4, mxcsr)?;
        self.guest_write_integer(address.wrapping_add(28), 4, MXCSR_MASK as u64)?;
        for (i, register) in self.xmm.clone().into_iter().enumerate() {
            let value = self.read_varnode(register);
            let at = address.wrapping_add(160 + 16 * i as u64);
            self.guest_write_integer(at, 8, value as u64)?;
            self.guest_write_integer(at.wrapping_add(8), 8, (value >> 64) as u64)?;
        }
        Ok(())
    }

    fn load_x87_words(&mut self, address: u64) -> Result<[u16; 3], EngineExit> {
        let mut words = [0; 3];
        for (i, word) in words.iter_mut().enumerate() {
            *word = self.guest_read_integer(address.wrapping_add(2 * i as u64), 2)? as u16;
        }
        Ok(words)
    }

    fn write_x87_area(&mut self, [control, status, valid]: [u16; 3], registers: [F80; 8]) {
        let tags = (0..8).filter(|i| valid >> i & 1 == 0).fold(0, |tags, i| tags | 3 << (2 * i));
        self.write_x87_state(control, status, tags, Some(registers));
    }

    fn load_sse_registers(&mut self, address: u64) -> Result<Vec<u128>, EngineExit> {
        let mut vectors = Vec::with_capacity(self.xmm.len());
        for i in 0..self.xmm.len() {
            let at = address.wrapping_add(160 + 16 * i as u64);
            let low = self.guest_read_integer(at, 8)? as u128;
            vectors.push((self.guest_read_integer(at.wrapping_add(8), 8)? as u128) << 64 | low);
        }
        Ok(vectors)
    }

    fn write_sse_state(&mut self, mxcsr: u64, vectors: Vec<u128>) {
        self.write_varnode(self.mxcsr, mxcsr as u128);
        for (i, value) in vectors.into_iter().enumerate() {
            self.write_varnode(self.xmm[i], value);
        }
    }

    /// Get the address of the operand, which must be a multiple of `alignment`.
    fn get_aligned_address(&self, decoded: &Decoded, alignment: u64) -> Result<u64, EngineExit> {
        let address = self.get_operand_address(decoded);
        if address.is_multiple_of(alignment) { Ok(address) } else { Err(FAULT) }
    }

    fn save_float_state(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let address = self.get_aligned_address(decoded, 16)?;
        self.save_x87_area(address)?;
        self.save_sse_area(address)
    }

    fn restore_float_state(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let address = self.get_aligned_address(decoded, 16)?;
        let words = self.load_x87_words(address)?;
        let registers = self.load_x87_registers(address.wrapping_add(32), 16)?;
        let mxcsr = self.guest_read_integer(address.wrapping_add(24), 4)?;
        let vectors = self.load_sse_registers(address)?;
        self.write_x87_area(words, registers);
        self.write_sse_state(mxcsr, vectors);
        Ok(())
    }

    fn compare_and_exchange(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let address = self.get_aligned_address(decoded, 16)?;
        let mut old = [0; 2];
        for (i, half) in old.iter_mut().enumerate() {
            *half = self.guest_read_integer(address.wrapping_add(8 * i as u64), 8)?;
        }
        let get = |engine: &Self, indexes: [usize; 2]| indexes.map(|index| engine.read_general(index, 8));
        let is_equal = get(self, [ACCUMULATOR, DATA]) == old;
        let stored = if is_equal { get(self, [BASE, COUNTER]) } else { old };
        for (i, half) in stored.into_iter().enumerate() {
            self.guest_write_integer(address.wrapping_add(8 * i as u64), 8, half)?;
        }
        if !is_equal {
            self.write_general(ACCUMULATOR, 8, old[0]);
            self.write_general(DATA, 8, old[1]);
        }
        self.write_zero_flag(is_equal);
        Ok(())
    }

    /// Store the bytes of a vector whose mask byte has its highest bit set.
    fn move_masked(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let is_mmx = !decoded.has_operand_prefix;
        let get = |engine: &Self, index: u8| {
            let register = if is_mmx {
                engine.x87.registers[index as usize & 7].truncate(8)
            } else {
                engine.xmm[index as usize]
            };
            engine.read_varnode(register).to_le_bytes()
        };
        let (values, mask) = (get(self, decoded.reg_index()), get(self, decoded.rm()));
        let offset = self.read_general(DESTINATION_INDEX, decoded.address_size);
        let address = self.get_linear_address(offset, decoded);
        for i in (0..if is_mmx { 8 } else { 16 }).filter(|i| mask[*i] & 0x80 != 0) {
            self.guest_write(address.wrapping_add(i as u64), &values[i..=i])?;
        }
        if is_mmx {
            let status = self.read_varnode(self.x87.status) & !x87::TOP_MASK as u128;
            self.write_varnode(self.x87.status, status);
            self.write_varnode(self.x87.tags, 0);
        }
        Ok(())
    }

    /// Run `xsave`. EAX tells which parts to save.
    fn save_extended_state(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let address = self.get_aligned_address(decoded, 64)?;
        let parts = self.read_general(ACCUMULATOR, 4) & EXTENDED_STATE;
        if parts & X87_PART != 0 {
            self.save_x87_area(address)?;
        }
        if parts & SSE_PART != 0 {
            self.save_sse_area(address)?;
        }
        let header = address.wrapping_add(512);
        let saved = self.guest_read_integer(header, 8)?;
        self.guest_write_integer(header, 8, saved | parts)
    }

    /// Run `xrstor`. EAX tells which parts to load. A part that is not in the area gets its initial state.
    fn restore_extended_state(&mut self, decoded: &Decoded) -> Result<(), EngineExit> {
        let address = self.get_aligned_address(decoded, 64)?;
        let parts = self.read_general(ACCUMULATOR, 4) & EXTENDED_STATE;
        let header = address.wrapping_add(512);
        let saved = self.guest_read_integer(header, 8)?;
        if saved & !EXTENDED_STATE != 0 {
            return Err(FAULT);
        }
        for offset in [8, 16] {
            if self.guest_read_integer(header.wrapping_add(offset), 8)? != 0 {
                return Err(FAULT);
            }
        }
        let mut x87 = None;
        if parts & saved & X87_PART != 0 {
            let words = self.load_x87_words(address)?;
            x87 = Some((words, self.load_x87_registers(address.wrapping_add(32), 16)?));
        }
        let mut sse = None;
        if parts & SSE_PART != 0 {
            let mxcsr = self.guest_read_integer(address.wrapping_add(24), 4)?;
            let is_saved = saved & SSE_PART != 0;
            let vectors = if is_saved { self.load_sse_registers(address)? } else { vec![0; self.xmm.len()] };
            sse = Some((mxcsr, vectors));
        }
        if parts & X87_PART != 0 {
            self.x87.reset(&mut self.vm.cpu);
            let (words, registers) = x87.unwrap_or(([0x37F, 0, 0], [F80::ZERO; 8]));
            self.write_x87_area(words, registers);
        }
        if let Some((mxcsr, vectors)) = sse {
            self.write_sse_state(mxcsr, vectors);
        }
        Ok(())
    }
}

fn truncate(value: u64, size: u8) -> u64 {
    value & u64::MAX >> (64 - 8 * size as u32)
}

fn environment_size(decoded: &Decoded) -> u64 {
    if decoded.operand_size == 2 { 14 } else { 28 }
}

/// Check a descriptor for a load of a segment register at a privilege level.
fn check_segment(segment: u8, selector: u16, descriptor: Descriptor, level: u16) -> Result<(), EngineExit> {
    let is_code = descriptor.has(CODE);
    let is_allowed = descriptor.has(READABLE_OR_WRITABLE);
    if !descriptor.has(NOT_SYSTEM) || is_code && !is_allowed {
        return Err(FAULT);
    }
    if segment == SS && (is_code || !is_allowed || selector & 3 != level || descriptor.level() != level) {
        return Err(FAULT);
    }
    let is_conforming = is_code && descriptor.has(CONFORMING);
    if segment != SS && !is_conforming && descriptor.level() < level.max(selector & 3) {
        return Err(FAULT);
    }
    if !descriptor.has(PRESENT) {
        return Err(EngineExit::Interrupt(SEGMENT_NOT_PRESENT));
    }
    Ok(())
}

/// Get what `lar` and `lsl` read from a descriptor, or whether `verr` and `verw` allow the access.
fn inspect_descriptor(instruction: SystemInstruction, descriptor: Descriptor) -> Option<u32> {
    let is_system = !descriptor.has(NOT_SYSTEM);
    let is_code = descriptor.has(CODE);
    let is_allowed = descriptor.has(READABLE_OR_WRITABLE);
    let kind = descriptor.system_type();
    match instruction {
        SystemInstruction::LoadAccessRights => {
            let is_valid = !is_system || matches!(kind, 1..=5 | 9 | 11 | 12);
            is_valid.then_some((descriptor.0 >> 32) as u32 & 0xF0_FF00)
        }
        SystemInstruction::LoadLimit => {
            let is_valid = !is_system || matches!(kind, 1..=3 | 9 | 11);
            is_valid.then(|| descriptor.limit())
        }
        SystemInstruction::VerifyRead => (!is_system && (!is_code || is_allowed)).then_some(0),
        _ => (!is_system && !is_code && is_allowed).then_some(0),
    }
}

/// Get EAX, EBX, ECX and EDX of `cpuid`. The values are those of QEMU's Haswell-like model without AVX, and leaf 1
/// tells that no hypervisor is present.
fn get_cpuid(leaf: u32, subleaf: u32) -> [u32; 4] {
    let leaf = match leaf {
        0x0..=0xd | 0x8000_0000..=0x8000_0008 => leaf,
        0x4000_0000 | 0x4000_0001 => return [0; 4],
        _ => 0xd,
    };
    match (leaf, subleaf) {
        (0x0, _) => [0xd, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
        (0x1, _) => [0x306c4, 0x800, 0x4ed8_2203, 0x78b_fbfd],
        (0x2, _) => [0x1, 0, 0, 0x2c_307d],
        (0x4, 0) => [0x121, 0x1c0_003f, 0x3f, 0x1],
        (0x4, 1) => [0x122, 0x1c0_003f, 0x3f, 0x1],
        (0x4, 2) => [0x143, 0x3c0_003f, 0xfff, 0x1],
        (0x5, _) => [0, 0, 0x3, 0],
        (0x6, _) => [0x4, 0, 0, 0],
        (0x7, 0) => [0, 0x389, 0, 0],
        (0xd, 0) => [0x7, 0x240, 0x340, 0],
        (0xd, 1) => [0x1, 0, 0, 0],
        (0xd, 2) => [0x100, 0x240, 0, 0],
        (0x8000_0000, _) => [0x8000_0008, 0x756e_6547, 0x6c65_746e, 0x4965_6e69],
        (0x8000_0001, _) => [0x306c4, 0, 0x21, 0x2810_0800],
        (0x8000_0002, _) => [0x6574_6e49, 0x6f43_206c, 0x5020_6572, 0x6563_6f72],
        (0x8000_0003, _) => [0x726f_7373, 0x6148_2820, 0x6c65_7773, 0x296c],
        (0x8000_0005, _) => [0x1ff_01ff, 0x1ff_01ff, 0x4002_0140, 0x4002_0140],
        (0x8000_0006, _) => [0, 0x4200_4200, 0x200_8140, 0],
        (0x8000_0008, _) => [0x3028, 0, 0, 0],
        _ => [0; 4],
    }
}
