//! The CPU engine of the emulator: guest memory, registers, and a run loop that stops for each event.
//!
//! `start` runs guest code until something happens that the emulator must handle, and returns it as an `EngineExit`.
//! The emulator handles the event and calls `resume`. The engine calls no code of the emulator.
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow};
use icicle_cpu::{ValueSource, mem::perm};
use pcode::VarNode;

use super::{
    softfloat::F80,
    system::{DEBUG_EXCEPTION, DIVIDE_ERROR, GENERAL_PROTECTION, Progress},
    vm::{AccessWatch, CodeEntry, CodeRange, Vm, VmExit, overlaps_sorted},
    x87::X87,
};
use crate::{
    common::{self, InvalidAccess},
    winenv::arch,
};

/// The number of instructions between two checks of the timeout.
const FUEL_CHUNK: u64 = 1 << 20;

/// The number of ticks of the time stamp counter in a second. An instruction takes one tick, so that a guest gets the
/// same values in each run.
pub const TSC_FREQUENCY: u64 = 1_000_000_000;

/// The control words that Windows gives to a new thread. The x87 unit rounds to 53 bits.
const INITIAL_X87_CONTROL: u128 = 0x27F;
const INITIAL_MXCSR: u128 = 0x1F80;

const MSR_TSC: u32 = 0x10;
/// The extended feature enable register, and its bits for active 64-bit mode.
const MSR_EFER: u32 = 0xC000_0080;
const LONG_MODE: u64 = 0x500;
const MSR_FS_BASE: u32 = 0xC000_0100;
const MSR_GS_BASE: u32 = 0xC000_0101;

/// Why guest code stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineExit {
    /// The guest ran the number of instructions that the caller asked for.
    Count,
    Timeout,
    /// Another thread set the exit event.
    ExitEvent,
    /// A memory access failed. The PC is at the instruction, or at `address` for a fetch.
    InvalidMemory {
        access: InvalidAccess,
        address: u64,
        size: u32,
        value: u64,
    },
    /// A software interrupt, with the PC after the instruction, or a processor exception, with the PC at the
    /// instruction. For the debug exception, the PC is after the instruction that ran with the trap flag.
    Interrupt(u32),
    InvalidInstruction,
    /// An `in` instruction. The caller must call `finish_in` to continue after it.
    In {
        port: u32,
        size: u32,
    },
    /// An `out` instruction. The caller must call `skip_instruction` to continue after it.
    Out {
        port: u32,
        size: u32,
        value: u32,
    },
    /// A `syscall` instruction. The caller must call `skip_instruction` to continue after it.
    Syscall,
    Sysenter,
    /// A `hlt` instruction ran. The PC is after it.
    Halt,
    /// The PC is at a privileged instruction, see `set_user_mode`.
    PrivilegedInstruction,
    /// The PC is in a range of `set_code_stops`.
    Code {
        address: u64,
    },
    /// The guest is about to access mapped memory, see `set_access_stops` and `watch_accesses`.
    Access {
        is_write: bool,
        address: u64,
        size: u32,
        value: u64,
    },
    /// The guest is about to write to a range of `watch_writes`.
    WatchedWrite {
        address: u64,
        size: u32,
    },
    /// The guest goes from other code into a range of `set_block_stops`.
    WatchedBlock {
        address: u64,
    },
    /// The guest goes into a range of `set_code_ranges`.
    EnteredRange {
        address: u64,
    },
    /// The guest is about to run new code, see `track_new_code`.
    NewCode {
        address: u64,
    },
    /// The engine cannot run the instruction at the PC.
    Unsupported(u32),
}

/// A mapped range of the engine. `end` is inclusive, and `perms` are the bits of `common`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub begin: u64,
    pub end: u64,
    pub perms: u32,
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct DescriptorTable {
    pub base: u64,
    pub limit: u32,
}

pub struct EmuEngine {
    pub(super) vm: Vm,
    pub(super) is_64bit: bool,
    /// Whether a privileged instruction stops the guest.
    pub(super) is_user_mode: bool,
    registers: HashMap<arch::Register, VarNode>,
    /// The general purpose registers by number, in their full size.
    pub(super) general: Vec<VarNode>,
    flags: Vec<(u32, VarNode)>,
    pub(super) segments: [VarNode; 6],
    pub(super) segment_bases: [VarNode; 2],
    pub(super) x87: X87,
    pub(super) mxcsr: VarNode,
    pub(super) xmm: Vec<VarNode>,
    pub(super) gdtr: DescriptorTable,
    pub(super) idtr: DescriptorTable,
    msrs: HashMap<u32, u64>,
    tsc_offset: u64,
    /// The state of the generator for `rdrand` and `rdseed`.
    random_state: u64,
    exit_event: Option<Arc<AtomicBool>>,
    code_stops: Vec<(u64, u64)>,
    block_stops: Vec<(u64, u64)>,
    pub(super) stops_at_accesses: bool,
    /// Whether the guest stops when the current instruction ends.
    stops_after_instruction: bool,
    /// Whether the trap flag was set at the start of the current instruction.
    pub(super) traps: bool,
    /// Whether the caller ended an instruction that ran with the trap flag.
    pub(super) is_trap_pending: bool,
    remaining: u64,
    deadline: Option<Instant>,
    /// The address of the last `Code` exit, until the instruction there runs.
    reported_code: Option<u64>,
    /// The address of the last `WatchedBlock` exit, until the block there runs.
    reported_block: Option<u64>,
    /// The instruction that ran before the PC. The caller can change it, for code that the engine does not run.
    pub previous_address: u64,
    pub(super) progress: Progress,
}

fn to_native_perms(perms: u32) -> u8 {
    let mut native = 0;
    for (bit, native_bit) in [
        (common::PERM_MEM_READ, perm::READ),
        (common::PERM_MEM_WRITE, perm::WRITE),
        (common::PERM_MEM_EXEC, perm::EXEC),
    ] {
        if perms & bit != 0 {
            native |= native_bit;
        }
    }
    native
}

fn from_native_perms(native: u8) -> u32 {
    let mut perms = 0;
    for (bit, native_bit) in [
        (common::PERM_MEM_READ, perm::READ),
        (common::PERM_MEM_WRITE, perm::WRITE),
        (common::PERM_MEM_EXEC, perm::EXEC),
    ] {
        if native & native_bit != 0 {
            perms |= bit;
        }
    }
    perms
}

/// The segment registers by number.
const SEGMENT_REGISTERS: [arch::Register; 6] = [
    arch::X86_REG_ES,
    arch::X86_REG_CS,
    arch::X86_REG_SS,
    arch::X86_REG_DS,
    arch::X86_REG_FS,
    arch::X86_REG_GS,
];

/// Join the ranges that overlap. The result is in the order of the addresses.
fn merge_ranges(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut merged: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (begin, end) in ranges {
        match merged.last_mut() {
            Some(last) if begin <= last.1 => last.1 = last.1.max(end),
            _ => merged.push((begin, end)),
        }
    }
    merged
}

impl EmuEngine {
    /// Create the engine for 32-bit or 64-bit x86.
    pub fn new(is_64bit: bool) -> Result<Self> {
        let vm = Vm::new(is_64bit)?;
        let sleigh = &vm.cpu.arch.sleigh;
        let get = |name: &str| sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"));
        let mut registers = HashMap::new();
        let names32 = [
            (arch::X86_REG_EAX, "EAX"),
            (arch::X86_REG_EBX, "EBX"),
            (arch::X86_REG_ECX, "ECX"),
            (arch::X86_REG_EDX, "EDX"),
            (arch::X86_REG_ESI, "ESI"),
            (arch::X86_REG_EDI, "EDI"),
            (arch::X86_REG_ESP, "ESP"),
            (arch::X86_REG_EBP, "EBP"),
            (arch::X86_REG_XMM0, "XMM0"),
            (arch::X86_REG_XMM1, "XMM1"),
            (arch::X86_REG_XMM2, "XMM2"),
            (arch::X86_REG_XMM3, "XMM3"),
            (arch::X86_REG_XMM4, "XMM4"),
            (arch::X86_REG_MXCSR, "MXCSR"),
            (arch::X86_REG_ES, "ES"),
            (arch::X86_REG_CS, "CS"),
            (arch::X86_REG_SS, "SS"),
            (arch::X86_REG_DS, "DS"),
            (arch::X86_REG_FS, "FS"),
            (arch::X86_REG_GS, "GS"),
        ];
        let names64 = [
            (arch::AMD64_REG_RAX, "RAX"),
            (arch::AMD64_REG_RBX, "RBX"),
            (arch::AMD64_REG_RCX, "RCX"),
            (arch::AMD64_REG_RDX, "RDX"),
            (arch::AMD64_REG_RSI, "RSI"),
            (arch::AMD64_REG_RDI, "RDI"),
            (arch::AMD64_REG_RSP, "RSP"),
            (arch::AMD64_REG_RBP, "RBP"),
            (arch::AMD64_REG_R8, "R8"),
            (arch::AMD64_REG_R9, "R9"),
            (arch::AMD64_REG_R10, "R10"),
            (arch::AMD64_REG_R11, "R11"),
            (arch::AMD64_REG_R12, "R12"),
            (arch::AMD64_REG_R13, "R13"),
            (arch::AMD64_REG_R14, "R14"),
            (arch::AMD64_REG_R15, "R15"),
        ];
        for (register, name) in names32.iter().chain(if is_64bit { &names64[..] } else { &[] }) {
            registers.insert(*register, get(name)?);
        }
        let general = if is_64bit {
            ["RAX", "RCX", "RDX", "RBX", "RSP", "RBP", "RSI", "RDI"]
                .into_iter()
                .chain(["R8", "R9", "R10", "R11", "R12", "R13", "R14", "R15"])
                .map(get)
                .collect::<Result<Vec<_>>>()?
        } else {
            ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"]
                .into_iter()
                .map(get)
                .collect::<Result<_>>()?
        };
        let flags = [
            (0, "CF"),
            (2, "PF"),
            (4, "AF"),
            (6, "ZF"),
            (7, "SF"),
            (8, "TF"),
            (9, "IF"),
            (10, "DF"),
            (11, "OF"),
            (12, "IOPL"),
            (14, "NT"),
            (16, "RF"),
            (17, "VM"),
            (18, "AC"),
            (19, "VIF"),
            (20, "VIP"),
            (21, "ID"),
        ]
        .into_iter()
        .map(|(bit, name)| Ok((bit, get(name)?)))
        .collect::<Result<_>>()?;
        let mut segments = [VarNode::NONE; 6];
        for (segment, name) in segments.iter_mut().zip(["ES", "CS", "SS", "DS", "FS", "GS"]) {
            *segment = get(name)?;
        }
        let xmm =
            (0..if is_64bit { 16 } else { 8 }).map(|i| get(&format!("XMM{i}"))).collect::<Result<_>>()?;
        let mxcsr = get("MXCSR")?;
        let segment_bases = [get("FS_OFFSET")?, get("GS_OFFSET")?];
        let mut engine = Self {
            registers,
            general,
            flags,
            segments,
            segment_bases,
            x87: vm.x87(),
            mxcsr,
            xmm,
            is_64bit,
            is_user_mode: false,
            gdtr: DescriptorTable::default(),
            idtr: DescriptorTable::default(),
            msrs: if is_64bit { HashMap::from([(MSR_EFER, LONG_MODE)]) } else { HashMap::new() },
            tsc_offset: 0,
            random_state: 0,
            exit_event: None,
            code_stops: Vec::new(),
            block_stops: Vec::new(),
            stops_at_accesses: false,
            stops_after_instruction: false,
            traps: false,
            is_trap_pending: false,
            remaining: 0,
            deadline: None,
            reported_code: None,
            reported_block: None,
            previous_address: 0,
            progress: Progress::default(),
            vm,
        };
        engine.reset_registers();
        Ok(engine)
    }

    /// Give the registers the values of a new Windows thread.
    pub fn reset_registers(&mut self) {
        for i in 0..self.general.len() {
            self.write_varnode(self.general[i], 0);
        }
        self.x87.reset(&mut self.vm.cpu);
        self.write_varnode(self.x87.control, INITIAL_X87_CONTROL);
        self.write_varnode(self.mxcsr, INITIAL_MXCSR);
        self.write_flags(2);
        self.set_pc(0);
    }

    /// Set the event that stops the guest when another thread sets it.
    pub fn set_exit_event(&mut self, event: Option<Arc<AtomicBool>>) {
        self.exit_event = event;
    }

    /// Stop the guest at each privileged instruction, or run these instructions.
    pub fn set_user_mode(&mut self, is_enabled: bool) {
        self.is_user_mode = is_enabled;
    }

    pub fn is_64bit(&self) -> bool {
        self.is_64bit
    }

    // Memory

    /// Map zeroed memory.
    pub fn mem_map(&mut self, base: u64, size: u64, perms: u32) -> Result<()> {
        if size == 0 || (base | size) & 0xfff != 0 {
            return Err(anyhow!("0x{base:x}+0x{size:x} is not a range of pages"));
        }
        self.vm.map(base, base + (size - 1), to_native_perms(perms))
    }

    /// Make mapped pages show the memory of the pages at `source`, as the views of a section do. Each view keeps its
    /// protection.
    pub fn share_pages(&mut self, address: u64, source: u64, size: u64) -> Result<()> {
        let is_mapped =
            |start: u64| start.checked_add(size - 1).is_some_and(|end| self.vm.is_mapped(start, end));
        if size == 0 || (address | source | size) & 0xfff != 0 || !is_mapped(address) || !is_mapped(source) {
            return Err(anyhow!("cannot share 0x{size:x} bytes of 0x{source:x} with 0x{address:x}"));
        }
        self.vm.share_pages(address, source, size);
        Ok(())
    }

    pub fn mem_unmap(&mut self, address: u64, size: u64) -> Result<()> {
        if size == 0 {
            return Ok(());
        }
        self.vm.unmap(address, address + (size - 1))
    }

    /// Change the protection of pages.
    pub fn mem_protect(&mut self, address: u64, size: u64, perms: u32) -> Result<()> {
        if size == 0 {
            return Ok(());
        }
        self.vm.protect(address, address + (size - 1), to_native_perms(perms))
    }

    /// Let the guest run the code of the page at `address`. The protection that `get_region` gives does not change.
    pub fn allow_execution(&mut self, address: u64) {
        self.vm.allow_execution(address & !0xfff);
    }

    /// Get the mapped regions that end at or after `start`, in address order.
    pub fn mem_regions(&self, start: u64) -> impl Iterator<Item = Region> + '_ {
        let regions = self.vm.regions();
        let first = regions.partition_point(|r| r.end < start);
        regions[first..].iter().map(|r| Region {
            begin: r.begin,
            end: r.end,
            perms: from_native_perms(r.perms),
        })
    }

    /// Get the mapped region that holds `address`.
    pub fn get_region(&self, address: u64) -> Option<Region> {
        let region = self.vm.region_at(address)?;
        Some(Region { begin: region.begin, end: region.end, perms: from_native_perms(region.perms) })
    }

    /// Write mapped memory, whatever its protection is.
    pub fn mem_write(&mut self, address: u64, data: &[u8]) -> Result<()> {
        if self.vm.write(address, data) {
            return Ok(());
        }
        Err(anyhow!("cannot write 0x{:x} bytes at 0x{address:x}: not mapped", data.len()))
    }

    /// Read mapped memory, whatever its protection is.
    pub fn mem_read_into(&mut self, address: u64, buffer: &mut [u8]) -> Result<()> {
        if buffer.is_empty() || self.vm.read(address, buffer) {
            return Ok(());
        }
        Err(anyhow!("cannot read 0x{:x} bytes at 0x{address:x}: not mapped", buffer.len()))
    }

    /// Get the address and the data of each page of a range that is not known to be zero, or None if a part of the
    /// range is not mapped.
    pub fn written_pages(&self, address: u64, size: u64) -> Option<impl Iterator<Item = (u64, &[u8])>> {
        let end = address.checked_add(size.checked_sub(1)?)?;
        self.vm.is_mapped(address, end).then(|| self.vm.written_pages(address, end))
    }

    /// Get the data of a mapped range in pieces, so that a large range needs no copy.
    pub fn mem_chunks(&self, address: u64, size: u64) -> impl Iterator<Item = &[u8]> {
        static ZEROS: [u8; 0x10000] = [0; 0x10000];
        let end = address + size;
        let mut next = address;
        let mut pages = self.written_pages(address, size).into_iter().flatten().peekable();
        std::iter::from_fn(move || {
            let gap = pages.peek().map_or(end, |(start, _)| *start) - next;
            let chunk = match gap {
                0 => pages.next()?.1,
                gap => &ZEROS[..gap.min(ZEROS.len() as u64) as usize],
            };
            next += chunk.len() as u64;
            Some(chunk)
        })
    }

    // Registers

    pub(super) fn read_varnode(&self, register: VarNode) -> u128 {
        self.vm.cpu.read_dynamic(register.into()).zxt()
    }

    pub(super) fn write_varnode(&mut self, register: VarNode, value: u128) {
        self.vm.cpu.write_trunc(register, value);
    }

    pub(super) fn read_flags(&self) -> u64 {
        let bits = self.flags.iter().map(|(bit, register)| (self.read_varnode(*register) as u64) << bit);
        bits.fold(2, |flags, bit| flags | bit)
    }

    pub(super) fn write_flags(&mut self, value: u64) {
        for i in 0..self.flags.len() {
            let (bit, register) = self.flags[i];
            let mask = if bit == 12 { 3 } else { 1 };
            self.write_varnode(register, (value >> bit & mask) as u128);
        }
    }

    pub(super) fn read_x87_top(&self) -> usize {
        (self.read_varnode(self.x87.status) >> 11 & 7) as usize
    }

    /// Read a register of up to 128 bits.
    ///
    /// Raises an error if the engine does not have the register.
    pub fn reg_read_wide(&self, register: arch::Register) -> Result<u128> {
        if let Some(varnode) = self.registers.get(&register) {
            return Ok(self.read_varnode(*varnode));
        }
        Ok(match register {
            arch::X86_REG_EIP | arch::AMD64_REG_RIP => self.pc() as u128,
            arch::X86_REG_EFLAGS => self.read_flags() as u128,
            arch::X86_REG_FPCW => self.read_varnode(self.x87.control),
            arch::X86_REG_FPSW => self.read_varnode(self.x87.status),
            arch::X86_REG_FPTAG => self.x87.compute_tags(&self.vm.cpu) as u128,
            arch::X86_REG_FP0..arch::X86_REG_FPCW => {
                self.x87.read_register(&self.vm.cpu, (register - arch::X86_REG_FP0) as usize).0
            }
            arch::X86_REG_GDTR => self.gdtr.base as u128,
            arch::X86_REG_IDTR => self.idtr.base as u128,
            arch::AMD64_REG_RAX..=arch::AMD64_REG_R15 => 0,
            _ => return Err(anyhow!("Unknown register: {register}")),
        })
    }

    /// Read the low 64 bits of a register.
    pub fn reg_read(&self, register: arch::Register) -> Result<u64> {
        Ok(self.reg_read_wide(register)? as u64)
    }

    pub fn reg_write_wide(&mut self, register: arch::Register, value: u128) -> Result<()> {
        self.vm.drop_suspended();
        self.progress = Progress::default();
        if let Some(segment) = SEGMENT_REGISTERS.iter().position(|segment| *segment == register) {
            if !self.set_segment(segment as u8, value as u16) {
                return Err(anyhow!(
                    "0x{value:x} is not a valid selector for the segment register {register}"
                ));
            }
            return Ok(());
        }
        if let Some(varnode) = self.registers.get(&register) {
            self.write_varnode(*varnode, value);
            return Ok(());
        }
        match register {
            arch::X86_REG_EIP | arch::AMD64_REG_RIP => self.set_pc(value as u64),
            arch::X86_REG_EFLAGS => self.write_flags(value as u64),
            arch::X86_REG_FPSW => self.write_varnode(self.x87.status, value),
            arch::X86_REG_FPCW => self.write_varnode(self.x87.control, value),
            arch::X86_REG_FPTAG => self.x87.write_tags(&mut self.vm.cpu, value as u16),
            arch::X86_REG_FP0..arch::X86_REG_FPCW => {
                let index = (register - arch::X86_REG_FP0) as usize;
                self.x87.write_register(&mut self.vm.cpu, index, F80(value));
            }
            _ => return Err(anyhow!("Unknown register: {register}")),
        }
        Ok(())
    }

    pub fn reg_write(&mut self, register: arch::Register, value: u64) -> Result<()> {
        self.reg_write_wide(register, value as u128)
    }

    /// Read a register by its name in the SLEIGH specification.
    pub fn read_named(&self, name: &str) -> Result<u128> {
        let register =
            self.vm.cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"))?;
        Ok(self.read_varnode(register))
    }

    /// Write a register by its name in the SLEIGH specification. `EFLAGS` writes the flags.
    pub fn write_named(&mut self, name: &str, value: u128) -> Result<()> {
        if name == "EFLAGS" {
            return self.reg_write_wide(arch::X86_REG_EFLAGS, value);
        }
        let register =
            self.vm.cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"))?;
        self.write_varnode(register, value);
        Ok(())
    }

    /// Set the base and the limit of the global descriptor table.
    pub fn set_gdtr(&mut self, base: u64, limit: u32) {
        self.gdtr = DescriptorTable { base, limit };
    }

    /// Set the base and the limit of the interrupt descriptor table.
    pub fn set_idtr(&mut self, base: u64, limit: u32) {
        self.idtr = DescriptorTable { base, limit };
    }

    pub fn write_msr(&mut self, index: u32, value: u64) {
        match index {
            MSR_FS_BASE if self.is_64bit => self.write_varnode(self.segment_bases[0], value as u128),
            MSR_GS_BASE if self.is_64bit => self.write_varnode(self.segment_bases[1], value as u128),
            _ => {
                self.msrs.insert(index, value);
            }
        }
    }

    pub fn read_msr(&self, index: u32) -> u64 {
        match index {
            MSR_TSC => self.read_tsc(),
            MSR_FS_BASE => self.read_varnode(self.segment_bases[0]) as u64,
            MSR_GS_BASE => self.read_varnode(self.segment_bases[1]) as u64,
            _ => self.msrs.get(&index).copied().unwrap_or(0),
        }
    }

    /// Move the time stamp counter that `rdtsc` and `rdtscp` read forward.
    pub fn advance_tsc(&mut self, ticks: u64) {
        self.tsc_offset = self.tsc_offset.wrapping_add(ticks);
    }

    /// Get the next value for `rdrand` and `rdseed`. The values are the same in each run (SplitMix64).
    pub(super) fn get_random_value(&mut self) -> u64 {
        self.random_state = self.random_state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let value = (self.random_state ^ self.random_state >> 30).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        let value = (value ^ value >> 27).wrapping_mul(0x94D0_49BB_1331_11EB);
        value ^ value >> 31
    }

    pub(super) fn read_tsc(&self) -> u64 {
        self.instruction_count().wrapping_add(self.tsc_offset)
    }

    pub fn pc(&self) -> u64 {
        self.vm.pc()
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.progress = Progress::default();
        self.vm.set_pc(if self.is_64bit { pc } else { pc & 0xFFFF_FFFF });
    }

    // Stops and counts

    /// Stop before each instruction in these ranges, with inclusive ends.
    pub fn set_code_stops(&mut self, ranges: Vec<(u64, u64)>) {
        let ranges = merge_ranges(ranges);
        if ranges != self.code_stops {
            self.code_stops = ranges;
            self.update_watched_code();
        }
    }

    /// Stop when the guest goes from other code into one of these ranges, with inclusive ends.
    pub fn set_block_stops(&mut self, ranges: Vec<(u64, u64)>) {
        if ranges != self.block_stops {
            self.block_stops = ranges;
            self.update_watched_code();
        }
    }

    fn update_watched_code(&mut self) {
        let ranges = self.code_stops.iter().chain(&self.block_stops).copied().collect();
        self.vm.watch_code(merge_ranges(ranges));
    }

    /// Stop before each memory access of the guest.
    pub fn set_access_stops(&mut self, is_enabled: bool) {
        self.stops_at_accesses = is_enabled;
    }

    /// Stop before each memory access of the guest that touches one of these ranges, with inclusive ends. The boolean
    /// is true for the writes, and false for the reads.
    ///
    /// Other accesses keep their speed, because the engine takes the permissions of the memory in the ranges.
    pub fn watch_accesses(&mut self, ranges: &[(u64, u64, bool)]) {
        let make_watch = |(begin, end, is_write): &(u64, u64, bool)| AccessWatch {
            begin: *begin,
            end: *end,
            accesses: if *is_write { perm::WRITE } else { perm::READ },
        };
        self.vm.watch_accesses(ranges.iter().map(make_watch).collect());
    }

    /// Stop the guest with `Count` when the current instruction ends, after an `Access` exit.
    pub fn stop_after_instruction(&mut self) {
        self.stops_after_instruction = true;
    }

    /// Record the entries of the guest into ranges of code, see `Vm::set_code_ranges`. The code in the ranges keeps its
    /// speed.
    pub fn set_code_ranges(&mut self, ranges: Vec<CodeRange>) {
        self.vm.set_code_ranges(ranges);
    }

    /// Get each range of `set_code_ranges` with its last entry and the number of its entries.
    pub fn code_ranges(&self) -> &[(CodeRange, Option<CodeEntry>, u64)] {
        self.vm.code_ranges()
    }

    /// Record the first run of code that the guest wrote or changed, see `Vm::track_new_code`.
    pub fn track_new_code(&mut self, is_enabled: bool, is_stop: bool) {
        self.vm.track_new_code(is_enabled, is_stop);
    }

    /// Take the current data of a range as known code. `end` is inclusive.
    pub fn add_known_code(&mut self, begin: u64, end: u64) {
        self.vm.add_known_code(begin, end);
    }

    /// Take the records of `track_new_code` since the last call.
    pub fn drain_new_code(&mut self) -> Vec<CodeEntry> {
        self.vm.drain_new_code()
    }

    /// Stop before the guest writes to a range. `end` is inclusive.
    pub fn watch_writes(&mut self, begin: u64, end: u64) {
        self.vm.watch_writes(begin, end);
    }

    pub fn unwatch_writes(&mut self, begin: u64, end: u64) {
        self.vm.unwatch_writes(begin, end);
    }

    /// Get the number of instructions that the guest started. An instruction that faults counts each time.
    pub fn instruction_count(&self) -> u64 {
        self.vm.instruction_count()
    }

    /// Get the address of the instruction that ran last.
    pub fn last_instruction(&self) -> Option<u64> {
        self.vm.last_instruction()
    }

    /// Hand the counts of memory accesses since the last call to `consume`: an address, the reads and the writes. The
    /// address is the start of a page, but for the pages of `count_addresses` it is the address of the accesses.
    pub fn drain_accesses(&mut self, consume: impl FnMut(u64, u64, u64)) {
        self.vm.drain_accesses(consume);
    }

    /// Count the memory accesses in the pages of a range for each address, until the range is unmapped.
    pub fn count_addresses(&mut self, address: u64, size: u64) {
        self.vm.count_addresses(address, address + (size - 1));
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, consume: impl FnMut(&[u64], u64)) {
        self.vm.drain_executions(consume);
    }

    /// Count memory accesses and executed instructions, or not.
    pub fn enable_trace(&mut self, is_enabled: bool) {
        if self.vm.enable_trace != is_enabled {
            self.vm.enable_trace = is_enabled;
            self.vm.flush_code();
        }
    }

    /// Set the number of times that a block of code runs in the interpreter before the JIT compiles it. Without a
    /// number, all code runs in the interpreter.
    pub fn set_jit_threshold(&mut self, threshold: Option<u32>) {
        self.vm.jit_threshold = threshold;
        self.vm.flush_code();
    }

    // Execution

    /// Run guest code at `address`. A `count` of 0 sets no limit. An instruction that stopped before its end starts again.
    pub fn start(&mut self, address: u64, timeout: Option<Duration>, count: u64) -> EngineExit {
        self.set_pc(address);
        self.reported_code = None;
        self.reported_block = None;
        self.stops_after_instruction = false;
        self.is_trap_pending = false;
        self.remaining = if count == 0 { u64::MAX } else { count };
        self.deadline = timeout.map(|timeout| Instant::now() + timeout);
        self.resume()
    }

    /// Continue after the caller handled an exit of `start`. An instruction that `Code` reported runs now.
    pub fn resume(&mut self) -> EngineExit {
        let mut is_first = true;
        loop {
            if !std::mem::take(&mut is_first) || self.deadline.is_some() {
                if self.exit_event.as_ref().is_some_and(|event| event.load(Ordering::Relaxed)) {
                    return EngineExit::ExitEvent;
                }
                if self.deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                    return EngineExit::Timeout;
                }
            }
            if let Some(exit) = self.run_once() {
                return self.correct_fault(exit);
            }
        }
    }

    /// Run guest code until the next event. Return `None` if the guest can continue.
    fn run_once(&mut self) -> Option<EngineExit> {
        if std::mem::take(&mut self.is_trap_pending) {
            return Some(EngineExit::Interrupt(DEBUG_EXCEPTION));
        }
        if self.progress.is_pending {
            return self.convert_exit(VmExit::System);
        }
        let pc = self.pc();
        let is_suspended = self.vm.is_suspended();
        let is_code_stop = overlaps_sorted(&self.code_stops, pc, pc);
        if !is_suspended {
            if self.remaining == 0 || std::mem::take(&mut self.stops_after_instruction) {
                return Some(EngineExit::Count);
            }
            if is_code_stop && self.reported_code != Some(pc) {
                self.reported_code = Some(pc);
                return Some(EngineExit::Code { address: pc });
            }
        }
        self.reported_code = None;

        if !is_suspended {
            self.traps = self.vm.trap_flag();
        }
        self.vm.arm_trap_flag(self.vm.trap_flag());
        let before = self.vm.instruction_count();
        let mut exit = if self.stops_at_accesses
            || self.traps
            || is_code_stop
            || is_suspended && self.has_step_modes()
        {
            self.vm.step(self.stops_at_accesses)
        } else {
            self.vm.run(self.remaining.min(FUEL_CHUNK))
        };
        if exit == VmExit::WatchedCode {
            self.count_instructions(before);
            let before = self.vm.instruction_count();
            let range = self.vm.code_range_at_pc().unwrap_or((self.pc(), self.pc()));
            if overlaps_sorted(&self.code_stops, range.0, range.1) {
                if overlaps_sorted(&self.code_stops, self.pc(), self.pc()) {
                    return None;
                }
                exit = self.vm.step(false);
            } else {
                let address = self.pc();
                let previous = self.previous_address;
                let enters = |(begin, end): &&(u64, u64)| {
                    *begin <= address && address <= *end && !(*begin <= previous && previous <= *end)
                };
                if self.block_stops.iter().find(enters).is_some() && self.reported_block != Some(address) {
                    self.reported_block = Some(address);
                    return Some(EngineExit::WatchedBlock { address });
                }
                self.reported_block = None;
                exit = self.vm.run_watched(self.remaining.min(FUEL_CHUNK));
            }
            self.count_instructions(before);
        } else {
            self.count_instructions(before);
        }
        self.convert_exit(exit)
    }

    fn has_step_modes(&self) -> bool {
        self.stops_at_accesses || self.stops_after_instruction || self.vm.trap_flag()
    }

    fn count_instructions(&mut self, before: u64) {
        let executed = self.vm.instruction_count() - before;
        self.remaining = self.remaining.saturating_sub(executed);
        if let Some(address) = self.vm.last_instruction()
            && executed > 0
        {
            self.previous_address = address;
        }
    }

    /// Give a memory fault the form that the processor reports.
    fn correct_fault(&mut self, exit: EngineExit) -> EngineExit {
        let EngineExit::InvalidMemory { access, address, .. } = exit else { return exit };
        let is_modified = || self.decode_at_pc().is_ok_and(|decoded| decoded.is_read_modify_write());
        let written = match access {
            InvalidAccess::Exec if !self.is_canonical(address) => {
                let is_branch = self.undo_branch(address);
                return if is_branch { EngineExit::Interrupt(GENERAL_PROTECTION) } else { exit };
            }
            InvalidAccess::Read if is_modified() => InvalidAccess::Write,
            InvalidAccess::PermRead if is_modified() => InvalidAccess::PermWrite,
            _ => return exit,
        };
        let EngineExit::InvalidMemory { size, value, .. } = exit else { return exit };
        EngineExit::InvalidMemory { access: written, address, size, value }
    }

    fn is_canonical(&self, address: u64) -> bool {
        !self.is_64bit || common::is_canonical(address)
    }

    fn convert_exit(&mut self, exit: VmExit) -> Option<EngineExit> {
        let pc = self.pc();
        Some(match exit {
            VmExit::Fuel if self.traps && !self.vm.is_suspended() => EngineExit::Interrupt(DEBUG_EXCEPTION),
            VmExit::Fuel | VmExit::WatchedCode | VmExit::TrapFlag => return None,
            VmExit::WatchedWrite { address, size } => EngineExit::WatchedWrite { address, size: size as u32 },
            VmExit::BeforeAccess { address, size, is_write, value } => {
                EngineExit::Access { is_write, address, size: size as u32, value }
            }
            VmExit::Memory { address, size, is_write, is_mapped, value } => {
                let access = match (is_write, is_mapped) {
                    (true, true) => InvalidAccess::PermWrite,
                    (true, false) => InvalidAccess::Write,
                    (false, true) => InvalidAccess::PermRead,
                    (false, false) => InvalidAccess::Read,
                };
                EngineExit::InvalidMemory { access, address, size: size as u32, value }
            }
            VmExit::Fetch { address, is_mapped } => {
                let access = if is_mapped { InvalidAccess::PermExec } else { InvalidAccess::Exec };
                EngineExit::InvalidMemory { access, address, size: 1, value: 0 }
            }
            VmExit::EnteredRange { address } => EngineExit::EnteredRange { address },
            VmExit::NewCode { address } => EngineExit::NewCode { address },
            VmExit::DivideError => EngineExit::Interrupt(DIVIDE_ERROR),
            VmExit::Misaligned => EngineExit::Interrupt(GENERAL_PROTECTION),
            VmExit::Unsupported(code) => {
                log::error!("0x{pc:x}: the engine cannot run the instruction (code 0x{code:x})");
                EngineExit::Unsupported(code)
            }
            VmExit::System => return self.run_system_instruction(),
        })
    }
}
