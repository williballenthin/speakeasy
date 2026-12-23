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
    decode::{self, Decoded, SystemInstruction},
    vm::{Vm, VmExit},
};
use crate::{
    common::{self, InvalidAccess},
    winenv::arch,
};

/// The number of instructions between two checks of the timeout.
const FUEL_CHUNK: u64 = 1 << 20;

const CR0: u64 = 0x11;
const MSR_TSC: u32 = 0x10;
const MSR_FS_BASE: u32 = 0xC000_0100;
const MSR_GS_BASE: u32 = 0xC000_0101;

const CS: u8 = 1;
const SS: u8 = 2;
const FS: u8 = 4;
const GS: u8 = 5;

pub const DIVIDE_ERROR: u32 = 0;
pub const DEBUG_EXCEPTION: u32 = 1;
const OVERFLOW: u32 = 4;
const SEGMENT_NOT_PRESENT: u32 = 11;
const GENERAL_PROTECTION: u32 = 13;

/// Why guest code stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EngineExit {
    /// The guest ran the number of instructions that the caller asked for.
    Count,
    Timeout,
    /// Another thread set the exit event.
    ExitEvent,
    /// A memory access failed. The PC is at the instruction, or at `address` for a fetch.
    InvalidMemory { access: InvalidAccess, address: u64, size: u32, value: u64 },
    /// A software interrupt, with the PC after the instruction, or a processor exception, with the PC at the
    /// instruction. For the debug exception, the PC is after the instruction that ran with the trap flag.
    Interrupt(u32),
    InvalidInstruction,
    /// An `in` instruction. The caller must call `finish_in` to continue after it.
    In { port: u32, size: u32 },
    /// An `out` instruction. The caller must call `skip_instruction` to continue after it.
    Out { port: u32, size: u32, value: u32 },
    /// A `syscall` instruction. The caller must call `skip_instruction` to continue after it.
    Syscall,
    Sysenter,
    /// A `hlt` instruction ran. The PC is after it.
    Halt,
    /// The PC is in a range of `set_code_stops`.
    Code { address: u64 },
    /// The guest is about to access mapped memory, see `stop_at_accesses`.
    Access { is_write: bool, address: u64, size: u32, value: u64 },
    /// The guest is about to write to a range of `watch_writes`.
    WatchedWrite { address: u64, size: u32 },
    /// The guest goes from other code into a range of `set_block_stops`.
    WatchedBlock { address: u64 },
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
struct DescriptorTable {
    base: u64,
    limit: u32,
}

pub struct EmuEngine {
    vm: Vm,
    is_64bit: bool,
    registers: HashMap<arch::Register, VarNode>,
    /// The general purpose registers by number, in 1, 2, 4 and 8 byte forms.
    general: Vec<VarNode>,
    flags: Vec<(u32, VarNode)>,
    segments: [VarNode; 6],
    segment_bases: [VarNode; 2],
    x87: [VarNode; 8],
    gdtr: DescriptorTable,
    idtr: DescriptorTable,
    msrs: HashMap<u32, u64>,
    tsc_offset: u64,
    exit_event: Option<Arc<AtomicBool>>,
    code_stops: Vec<(u64, u64)>,
    block_stops: Vec<(u64, u64)>,
    stops_at_accesses: bool,
    remaining: u64,
    deadline: Option<Instant>,
    /// The address of the last `Code` exit, until the instruction there runs.
    reported_code: Option<u64>,
    /// The address of the last `WatchedBlock` exit, until the block there runs.
    reported_block: Option<u64>,
    /// The instruction that ran before the PC. The caller can change it, for code that the engine does not run.
    pub previous_address: u64,
    /// The memory accesses of the instructions that this module runs.
    accesses: Vec<(u64, bool)>,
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

/// Get EAX, EBX, ECX and EDX of `cpuid`. The values are those of QEMU's Haswell-like model without AVX, and leaf 1
/// tells that no hypervisor is present.
fn get_cpuid(leaf: u32, subleaf: u32) -> [u32; 4] {
    let leaf = match leaf {
        0x0..=0xd | 0x8000_0000..=0x8000_0008 => leaf,
        _ if leaf & 0xF000_0000 == 0x4000_0000 => return [0; 4],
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

/// Read the time stamp counter of the host.
fn read_host_tsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    // Safety: each x86-64 processor has the instruction.
    return unsafe { std::arch::x86_64::_rdtsc() };
    #[cfg(not(target_arch = "x86_64"))]
    {
        use std::sync::OnceLock;
        static START: OnceLock<Instant> = OnceLock::new();
        START.get_or_init(Instant::now).elapsed().as_nanos() as u64
    }
}

fn is_in(ranges: &[(u64, u64)], address: u64) -> bool {
    ranges.iter().any(|(begin, end)| *begin <= address && address <= *end)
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
            (arch::X86_REG_FPCW, "FPUControlWord"),
            (arch::X86_REG_FPTAG, "FPUTagWord"),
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
            ["EAX", "ECX", "EDX", "EBX", "ESP", "EBP", "ESI", "EDI"].into_iter().map(get).collect::<Result<_>>()?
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
        let mut x87 = [VarNode::NONE; 8];
        for (i, register) in x87.iter_mut().enumerate() {
            *register = get(&format!("ST{i}"))?;
        }
        let segment_bases = [get("FS_OFFSET")?, get("GS_OFFSET")?];
        let mut engine = Self {
            registers,
            general,
            flags,
            segments,
            segment_bases,
            x87,
            is_64bit,
            gdtr: DescriptorTable::default(),
            idtr: DescriptorTable::default(),
            msrs: HashMap::new(),
            tsc_offset: 0,
            exit_event: None,
            code_stops: Vec::new(),
            block_stops: Vec::new(),
            stops_at_accesses: false,
            remaining: 0,
            deadline: None,
            reported_code: None,
            reported_block: None,
            previous_address: 0,
            accesses: Vec::new(),
            vm,
        };
        engine.reset_registers();
        Ok(engine)
    }

    /// Give each register the value from after the start of the processor.
    pub fn reset_registers(&mut self) {
        for i in 0..self.general.len() {
            self.write_varnode(self.general[i], 0);
        }
        for register in self.x87 {
            self.write_varnode(register, 0);
        }
        let get = |name: &str| self.vm.cpu.arch.sleigh.get_varnode(name).expect("the register is in the specification");
        let values = [
            (get("CR0"), CR0),
            (get("FPUStatusWord"), 0),
            (get("FPUControlWord"), 0x37F),
            (get("FPUTagWord"), 0xFFFF),
            (get("MXCSR"), 0x1F80),
        ];
        for (register, value) in values {
            self.write_varnode(register, value as u128);
        }
        self.write_flags(2);
        self.vm.set_pc(0);
    }

    /// Set the event that stops the guest when another thread sets it.
    pub fn set_exit_event(&mut self, event: Option<Arc<AtomicBool>>) {
        self.exit_event = event;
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

    /// Get the mapped regions that end at or after `start`, in address order.
    pub fn mem_regions(&self, start: u64) -> impl Iterator<Item = Region> + '_ {
        let regions = self.vm.regions();
        let first = regions.partition_point(|r| r.end < start);
        regions[first..].iter().map(|r| Region { begin: r.begin, end: r.end, perms: from_native_perms(r.perms) })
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

    // Registers

    fn read_varnode(&self, register: VarNode) -> u128 {
        self.vm.cpu.read_dynamic(register.into()).zxt()
    }

    fn write_varnode(&mut self, register: VarNode, value: u128) {
        self.vm.cpu.write_trunc(register, value);
    }

    fn read_flags(&self) -> u64 {
        let bits = self.flags.iter().map(|(bit, register)| (self.read_varnode(*register) as u64) << bit);
        bits.fold(2, |flags, bit| flags | bit)
    }

    fn write_flags(&mut self, value: u64) {
        for i in 0..self.flags.len() {
            let (bit, register) = self.flags[i];
            let mask = if bit == 12 { 3 } else { 1 };
            self.write_varnode(register, (value >> bit & mask) as u128);
        }
    }

    fn read_x87_top(&self) -> usize {
        (self.read_x87_status() >> 11 & 7) as usize
    }

    fn read_x87_status(&self) -> u64 {
        let register = self.vm.cpu.arch.sleigh.get_varnode("FPUStatusWord").expect("x86 has the x87 status word");
        self.read_varnode(register) as u64
    }

    /// Write the x87 status word. The registers are relative to the top of the stack, so a new top moves them.
    fn write_x87_status(&mut self, value: u64) {
        let shift = ((value >> 11 & 7) as usize + 8 - self.read_x87_top()) % 8;
        let values = self.x87.map(|register| self.read_varnode(register));
        for i in 0..8 {
            self.write_varnode(self.x87[i], values[(i + shift) % 8]);
        }
        let register = self.vm.cpu.arch.sleigh.get_varnode("FPUStatusWord").expect("x86 has the x87 status word");
        self.write_varnode(register, value as u128);
    }

    /// Get the register of the x87 stack that holds physical register `index`.
    fn get_x87_register(&self, index: u32) -> VarNode {
        self.x87[(index as usize + 8 - self.read_x87_top()) % 8]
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
            arch::X86_REG_FPSW => self.read_x87_status() as u128,
            arch::X86_REG_FP0..arch::X86_REG_FPCW => {
                self.read_varnode(self.get_x87_register(register - arch::X86_REG_FP0))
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
        if let arch::X86_REG_FS | arch::X86_REG_GS = register {
            let index = (register - arch::X86_REG_FS) as usize;
            let base = self.read_descriptor(value as u16).map_or(0, get_descriptor_base);
            self.write_varnode(self.segment_bases[index], base as u128);
        }
        if let Some(varnode) = self.registers.get(&register) {
            self.write_varnode(*varnode, value);
            return Ok(());
        }
        match register {
            arch::X86_REG_EIP | arch::AMD64_REG_RIP => self.set_pc(value as u64),
            arch::X86_REG_EFLAGS => self.write_flags(value as u64),
            arch::X86_REG_FPSW => self.write_x87_status(value as u64),
            arch::X86_REG_FP0..arch::X86_REG_FPCW => {
                self.write_varnode(self.get_x87_register(register - arch::X86_REG_FP0), value);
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
        let register = self.vm.cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"))?;
        Ok(self.read_varnode(register))
    }

    /// Write a register by its name in the SLEIGH specification. `EFLAGS` writes the flags.
    pub fn write_named(&mut self, name: &str, value: u128) -> Result<()> {
        if name == "EFLAGS" {
            return self.reg_write_wide(arch::X86_REG_EFLAGS, value);
        }
        let register = self.vm.cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"))?;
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

    fn read_tsc(&self) -> u64 {
        read_host_tsc().wrapping_add(self.tsc_offset)
    }

    pub fn pc(&self) -> u64 {
        self.vm.pc()
    }

    pub fn set_pc(&mut self, pc: u64) {
        self.vm.set_pc(if self.is_64bit { pc } else { pc & 0xFFFF_FFFF });
    }

    // Stops and records

    /// Stop before each instruction in these ranges, with inclusive ends.
    pub fn set_code_stops(&mut self, ranges: Vec<(u64, u64)>) {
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
        self.vm.watch_code(self.code_stops.iter().chain(&self.block_stops).copied().collect());
    }

    /// Stop before each memory access of the guest.
    pub fn set_access_stops(&mut self, is_enabled: bool) {
        self.stops_at_accesses = is_enabled;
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

    /// Hand the address of each memory access since the last call to `consume`, with whether it is a write and the
    /// number of accesses.
    pub fn drain_accesses(&mut self, mut consume: impl FnMut(u64, bool, u32)) {
        for (address, is_write) in self.accesses.drain(..) {
            consume(address, is_write, 1);
        }
        self.vm.drain_accesses(|access| consume(access.address, access.is_write, access.count));
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, consume: impl FnMut(&[u64], u64)) {
        self.vm.drain_executions(consume);
    }

    /// Record memory accesses and executed instructions, or not.
    pub fn enable_trace(&mut self, is_enabled: bool) {
        if self.vm.enable_trace != is_enabled {
            self.vm.enable_trace = is_enabled;
            self.vm.flush_code();
        }
    }

    // Execution

    /// Run guest code at `address`. A `count` of 0 sets no limit.
    pub fn start(&mut self, address: u64, timeout: Option<Duration>, count: u64) -> EngineExit {
        if address != self.pc() {
            self.set_pc(address);
        }
        self.reported_code = None;
        self.reported_block = None;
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
                return exit;
            }
        }
    }

    /// Run guest code until the next event. Return `None` if the guest can continue.
    fn run_once(&mut self) -> Option<EngineExit> {
        let pc = self.pc();
        let is_suspended = self.vm.is_suspended();
        if !is_suspended {
            if self.remaining == 0 {
                return Some(EngineExit::Count);
            }
            if is_in(&self.code_stops, pc) && self.reported_code != Some(pc) {
                self.reported_code = Some(pc);
                return Some(EngineExit::Code { address: pc });
            }
        }
        self.reported_code = None;

        let traps = self.vm.trap_flag();
        self.vm.arm_trap_flag(traps);
        let before = self.vm.instruction_count();
        let is_code_stop = is_in(&self.code_stops, pc);
        let mut exit = if self.stops_at_accesses || traps || is_code_stop || is_suspended && self.has_step_modes() {
            self.vm.step(self.stops_at_accesses)
        } else {
            self.vm.run(self.remaining.min(FUEL_CHUNK))
        };
        if exit == VmExit::WatchedCode {
            self.count_instructions(before);
            let before = self.vm.instruction_count();
            let range = self.vm.code_range_at_pc().unwrap_or((self.pc(), self.pc()));
            let overlaps = |stops: &[(u64, u64)]| stops.iter().any(|(b, e)| *b <= range.1 && range.0 <= *e);
            if overlaps(&self.code_stops) {
                if is_in(&self.code_stops, self.pc()) {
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
        self.convert_exit(exit, traps)
    }

    fn has_step_modes(&self) -> bool {
        self.stops_at_accesses || self.vm.trap_flag()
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

    fn convert_exit(&mut self, exit: VmExit, traps: bool) -> Option<EngineExit> {
        let pc = self.pc();
        Some(match exit {
            VmExit::Fuel if traps && !self.vm.is_suspended() => EngineExit::Interrupt(DEBUG_EXCEPTION),
            VmExit::Fuel | VmExit::TraceFull | VmExit::WatchedCode => return None,
            VmExit::TrapFlag => return None,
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
                EngineExit::InvalidMemory { access, address: self.mask_address(address), size: size as u32, value }
            }
            VmExit::Fetch { address, is_mapped } => {
                let access = if is_mapped { InvalidAccess::PermExec } else { InvalidAccess::Exec };
                EngineExit::InvalidMemory { access, address: self.mask_address(address), size: 1, value: 0 }
            }
            VmExit::InvalidInstruction => EngineExit::InvalidInstruction,
            VmExit::DivideError => EngineExit::Interrupt(DIVIDE_ERROR),
            VmExit::Unsupported(code) => {
                log::error!("0x{pc:x}: the engine cannot run the instruction (code 0x{code:x})");
                EngineExit::Unsupported(code)
            }
            VmExit::System => match self.run_system_instruction() {
                Some(exit) => exit,
                None if traps => EngineExit::Interrupt(DEBUG_EXCEPTION),
                None => return None,
            },
        })
    }

    /// Without page tables, the processor uses 52 bits of an address.
    fn mask_address(&self, address: u64) -> u64 {
        if self.is_64bit { address & 0xF_FFFF_FFFF_FFFF } else { address }
    }

    // Instructions that need the operating environment

    /// Move the PC after the instruction at the PC.
    pub fn skip_instruction(&mut self) {
        let next = self.vm.next_pc();
        self.set_pc(next);
    }

    /// Give the value of an `in` instruction to the guest, and move the PC after the instruction.
    pub fn finish_in(&mut self, value: u32, size: u32) {
        let mut bytes = [0; 16];
        self.vm.peek(self.pc(), &mut bytes);
        if let Some((_, decoded)) = decode::decode(&bytes, self.is_64bit)
            && decoded.is_string
        {
            let address = self.read_index_register(7, &decoded);
            if let Err(exit) = self.guest_write(address, &value.to_le_bytes()[..size as usize]) {
                log::debug!("0x{:x}: a string input failed: {exit:?}", self.pc());
            }
            self.advance_string_instruction(7, size, &decoded);
            return;
        }
        let register = self.general[0];
        match size {
            4 => self.write_varnode(register, value as u128),
            _ => self.write_varnode(register.truncate(size as u8), value as u128),
        }
        self.skip_instruction();
    }

    /// Move the PC after an `out` instruction.
    pub fn finish_out(&mut self, size: u32) {
        let mut bytes = [0; 16];
        self.vm.peek(self.pc(), &mut bytes);
        match decode::decode(&bytes, self.is_64bit) {
            Some((_, decoded)) if decoded.is_string => self.advance_string_instruction(6, size, &decoded),
            _ => self.skip_instruction(),
        }
    }

    fn read_index_register(&self, index: usize, decoded: &Decoded) -> u64 {
        self.read_varnode(self.general[index].truncate(decoded.address_size)) as u64
    }

    fn advance_string_instruction(&mut self, index: usize, size: u32, decoded: &Decoded) {
        let step = if self.read_flags() & 0x400 != 0 { (size as u64).wrapping_neg() } else { size as u64 };
        let value = self.read_index_register(index, decoded).wrapping_add(step);
        self.write_general(index, decoded.address_size, value);
        if decoded.repeat.is_some() {
            let count = self.read_index_register(1, decoded).wrapping_sub(1);
            self.write_general(1, decoded.address_size, count);
            if count != 0 {
                return;
            }
        }
        self.skip_instruction();
    }

    fn write_general(&mut self, index: usize, size: u8, value: u64) {
        let register = self.general[index];
        match size {
            4 | 8 => self.write_varnode(register, if size == 4 { value & 0xFFFF_FFFF } else { value } as u128),
            _ => self.write_varnode(register.truncate(size), value as u128),
        }
    }

    fn guest_read(&mut self, address: u64, buffer: &mut [u8]) -> Result<(), EngineExit> {
        let size = buffer.len() as u32;
        match self.vm.region_at(address).copied() {
            Some(region) if region.perms & perm::READ == 0 => {
                Err(EngineExit::InvalidMemory { access: InvalidAccess::PermRead, address, size, value: 0 })
            }
            Some(_) if self.vm.read(address, buffer) => {
                self.accesses.push((address, false));
                Ok(())
            }
            _ => Err(EngineExit::InvalidMemory { access: InvalidAccess::Read, address, size, value: 0 }),
        }
    }

    fn guest_write(&mut self, address: u64, data: &[u8]) -> Result<(), EngineExit> {
        let size = data.len() as u32;
        let value = data.iter().rev().fold(0, |value, byte| value << 8 | *byte as u64);
        match self.vm.region_at(address).copied() {
            Some(region) if region.perms & perm::WRITE == 0 => {
                Err(EngineExit::InvalidMemory { access: InvalidAccess::PermWrite, address, size, value })
            }
            Some(_) if self.vm.write(address, data) => {
                self.accesses.push((address, true));
                Ok(())
            }
            _ => Err(EngineExit::InvalidMemory { access: InvalidAccess::Write, address, size, value }),
        }
    }

    /// Get the address of the memory operand of the instruction at the PC.
    fn get_operand_address(&mut self, bytes: &[u8], decoded: &Decoded) -> u64 {
        let operand = decoded.memory_operand(bytes);
        let read = |index: Option<u8>| index.map_or(0, |i| self.read_varnode(self.general[i as usize]) as u64);
        let mut address = (operand.displacement as u64)
            .wrapping_add(read(operand.base))
            .wrapping_add(read(operand.index).wrapping_mul(operand.scale as u64));
        if operand.rip_relative {
            address = address.wrapping_add(self.vm.next_pc_after(self.pc()));
        }
        address &= match decoded.address_size {
            2 => 0xFFFF,
            4 => 0xFFFF_FFFF,
            _ => u64::MAX,
        };
        if let Some(segment @ (FS | GS)) = decoded.segment {
            address = address.wrapping_add(self.read_varnode(self.segment_bases[(segment - FS) as usize]) as u64);
        }
        if self.is_64bit { address } else { address & 0xFFFF_FFFF }
    }

    fn read_descriptor(&mut self, selector: u16) -> Option<u64> {
        let offset = (selector & !7) as u32;
        if selector & 4 != 0 || selector & !3 == 0 || offset + 7 > self.gdtr.limit {
            return None;
        }
        let mut bytes = [0; 8];
        self.vm.read(self.gdtr.base + offset as u64, &mut bytes).then(|| u64::from_le_bytes(bytes))
    }

    /// Load a segment register, with the checks of the processor for a load at privilege level 0.
    fn load_segment(&mut self, segment: u8, selector: u16) -> Result<(), EngineExit> {
        const PRESENT: u64 = 1 << 47;
        const NOT_SYSTEM: u64 = 1 << 44;
        const CODE: u64 = 1 << 43;
        const READABLE_OR_WRITABLE: u64 = 1 << 41;

        let fault = Err(EngineExit::Interrupt(GENERAL_PROTECTION));
        let mut base = 0;
        if selector & !3 == 0 {
            if segment == SS && !(self.is_64bit && selector & 3 == 0) {
                return fault;
            }
        } else {
            let Some(descriptor) = self.read_descriptor(selector) else { return fault };
            let is_code = descriptor & CODE != 0;
            let is_allowed = descriptor & READABLE_OR_WRITABLE != 0;
            let level = descriptor >> 45 & 3;
            if descriptor & NOT_SYSTEM == 0 || is_code && !is_allowed {
                return fault;
            }
            if segment == SS && (is_code || !is_allowed || selector & 3 != 0 || level != 0) {
                return fault;
            }
            if segment != SS && !(is_code && descriptor & 1 << 42 != 0) && level < (selector & 3) as u64 {
                return fault;
            }
            if descriptor & PRESENT == 0 {
                return Err(EngineExit::Interrupt(SEGMENT_NOT_PRESENT));
            }
            base = get_descriptor_base(descriptor);
        }
        self.write_varnode(self.segments[segment as usize], selector as u128);
        if segment >= FS {
            self.write_varnode(self.segment_bases[(segment - FS) as usize], base as u128);
        }
        Ok(())
    }

    /// Run the instruction at the PC. Return `None` if the guest can continue.
    fn run_system_instruction(&mut self) -> Option<EngineExit> {
        let mut bytes = [0; 16];
        self.vm.peek(self.pc(), &mut bytes);
        let Some((decode::PatchedInstruction::System(instruction), decoded)) = decode::decode(&bytes, self.is_64bit)
        else {
            return Some(EngineExit::InvalidInstruction);
        };
        match self.try_system_instruction(instruction, &decoded, &bytes) {
            Ok(()) => {
                self.skip_instruction();
                None
            }
            Err(exit) => Some(exit),
        }
    }

    fn try_system_instruction(
        &mut self,
        instruction: SystemInstruction,
        decoded: &Decoded,
        bytes: &[u8],
    ) -> Result<(), EngineExit> {
        use SystemInstruction::*;

        let low = |engine: &Self, index: usize| engine.read_varnode(engine.general[index]) as u32;
        let port_number = |engine: &Self, port: Option<u8>| match port {
            Some(port) => port as u32,
            None => low(engine, 2) & 0xFFFF,
        };
        match instruction {
            Interrupt(number) => {
                self.skip_instruction();
                return Err(EngineExit::Interrupt(number as u32));
            }
            Into => {
                if self.read_flags() & 0x800 != 0 {
                    self.skip_instruction();
                    return Err(EngineExit::Interrupt(OVERFLOW));
                }
            }
            Halt => {
                self.skip_instruction();
                return Err(EngineExit::Halt);
            }
            In(port, size) => return Err(EngineExit::In { port: port_number(self, port), size: size as u32 }),
            Out(port, size) => {
                let mut value = low(self, 0) & u32::MAX >> (32 - size as u32 * 8);
                if decoded.is_string {
                    let mut data = [0; 4];
                    let address = self.read_index_register(6, decoded);
                    self.guest_read(address, &mut data[..size as usize])?;
                    value = u32::from_le_bytes(data);
                }
                return Err(EngineExit::Out { port: port_number(self, port), size: size as u32, value });
            }
            Syscall => return Err(EngineExit::Syscall),
            Sysenter => return Err(EngineExit::Sysenter),
            Undefined => return Err(EngineExit::InvalidInstruction),
            Cpuid => {
                let [eax, ebx, ecx, edx] = get_cpuid(low(self, 0), low(self, 1));
                for (index, value) in [(0, eax), (3, ebx), (1, ecx), (2, edx)] {
                    self.write_varnode(self.general[index], value as u128);
                }
            }
            Rdtsc | Rdtscp => {
                let tsc = self.read_tsc();
                self.write_varnode(self.general[0], (tsc & 0xFFFF_FFFF) as u128);
                self.write_varnode(self.general[2], (tsc >> 32) as u128);
                if instruction == Rdtscp {
                    self.write_varnode(self.general[1], 0);
                }
            }
            ReadMsr => {
                let value = self.read_msr(low(self, 1));
                self.write_varnode(self.general[0], (value & 0xFFFF_FFFF) as u128);
                self.write_varnode(self.general[2], (value >> 32) as u128);
            }
            WriteMsr => {
                let value = (low(self, 2) as u64) << 32 | low(self, 0) as u64;
                self.write_msr(low(self, 1), value);
            }
            MoveToSegment(segment) => {
                if segment == CS || segment > GS {
                    return Err(EngineExit::InvalidInstruction);
                }
                let selector = if decoded.is_memory() {
                    let mut data = [0; 2];
                    let address = self.get_operand_address(bytes, decoded);
                    self.guest_read(address, &mut data)?;
                    u16::from_le_bytes(data)
                } else {
                    self.read_varnode(self.general[decoded.rm() as usize]) as u16
                };
                self.load_segment(segment, selector)?;
            }
            PopSegment(segment) => {
                let size = match decoded.operand_size {
                    2 => 2,
                    _ if self.is_64bit => 8,
                    _ => 4,
                };
                let sp = self.read_varnode(self.general[4]) as u64;
                let mut data = [0; 8];
                self.guest_read(sp, &mut data[..size])?;
                self.load_segment(segment, u16::from_le_bytes([data[0], data[1]]))?;
                self.write_varnode(self.general[4], sp.wrapping_add(size as u64) as u128);
            }
            LoadFarPointer(segment) => {
                if !decoded.is_memory() {
                    return Err(EngineExit::InvalidInstruction);
                }
                let address = self.get_operand_address(bytes, decoded);
                let size = decoded.operand_size as usize;
                let mut data = [0; 8];
                let mut selector = [0; 2];
                self.guest_read(address, &mut data[..size])?;
                self.guest_read(address.wrapping_add(size as u64), &mut selector)?;
                self.load_segment(segment, u16::from_le_bytes(selector))?;
                let register = (decoded.reg() | (decoded.rex & 4) << 1) as usize;
                self.write_general(register, decoded.operand_size, u64::from_le_bytes(data));
            }
            StoreGdt | StoreIdt => {
                let table = if instruction == StoreGdt { self.gdtr } else { self.idtr };
                let address = self.get_operand_address(bytes, decoded);
                self.guest_write(address, &(table.limit as u16).to_le_bytes())?;
                let size = if self.is_64bit { 8 } else { 4 };
                let base = if decoded.operand_size == 2 && !self.is_64bit { table.base & 0xFF_FFFF } else { table.base };
                self.guest_write(address.wrapping_add(2), &base.to_le_bytes()[..size])?;
            }
            LoadGdt | LoadIdt => {
                let address = self.get_operand_address(bytes, decoded);
                let mut limit = [0; 2];
                let mut base = [0; 8];
                self.guest_read(address, &mut limit)?;
                self.guest_read(address.wrapping_add(2), &mut base[..if self.is_64bit { 8 } else { 4 }])?;
                let table = DescriptorTable {
                    base: u64::from_le_bytes(base),
                    limit: u16::from_le_bytes(limit) as u32,
                };
                *(if instruction == LoadGdt { &mut self.gdtr } else { &mut self.idtr }) = table;
            }
            StoreLdt | StoreTask | StoreMachineStatus => {
                let value = if instruction == StoreMachineStatus { CR0 } else { 0 };
                if decoded.is_memory() {
                    let address = self.get_operand_address(bytes, decoded);
                    self.guest_write(address, &(value as u16).to_le_bytes())?;
                } else {
                    self.write_general(decoded.rm() as usize, decoded.operand_size, value);
                }
            }
        }
        Ok(())
    }
}

fn get_descriptor_base(descriptor: u64) -> u64 {
    descriptor >> 16 & 0xFF_FFFF | descriptor >> 56 << 24
}
