//! The run loop of the CPU emulator: the code cache, the interpreter and JIT tiers, and the execution trace.
//!
//! icicle supplies the lifter, the p-code interpreter and the JIT. This module lifts guest code into blocks of p-code,
//! adds p-code that records what the guest does, and runs the blocks:
//!
//!   - A block runs in the interpreter first. After `HOT_THRESHOLD` runs, the JIT compiles it, because the
//!     compilation of a block costs as much as many runs of it in the interpreter.
//!   - Each block adds one to its execution count. The addresses of its instructions are known, so the count gives
//!     the coverage and the execution count of each instruction.
//!   - Each memory access appends its address to a buffer. The run loop hands the buffer to its owner when it is full
//!     and when the guest stops.
//!
//! The instructions that need the operating environment (interrupts, port I/O, segment loads) become exits, see
//! `decode`.
use std::{
    cell::Cell,
    collections::{HashMap, HashSet},
    rc::Rc,
};

use anyhow::{Result, anyhow};
use icicle_cpu::{
    Cpu, Exception, ExceptionCode, InternalError, StoreRef, ValueSource,
    lifter::{BlockExit, BlockGroup, BlockKey, BlockLifter, BlockTable, Context, DecodeError, InstructionSource, Target},
    mem::{MemoryMapping, UnallocatedMemory, perm},
};
use pcode::{Op, RAM_SPACE, Value, VarNode};

use super::decode::{self, PatchedInstruction};

/// The number of runs of a block in the interpreter before the JIT compiles it.
const HOT_THRESHOLD: u32 = 16;
/// The number of entries of the memory trace.
const TRACE_CAPACITY: usize = 1 << 16;
/// More entries than one block can add.
const TRACE_MARGIN: usize = 1 << 13;
/// The number of shadow registers of an instruction, see `Registers::shadows`.
const SHADOW_COUNT: usize = 24;
const PAGE_SHIFT: u32 = 12;

/// Exception codes of this module. icicle uses the codes below 0x10000.
const TRACE_FULL: u32 = 0x1_0001;
const SYSTEM_INSTRUCTION: u32 = ExceptionCode::Environment as u32;
const TRAP_FLAG_SET: u32 = 0x1_0003;
const DIVIDE_ERROR: u32 = 0x1_0004;

/// A memory access of the guest, from the trace.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Access {
    pub address: u64,
    pub is_write: bool,
    /// The number of accesses that the processor makes for the operand.
    pub count: u32,
}

const TRACE_WRITE: u64 = 1;
const TRACE_TWICE: u64 = 2;

fn unpack_access(entry: u64) -> Access {
    Access {
        address: ((entry as i64) >> 2) as u64,
        is_write: entry & TRACE_WRITE != 0,
        count: if entry & TRACE_TWICE != 0 { 2 } else { 1 },
    }
}

/// Why the guest stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmExit {
    /// The guest ran the number of instructions that the caller asked for.
    Fuel,
    /// The memory trace is full.
    TraceFull,
    /// The PC is at code that must not run before the owner looks at it, see `Vm::watch_code`.
    WatchedCode,
    /// The guest is about to write to memory that `Vm::watch_writes` watches.
    WatchedWrite { address: u64, size: u8 },
    /// The guest is about to access memory, see `Vm::step`.
    BeforeAccess { address: u64, size: u8, is_write: bool, value: u64 },
    /// A memory access failed. The registers have the values from before the instruction.
    Memory { address: u64, size: u8, is_write: bool, is_mapped: bool, value: u64 },
    /// The PC is at code in memory that the guest cannot run. `address` is the first byte that it cannot fetch.
    Fetch { address: u64, is_mapped: bool },
    /// The PC is at an instruction that the processor does not know.
    InvalidInstruction,
    /// The PC is at an instruction that the engine runs, see `decode::SystemInstruction`.
    System,
    /// The PC is at a division that fails.
    DivideError,
    /// An instruction set the trap flag, and did not end yet.
    TrapFlag,
    /// The emulator cannot run the instruction at the PC.
    Unsupported(u32),
}

/// The registers that the p-code of this module uses.
struct Registers {
    /// The offset of the next entry of the memory trace.
    position: VarNode,
    /// The number of repeat checks that did not run an iteration.
    extra_checks: VarNode,
    /// The address of a repeated string instruction, if its next iteration follows.
    repeat_pc: VarNode,
    /// Whether the run loop knows that the trap flag is set.
    trap_armed: VarNode,
    trap_flag: VarNode,
    temporaries: [VarNode; 3],
    /// Copies of the registers that an instruction changes before its last memory access. If the access fails, the
    /// guest must see the values from before the instruction.
    shadows: Vec<VarNode>,
}

/// The shadow copies of one instruction: the shadow register and the original.
type ShadowCopies = Vec<(VarNode, VarNode)>;

/// The address of the first instruction, and whether the entry has only one instruction.
type EntryKey = (u64, bool);

struct Entry {
    group: BlockGroup,
    runs: u32,
    /// Whether the code must not run before the owner looks at it.
    is_watched: bool,
}

/// What this module knows about a block.
#[derive(Default)]
struct BlockTrace {
    /// The p-code offset of the instruction that adds one to the execution count.
    count_offset: usize,
    addresses: Box<[u64]>,
    /// The shadow copies of the instructions of the block group, by address.
    shadows: Rc<HashMap<u64, ShadowCopies>>,
}

/// An instruction that stopped before its end.
struct Suspended {
    block: usize,
    offset: usize,
    /// The original registers, and their values in the middle of the instruction.
    partial: Vec<(VarNode, u128)>,
}

struct CodeSource<'a> {
    cpu: &'a mut Cpu,
    bytes: &'a Cell<[u8; 16]>,
}

impl InstructionSource for CodeSource<'_> {
    fn arch(&self) -> &icicle_cpu::Arch {
        &self.cpu.arch
    }

    fn read_bytes(&mut self, address: u64, buf: &mut [u8]) {
        self.cpu.read_bytes(address, buf);
        let mut bytes = [0; 16];
        let size = buf.len().min(16);
        bytes[..size].copy_from_slice(&buf[..size]);
        self.bytes.set(bytes);
    }

    fn ensure_exec(&mut self, address: u64, size: usize) -> bool {
        self.cpu.ensure_exec(address, size)
    }
}

/// A range of mapped memory. `end` is inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub begin: u64,
    pub end: u64,
    /// icicle's READ, WRITE and EXEC permission bits.
    pub perms: u8,
}

pub struct Vm {
    pub cpu: Box<Cpu>,
    lifter: BlockLifter,
    code: BlockTable,
    jit: icicle_jit::JIT,
    entries: HashMap<EntryKey, Entry>,
    /// The entries that have code in a page.
    entries_by_page: HashMap<u64, Vec<EntryKey>>,
    registers: Registers,
    trace_store: StoreRef,
    count_store: StoreRef,
    block_traces: Vec<BlockTrace>,
    /// The instructions of a block that did not run, or that ran later: the block, the first instruction, the sign.
    partial_runs: Vec<(usize, usize, i64)>,
    suspended: Option<Suspended>,
    /// The block that ran last, and how many of its instructions ran.
    last_block: Option<(usize, usize)>,
    trace_hook: pcode::HookId,
    trap_hook: pcode::HookId,
    divide_hook: pcode::HookId,
    /// The ranges, with inclusive ends, of code that must not run before the owner looks at it.
    watched_code: Vec<(u64, u64)>,
    watched_writes: Vec<(u64, u64)>,
    regions: Vec<Region>,
    /// The bytes that the lifter decoded last, for the patcher of system instructions.
    decoded_bytes: Rc<Cell<[u8; 16]>>,
    /// In `step`, stop before each memory access.
    stops_at_accesses: bool,
    jit_context_is_stale: bool,
    is_64bit: bool,
    pub enable_jit: bool,
    pub enable_trace: bool,
}

const SWITCH_TO_INTERPRETER: Exception = Exception::internal_error(InternalError::SwitchToInterpreter);

impl Vm {
    /// Build a VM for 32-bit or 64-bit x86.
    pub fn new(is_64bit: bool) -> Result<Self> {
        let (mut cpu, mut lifter) = super::sleigh::build(is_64bit)?;
        let mut add = |name: &str, size| {
            cpu.arch.sleigh.add_custom_reg(name, size).ok_or_else(|| anyhow!("add the register {name}"))
        };
        let registers = Registers {
            position: add("trace_position", 8)?,
            extra_checks: add("trace_extra_checks", 8)?,
            repeat_pc: add("trace_repeat_pc", 8)?,
            trap_armed: add("trace_trap_armed", 1)?,
            temporaries: [add("trace_tmp0", 8)?, add("trace_tmp1", 8)?, add("trace_tmp2", 8)?],
            shadows: (0..SHADOW_COUNT).map(|i| add(&format!("trace_shadow{i}"), 16)).collect::<Result<_>>()?,
            trap_flag: cpu.arch.sleigh.get_varnode("TF").ok_or_else(|| anyhow!("no register TF"))?,
        };
        cpu.arch.temporaries.extend(registers.temporaries.iter().map(|v| v.id));

        let trace_store = cpu.trace.register_store(vec![0u64; TRACE_CAPACITY]);
        let count_store = cpu.trace.register_store(vec![0u64; 1 << 12]);
        let position = registers.position;
        let trace_hook = cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
            if cpu.read_var::<u64>(position) as usize >= (TRACE_CAPACITY - TRACE_MARGIN) * 8 {
                cpu.exception = raw_exception(TRACE_FULL);
            }
        });
        let armed = registers.trap_armed;
        let trap_hook = cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
            if cpu.read_var::<u8>(armed) == 0 {
                cpu.exception = raw_exception(TRAP_FLAG_SET);
            }
        });
        let divide_hook = cpu.add_hook(|cpu: &mut Cpu, _: u64| cpu.exception = raw_exception(DIVIDE_ERROR));

        let decoded_bytes: Rc<Cell<[u8; 16]>> = Rc::default();
        lifter.patchers.push(patch_system_instructions(decoded_bytes.clone(), is_64bit));
        cpu.mem.set_capacity(usize::MAX);
        let jit = icicle_jit::JIT::new(&cpu);
        Ok(Self {
            cpu,
            lifter,
            code: BlockTable::default(),
            jit,
            entries: HashMap::new(),
            entries_by_page: HashMap::new(),
            registers,
            trace_store,
            count_store,
            block_traces: Vec::new(),
            partial_runs: Vec::new(),
            suspended: None,
            last_block: None,
            trace_hook,
            trap_hook,
            divide_hook,
            watched_code: Vec::new(),
            watched_writes: Vec::new(),
            regions: Vec::new(),
            decoded_bytes,
            stops_at_accesses: false,
            jit_context_is_stale: true,
            is_64bit,
            enable_jit: true,
            enable_trace: true,
        })
    }

    pub fn pc(&self) -> u64 {
        self.cpu.read_pc()
    }

    /// Move the PC. An instruction that stopped before its end does not continue.
    pub fn set_pc(&mut self, pc: u64) {
        self.suspended = None;
        self.cpu.write_pc(pc);
    }

    /// Forget the rest of an instruction that stopped before its end, so that it runs again from the start.
    pub fn drop_suspended(&mut self) {
        self.suspended = None;
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended.is_some()
    }

    /// Get the address after the instruction at `address`, or `address` if it does not decode.
    pub fn next_pc_after(&mut self, address: u64) -> u64 {
        self.get_or_lift((address, true)).map_or(address, |group| group.end)
    }

    pub fn next_pc(&mut self) -> u64 {
        self.next_pc_after(self.pc())
    }

    /// Get the range, with an inclusive end, of the translation at the PC.
    pub fn code_range_at_pc(&self) -> Option<(u64, u64)> {
        let group = self.entries.get(&(self.pc(), false))?.group;
        Some((group.start, group.end - 1))
    }

    /// The number of instructions that ran. Each iteration of a repeated string instruction is one instruction.
    pub fn instruction_count(&self) -> u64 {
        self.cpu.icount() - self.cpu.read_var::<u64>(self.registers.extra_checks)
    }

    /// The address of the instruction that ran last.
    pub fn last_instruction(&self) -> Option<u64> {
        let (block, executed) = self.last_block?;
        self.block_traces[block].addresses.get(executed.checked_sub(1)?).copied()
    }

    /// Whether the PC is at the check of a repeated string instruction that ends the repetition.
    pub fn is_at_repeat_end(&self) -> bool {
        self.cpu.read_var::<u64>(self.registers.repeat_pc) == self.pc() && self.repeat_counter() == 0
    }

    fn repeat_counter(&self) -> u64 {
        let mut bytes = [0; 16];
        self.peek(self.pc(), &mut bytes);
        let prefixes = bytes.iter().take_while(|b| matches!(b, 0x26 | 0x2e | 0x36 | 0x3e | 0x64..=0x67 | 0xf2 | 0xf3));
        let is_short = prefixes.filter(|b| **b == 0x67).count() != 0;
        let count: u64 = self.cpu.read_dynamic(self.counter_register(is_short).into()).zxt();
        count
    }

    fn counter_register(&self, has_address_prefix: bool) -> VarNode {
        let rcx = self.cpu.arch.sleigh.get_varnode(if self.is_64bit { "RCX" } else { "ECX" }).expect("x86 has ECX");
        if has_address_prefix { rcx.truncate(rcx.size / 2) } else { rcx }
    }

    /// Run at most `fuel` instructions.
    pub fn run(&mut self, fuel: u64) -> VmExit {
        self.cpu.update_fuel(fuel);
        let exit = self.run_blocks();
        self.cpu.update_fuel(0);
        exit
    }

    /// Run the code at the PC to the end of its translation, also if it is watched.
    pub fn run_watched(&mut self, fuel: u64) -> VmExit {
        self.cpu.update_fuel(fuel);
        let exit = match self.get_or_lift((self.pc(), false)) {
            Ok(group) => self.interpret(group.blocks.0, 0, false),
            Err(exit) => Some(exit),
        };
        self.cpu.update_fuel(0);
        exit.unwrap_or(VmExit::Fuel)
    }

    /// Run one instruction, also in watched code. A step can end an instruction that stopped before its end.
    ///
    /// If `stops_at_accesses` is set, stop before each memory access of the instruction. The next step continues with
    /// the access.
    pub fn step(&mut self, stops_at_accesses: bool) -> VmExit {
        let exit = if let Some(suspended) = self.suspended.take() {
            self.cpu.update_fuel(0);
            self.resume(suspended, stops_at_accesses)
        } else {
            self.cpu.update_fuel(1);
            let pc = self.pc();
            match self.get_or_lift((pc, true)) {
                Ok(group) => {
                    self.stops_at_accesses = stops_at_accesses;
                    let exit = self.interpret(group.blocks.0, 0, stops_at_accesses);
                    self.stops_at_accesses = false;
                    exit
                }
                Err(exit) => Some(exit),
            }
        };
        self.cpu.update_fuel(0);
        exit.unwrap_or(VmExit::Fuel)
    }

    fn resume(&mut self, suspended: Suspended, stops_at_accesses: bool) -> Option<VmExit> {
        for (register, value) in suspended.partial {
            self.write_wide(register, value);
        }
        self.note_partial_run(suspended.block, suspended.offset, 1);
        self.stops_at_accesses = stops_at_accesses;
        let exit = self.interpret(suspended.block, suspended.offset, false);
        self.stops_at_accesses = false;
        exit
    }

    fn run_blocks(&mut self) -> VmExit {
        if let Some(suspended) = self.suspended.take()
            && let Some(exit) = self.resume(suspended, false)
        {
            return exit;
        }
        loop {
            if self.cpu.fuel.remaining <= 0 {
                return VmExit::Fuel;
            }
            let pc = self.pc();
            if self.jit.lookup_fast(pc).is_some() {
                if let Some(exit) = self.run_compiled(pc) {
                    return exit;
                }
                continue;
            }
            let group = match self.get_or_lift((pc, false)) {
                Ok(group) => group,
                Err(exit) => return exit,
            };
            let entry = self.entries.get_mut(&(pc, false)).expect("the entry was just lifted");
            if entry.is_watched {
                return VmExit::WatchedCode;
            }
            entry.runs += 1;
            if entry.runs > HOT_THRESHOLD && self.enable_jit {
                self.compile(group);
                continue;
            }
            if let Some(exit) = self.interpret(group.blocks.0, 0, false) {
                return exit;
            }
        }
    }

    /// Run compiled code from `pc` until the guest stops or gets to code that is not compiled.
    fn run_compiled(&mut self, pc: u64) -> Option<VmExit> {
        if self.jit_context_is_stale {
            self.cpu.update_jit_context();
            self.jit_context_is_stale = false;
        }
        self.cpu.exception.clear();
        let mut next = pc;
        while let Some(function) = self.jit.lookup_fast(next) {
            // Safety: the JIT compiled the function for this CPU, and `invalidate_code` removes stale functions.
            next = unsafe { function(self.cpu.as_mut(), next) };
            if self.cpu.exception.code != ExceptionCode::None as u32 {
                break;
            }
        }
        let (block, offset) = (self.cpu.block_id as usize, self.cpu.block_offset as usize);
        if self.cpu.exception.code == ExceptionCode::None as u32 {
            self.last_block = Some((block, self.block_traces[block].addresses.len()));
            return None;
        }
        if self.cpu.exception == SWITCH_TO_INTERPRETER {
            return self.interpret(block, offset, false);
        }
        // The compiled code takes the fuel of a block at the end of the block.
        self.cpu.fuel.remaining -= self.count_executed(block, offset) as i64;
        self.handle_stop(block, offset)
    }

    /// Run p-code in the interpreter to the end of the block group. Return `None` if the PC is at the next block.
    fn interpret(&mut self, mut block: usize, mut offset: usize, mut stops_now: bool) -> Option<VmExit> {
        self.cpu.exception.clear();
        let code = std::mem::take(&mut self.code);
        let stop = loop {
            let pcode = &code.blocks[block].pcode;
            if self.stops_at_accesses {
                if let Some(stop) = self.interpret_with_stops(pcode, offset, &mut stops_now) {
                    break Some(stop);
                }
            } else {
                // Safety: `lift` checks that the p-code of each block is valid.
                let stop = unsafe { self.cpu.interpret_block_unchecked(pcode, offset) };
                if let Some(stop) = stop {
                    break Some((stop, None));
                }
            }
            match self.cpu.block_exit(code.blocks[block].exit) {
                Target::Internal(next) => (block, offset) = (next, 0),
                Target::External(address) => {
                    let address: u64 = self.cpu.read_dynamic(address).zxt();
                    self.last_block = Some((block, self.block_traces[block].addresses.len()));
                    self.cpu.write_pc(address);
                    break None;
                }
                Target::Invalid(_, address) => {
                    self.last_block = Some((block, self.block_traces[block].addresses.len()));
                    self.cpu.write_pc(address);
                    break None;
                }
            }
        };
        self.code = code;
        match stop? {
            (offset, None) => self.handle_stop(block, offset),
            (offset, Some(exit)) => {
                self.suspend(block, offset);
                Some(exit)
            }
        }
    }

    /// Run the p-code of a block, and stop before each memory access. If `stops_now` is not set, skip the first stop.
    fn interpret_with_stops(
        &mut self,
        block: &pcode::Block,
        offset: usize,
        stops_now: &mut bool,
    ) -> Option<(usize, Option<VmExit>)> {
        for (i, op) in block.instructions.iter().enumerate().skip(offset) {
            if let Op::Load(RAM_SPACE) | Op::Store(RAM_SPACE) = op.op {
                let [address, value] = op.inputs.get();
                let address: u64 = self.cpu.read_dynamic(address).zxt();
                let is_write = op.op == Op::Store(RAM_SPACE);
                let size = if is_write { value.size() } else { op.output.size };
                let needed = if is_write { perm::WRITE } else { perm::READ };
                let is_valid = self.region_at(address).is_some_and(|region| region.perms & needed != 0);
                if std::mem::replace(stops_now, true) && is_valid {
                    let value = if is_write && size <= 8 { self.cpu.read_dynamic(value).zxt() } else { 0 };
                    return Some((i, Some(VmExit::BeforeAccess { address, size, is_write, value })));
                }
            }
            // Safety: `lift` checks that the p-code of each block is valid.
            unsafe { self.cpu.interpret_unchecked(op) };
            if self.cpu.exception.code != ExceptionCode::None as u32 {
                return Some((i, None));
            }
        }
        None
    }

    /// Handle the exception that the p-code at `offset` of `block` raised. Return `None` if the guest can continue.
    fn handle_stop(&mut self, block: usize, offset: usize) -> Option<VmExit> {
        let exception = self.cpu.exception;
        self.cpu.exception.clear();
        self.last_block = Some((block, self.count_executed(block, offset)));
        let instruction = self.code.blocks[block].pcode.address_of(offset).unwrap_or(self.code.blocks[block].start);
        match exception.code {
            TRACE_FULL => {
                self.suspend(block, offset);
                return Some(VmExit::TraceFull);
            }
            TRAP_FLAG_SET => {
                self.cpu.write_var::<u8>(self.registers.trap_armed, 1);
                self.suspend(block, offset);
                return Some(VmExit::TrapFlag);
            }
            _ => {}
        }
        match ExceptionCode::from_u32(exception.code) {
            ExceptionCode::InstructionLimit => {
                self.note_partial_run(block, offset, -1);
                self.cpu.write_pc(exception.value);
                return Some(VmExit::Fuel);
            }
            code @ (ExceptionCode::ReadUnmapped
            | ExceptionCode::ReadPerm
            | ExceptionCode::WriteUnmapped
            | ExceptionCode::WritePerm
            | ExceptionCode::SelfModifyingCode) => {
                return self.handle_memory_error(code, block, offset, instruction);
            }
            _ => {}
        }
        self.note_partial_run(block, offset, -1);
        self.restore_shadows(block, instruction);
        self.cpu.write_pc(instruction);
        Some(match (exception.code, ExceptionCode::from_u32(exception.code)) {
            (SYSTEM_INSTRUCTION, _) => VmExit::System,
            (DIVIDE_ERROR, _) | (_, ExceptionCode::DivisionException) => VmExit::DivideError,
            (_, ExceptionCode::InvalidInstruction) => VmExit::InvalidInstruction,
            (code, _) => VmExit::Unsupported(code),
        })
    }

    fn handle_memory_error(
        &mut self,
        code: ExceptionCode,
        block: usize,
        offset: usize,
        instruction: u64,
    ) -> Option<VmExit> {
        let op = self.code.blocks[block].pcode.instructions[offset];
        let [address, value] = op.inputs.get();
        let address: u64 = self.cpu.read_dynamic(address).zxt();
        let is_write = matches!(op.op, Op::Store(_));
        let size = if is_write { value.size() } else { op.output.size };
        let last = address.wrapping_add(size as u64 - 1);
        self.suspend_with_shadows(block, offset, instruction);

        let is_writable = [address, last].iter().all(|a| self.region_at(*a).is_some_and(|r| r.perms & perm::WRITE != 0));
        if is_write && is_writable {
            if self.watched_writes.iter().any(|(begin, end)| *begin <= last && address <= *end) {
                return Some(VmExit::WatchedWrite { address, size });
            }
            // The write changes code. Drop the translation, end the instruction, and look the next code up again.
            self.release_code_bytes(address, last);
            let fuel = std::mem::replace(&mut self.cpu.fuel.remaining, 0);
            let suspended = self.suspended.take().expect("the instruction was just suspended");
            let stops = self.stops_at_accesses;
            let exit = self.resume(suspended, false);
            self.stops_at_accesses = stops;
            self.cpu.fuel.remaining = fuel;
            return exit.filter(|exit| *exit != VmExit::Fuel);
        }
        let is_mapped = matches!(code, ExceptionCode::ReadPerm | ExceptionCode::WritePerm);
        let value = if is_write && size <= 8 { self.cpu.read_dynamic(value).zxt() } else { 0 };
        Some(VmExit::Memory { address, size, is_write, is_mapped, value })
    }

    fn count_executed(&self, block: usize, offset: usize) -> usize {
        let instructions = &self.code.blocks[block].pcode.instructions[..offset];
        instructions.iter().filter(|op| op.op == Op::InstructionMarker).count()
    }

    fn suspend(&mut self, block: usize, offset: usize) {
        self.note_partial_run(block, offset, -1);
        let pc = self.code.blocks[block].pcode.address_of(offset).unwrap_or(self.pc());
        self.cpu.write_pc(pc);
        self.suspended = Some(Suspended { block, offset, partial: Vec::new() });
    }

    fn suspend_with_shadows(&mut self, block: usize, offset: usize, instruction: u64) {
        self.suspend(block, offset);
        let partial = self.restore_shadows(block, instruction);
        self.suspended.as_mut().expect("the instruction was just suspended").partial = partial;
    }

    /// Give the registers the values from before `instruction`. Return the values that they had.
    fn restore_shadows(&mut self, block: usize, instruction: u64) -> Vec<(VarNode, u128)> {
        let shadows = self.block_traces[block].shadows.clone();
        let mut partial = Vec::new();
        for (shadow, register) in shadows.get(&instruction).into_iter().flatten() {
            partial.push((*register, self.read_wide(*register)));
            let original = self.read_wide(*shadow);
            self.write_wide(*register, original);
        }
        partial
    }

    fn read_wide(&self, register: VarNode) -> u128 {
        self.cpu.read_dynamic(register.into()).zxt()
    }

    fn write_wide(&mut self, register: VarNode, value: u128) {
        self.cpu.write_trunc(register, value);
    }

    /// Record that the instructions of `block` from `offset` did not run (`sign` is -1), or run now (`sign` is 1).
    fn note_partial_run(&mut self, block: usize, offset: usize, sign: i64) {
        if self.enable_trace && offset > self.block_traces[block].count_offset {
            let executed = self.count_executed(block, offset);
            if executed < self.block_traces[block].addresses.len() {
                self.partial_runs.push((block, executed, sign));
            }
        }
    }

    fn get_or_lift(&mut self, key: EntryKey) -> Result<BlockGroup, VmExit> {
        match self.entries.get(&key) {
            Some(entry) => Ok(entry.group),
            None => self.lift(key),
        }
    }

    fn lift(&mut self, key: EntryKey) -> Result<BlockGroup, VmExit> {
        let (address, is_single) = key;
        self.code.disasm.clear();
        self.lifter.settings.max_instructions_per_block = if is_single { 1 } else { MAX_INSTRUCTIONS_PER_BLOCK };
        self.lifter.set_context(self.cpu.arch.isa_mode_context[0]);
        let mut source = CodeSource { cpu: &mut self.cpu, bytes: &self.decoded_bytes };
        let block_key = BlockKey { vaddr: address, isa_mode: 0 };
        let group = match self.lifter.lift_block(&mut Context::new(&mut source, &mut self.code, block_key)) {
            Ok(group) => group,
            Err(DecodeError::NonExecutableMemory) => {
                let is_executable = |a: u64| self.region_at(a).is_some_and(|r| r.perms & perm::EXEC != 0);
                let bad = (0..16).map(|i| address.wrapping_add(i)).find(|a| !is_executable(*a)).unwrap_or(address);
                return Err(VmExit::Fetch { address: bad, is_mapped: self.region_at(bad).is_some() });
            }
            Err(_) => return Err(VmExit::InvalidInstruction),
        };
        self.instrument(&group);
        for block in &self.code.blocks[group.range()] {
            for op in &block.pcode.instructions {
                assert!(self.cpu.validate(op), "invalid p-code at {:#x}: {op:?}", block.start);
            }
        }
        let last = group.end.wrapping_sub(1);
        let is_watched = self.watched_code.iter().any(|(begin, end)| *begin <= last && address <= *end);
        self.entries.insert(key, Entry { group, runs: 0, is_watched });
        for page in address >> PAGE_SHIFT..=last >> PAGE_SHIFT {
            self.entries_by_page.entry(page).or_default().push(key);
        }
        Ok(group)
    }

    fn compile(&mut self, group: BlockGroup) {
        let blocks: Vec<usize> = group.range().collect();
        let target = icicle_jit::CompilationTarget::new(&self.code.blocks, &blocks);
        if let Err(error) = self.jit.compile(&target) {
            log::warn!("0x{:x}: the JIT cannot compile the block: {error}", group.start);
            self.entries.get_mut(&(group.start, false)).expect("the group has an entry").runs = 0;
        }
    }

    fn keys_overlapping(&self, begin: u64, end: u64) -> Vec<EntryKey> {
        let pages = begin >> PAGE_SHIFT..=end >> PAGE_SHIFT;
        let overlaps = |key: &EntryKey| self.entries.get(key).is_some_and(|e| e.group.start <= end && begin < e.group.end);
        let mut keys: Vec<EntryKey> = if end - begin >> PAGE_SHIFT > self.entries_by_page.len() as u64 {
            self.entries.keys().copied().filter(overlaps).collect()
        } else {
            pages.filter_map(|p| self.entries_by_page.get(&p)).flatten().copied().filter(overlaps).collect()
        };
        keys.sort_unstable();
        keys.dedup();
        keys
    }

    /// Drop the translations of the code in a range. `end` is inclusive.
    pub fn invalidate_code(&mut self, begin: u64, end: u64) {
        for key in self.keys_overlapping(begin, end) {
            let entry = self.entries.remove(&key).expect("the key is from the entries");
            for block in entry.group.range() {
                self.jit.invalidate(block);
            }
            for page in key.0 >> PAGE_SHIFT..=(entry.group.end - 1) >> PAGE_SHIFT {
                if let Some(keys) = self.entries_by_page.get_mut(&page) {
                    keys.retain(|k| *k != key);
                    if keys.is_empty() {
                        self.entries_by_page.remove(&page);
                    }
                }
            }
        }
    }

    /// Drop the translations of the code in a range that the guest writes to, and let the guest write.
    fn release_code_bytes(&mut self, begin: u64, end: u64) {
        self.invalidate_code(begin, end);
        self.update_protection(begin & !0xfff, end | 0xfff);
    }

    /// Give icicle the permissions of the regions in a page-aligned range. The code of translations stays read-only,
    /// so that the VM sees a write to it.
    fn update_protection(&mut self, begin: u64, end: u64) {
        let first = self.regions.partition_point(|r| r.end < begin);
        let regions: Vec<Region> = self.regions[first..].iter().take_while(|r| r.begin <= end).copied().collect();
        for region in regions {
            let (from, to) = (region.begin.max(begin), region.end.min(end));
            self.update_permissions(from, to, region.perms);
            for (watch_begin, watch_end) in self.watched_writes.clone() {
                let (from, to) = (from.max(watch_begin), to.min(watch_end));
                if from <= to {
                    self.update_permissions(from, to, region.perms & !perm::WRITE);
                }
            }
        }
        for key in self.keys_overlapping(begin, end) {
            let group = self.entries[&key].group;
            self.cpu.mem.ensure_executable(group.start, group.end - group.start);
        }
    }

    fn update_permissions(&mut self, begin: u64, end: u64, perms: u8) {
        self.cpu.mem.update_perm(begin, end - begin + 1, perms).expect("the range is mapped");
        self.cpu.mem.mapping_changed = false;
    }

    /// Set the ranges, with inclusive ends, of code that must not run before the owner looks at it.
    pub fn watch_code(&mut self, ranges: Vec<(u64, u64)>) {
        let changed: HashSet<(u64, u64)> = ranges.iter().chain(&self.watched_code).copied().collect();
        for range in &changed {
            if !(ranges.contains(range) && self.watched_code.contains(range)) {
                self.invalidate_code(range.0, range.1);
            }
        }
        self.watched_code = ranges;
    }

    /// Stop the guest before it writes to a range. `end` is inclusive.
    pub fn watch_writes(&mut self, begin: u64, end: u64) {
        self.watched_writes.push((begin, end));
        self.update_protection(begin & !0xfff, end | 0xfff);
    }

    pub fn unwatch_writes(&mut self, begin: u64, end: u64) {
        self.watched_writes.retain(|range| *range != (begin, end));
        self.update_protection(begin & !0xfff, end | 0xfff);
    }

    pub fn arm_trap_flag(&mut self, is_armed: bool) {
        self.cpu.write_var::<u8>(self.registers.trap_armed, is_armed as u8);
    }

    pub fn trap_flag(&self) -> bool {
        self.cpu.read_var::<u8>(self.registers.trap_flag) != 0
    }

    pub fn regions(&self) -> &[Region] {
        &self.regions
    }

    pub fn region_at(&self, address: u64) -> Option<&Region> {
        let region = self.regions.get(self.regions.partition_point(|r| r.end < address))?;
        (region.begin <= address).then_some(region)
    }

    /// Whether a range is mapped. `end` is inclusive.
    fn is_mapped(&self, begin: u64, end: u64) -> bool {
        let mut address = begin;
        while let Some(region) = self.region_at(address) {
            if region.end >= end {
                return true;
            }
            address = region.end + 1;
        }
        false
    }

    /// Map zeroed memory. `end` is inclusive.
    ///
    /// Raises an error if a part of the range is mapped.
    pub fn map(&mut self, begin: u64, end: u64, perms: u8) -> Result<()> {
        let index = self.regions.partition_point(|r| r.end < begin);
        if self.regions.get(index).is_some_and(|r| r.begin <= end) {
            return Err(anyhow!("0x{begin:x}-0x{end:x} is mapped"));
        }
        let memory = UnallocatedMemory { perm: perms | perm::MAP | perm::INIT, value: 0 };
        if !self.cpu.mem.map_memory_len(begin, end - begin + 1, MemoryMapping::Unallocated(memory)) {
            return Err(anyhow!("cannot map 0x{begin:x}-0x{end:x}"));
        }
        self.cpu.mem.mapping_changed = false;
        self.regions.insert(index, Region { begin, end, perms });
        Ok(())
    }

    /// Split the regions at both ends of a range, and get the indexes of the regions in it.
    fn split_regions(&mut self, begin: u64, end: u64) -> std::ops::Range<usize> {
        for point in [Some(begin), end.checked_add(1)].into_iter().flatten() {
            let i = self.regions.partition_point(|r| r.end < point);
            if let Some(region) = self.regions.get_mut(i)
                && region.begin < point
            {
                let tail = Region { begin: point, ..*region };
                region.end = point - 1;
                self.regions.insert(i + 1, tail);
            }
        }
        self.regions.partition_point(|r| r.end < begin)..self.regions.partition_point(|r| r.begin <= end)
    }

    pub fn unmap(&mut self, begin: u64, end: u64) -> Result<()> {
        if !self.is_mapped(begin, end) {
            return Err(anyhow!("0x{begin:x}-0x{end:x} is not mapped"));
        }
        self.invalidate_code(begin, end);
        let regions = self.split_regions(begin, end);
        self.regions.drain(regions);
        self.cpu.mem.unmap_memory_len(begin, end - begin + 1);
        self.cpu.mem.mapping_changed = false;
        Ok(())
    }

    pub fn protect(&mut self, begin: u64, end: u64, perms: u8) -> Result<()> {
        if !self.is_mapped(begin, end) {
            return Err(anyhow!("0x{begin:x}-0x{end:x} is not mapped"));
        }
        self.invalidate_code(begin, end);
        for i in self.split_regions(begin, end) {
            self.regions[i].perms = perms;
        }
        self.update_protection(begin, end);
        Ok(())
    }

    /// Read memory, whatever its permissions are. Return false if a part of the range is not mapped.
    pub fn read(&mut self, address: u64, buf: &mut [u8]) -> bool {
        self.cpu.mem.read_bytes_large(address, buf, perm::NONE).is_ok()
    }

    /// Read memory. The bytes that are not mapped do not change.
    pub fn peek(&self, address: u64, buf: &mut [u8]) {
        for (i, byte) in buf.iter_mut().enumerate() {
            let address = address.wrapping_add(i as u64);
            if let Some(physical) = self.cpu.mem.get_physical_index(address) {
                *byte = self.cpu.mem.get_physical(physical).data().data[address as usize & 0xfff];
            }
        }
    }

    /// Write memory, whatever its permissions are. Return false if a part of the range is not mapped.
    pub fn write(&mut self, address: u64, data: &[u8]) -> bool {
        if data.is_empty() {
            return true;
        }
        let Some(last) = address.checked_add(data.len() as u64 - 1) else { return false };
        if !self.is_mapped(address, last) {
            return false;
        }
        if !self.keys_overlapping(address, last).is_empty() {
            self.release_code_bytes(address, last);
        }
        let mem = &mut self.cpu.mem;
        let detects = std::mem::replace(&mut mem.detect_self_modifying_code, false);
        let is_written = mem.write_bytes_large(address, data, perm::NONE).is_ok();
        mem.detect_self_modifying_code = detects;
        is_written
    }

    /// Take the memory accesses since the last call.
    pub fn take_accesses(&mut self) -> Vec<Access> {
        let mut accesses = Vec::new();
        self.drain_accesses(|access| accesses.push(access));
        accesses
    }

    /// Hand the memory accesses since the last call to `consume`.
    pub fn drain_accesses(&mut self, mut consume: impl FnMut(Access)) {
        let size = self.cpu.read_var::<u64>(self.registers.position) as usize;
        self.cpu.write_var::<u64>(self.registers.position, 0);
        for entry in self.cpu.trace[self.trace_store].data()[..size].chunks_exact(8) {
            consume(unpack_access(u64::from_le_bytes(entry.try_into().expect("8 bytes"))));
        }
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, mut consume: impl FnMut(&[u64], u64)) {
        let mut partial: HashMap<usize, Vec<i64>> = HashMap::new();
        for (block, executed, sign) in self.partial_runs.drain(..) {
            let count = self.block_traces[block].addresses.len();
            let deltas = partial.entry(block).or_insert_with(|| vec![0; count]);
            deltas[executed..].iter_mut().for_each(|delta| *delta += sign);
        }
        let counts = self.cpu.trace[self.count_store].data_mut();
        for (block, count) in counts.chunks_exact_mut(8).take(self.block_traces.len()).enumerate() {
            let total = i64::from_le_bytes((&*count).try_into().expect("8 bytes"));
            let addresses = &self.block_traces[block].addresses;
            if let Some(deltas) = partial.get(&block) {
                for (address, delta) in addresses.iter().zip(deltas) {
                    if total + delta > 0 {
                        consume(std::slice::from_ref(address), (total + delta) as u64);
                    }
                }
            } else if total > 0 {
                consume(addresses, total as u64);
            }
            count.fill(0);
        }
    }

    /// Drop all translations.
    pub fn flush_code(&mut self) {
        self.invalidate_code(0, u64::MAX);
    }

    /// Add the p-code of this module to a new block group.
    fn instrument(&mut self, group: &BlockGroup) {
        let needed = group.blocks.1 * 8;
        let store = self.cpu.trace[self.count_store].as_mut_any().downcast_mut::<Vec<u64>>().expect("a vector");
        if store.len() * 8 < needed {
            store.resize((group.blocks.1 * 2).max(store.len() * 2), 0);
            self.jit_context_is_stale = true;
        }
        self.block_traces.resize_with(group.blocks.1, BlockTrace::default);

        let mut blocks: Vec<_> = self.code.blocks[group.range()].iter_mut().collect();
        for block in &mut blocks {
            if let BlockExit::Jump { target: Target::Invalid(_, address) } = block.exit {
                let size = block.pcode.instructions.len();
                block.pcode.instructions.truncate(size - 2);
                block.num_instructions -= 1;
                let address = Value::Const(address, self.cpu.arch.reg_pc.size);
                block.exit = BlockExit::Jump { target: Target::External(address) };
            }
        }
        let shadows = Rc::new(collect_shadows(&blocks, &self.registers));
        let repeated = {
            let mut bytes = [0; 16];
            let _ = self.cpu.mem.read_bytes(group.start, &mut bytes, perm::NONE);
            decode::is_repeated_string_instruction(&bytes, self.is_64bit)
        };
        let mut address = 0;
        for (i, block) in blocks.into_iter().enumerate() {
            let id = group.blocks.0 + i;
            let mut output = Vec::with_capacity(block.pcode.instructions.len() * 2);
            let r = &self.registers;
            let [tmp0, tmp1, tmp2] = r.temporaries;
            let mut count_offset = 0;
            if self.enable_trace {
                let limit = (TRACE_CAPACITY - TRACE_MARGIN) as u64 * 8;
                output.push((tmp0.truncate(1), Op::IntLessEqual, limit, r.position).into());
                output.push((Op::HookIf(self.trace_hook), tmp0.truncate(1)).into());
                if block.num_instructions > 0 {
                    let slot = id as u64 * 8;
                    // Safety: the store has a slot for each block.
                    output.push(unsafe { self.count_store.load_unchecked(tmp1, slot) });
                    if i == 0 && let Some(has_prefix) = repeated {
                        let counter = {
                            let name = if self.is_64bit { "RCX" } else { "ECX" };
                            let register = self.cpu.arch.sleigh.get_varnode(name).expect("x86 has ECX");
                            if has_prefix { register.truncate(register.size / 2) } else { register }
                        };
                        let is_done = tmp0.slice(1, 1);
                        output.push((tmp0.truncate(1), Op::IntEqual, r.repeat_pc, group.start).into());
                        output.push((is_done, Op::IntEqual, counter, Value::Const(0, counter.size)).into());
                        output.push((is_done, Op::IntAnd, is_done, tmp0.truncate(1)).into());
                        output.push((tmp2, Op::ZeroExtend, is_done).into());
                        output.push((r.extra_checks, Op::IntAdd, r.extra_checks, tmp2).into());
                        output.push((tmp1, Op::IntSub, tmp1, tmp2).into());
                        output.push((r.repeat_pc, Op::Copy, 0_u64).into());
                    }
                    output.push((tmp1, Op::IntAdd, tmp1, 1_u64).into());
                    count_offset = output.len();
                    // Safety: the store has a slot for each block.
                    output.push(unsafe { self.count_store.store_unchecked(slot, tmp1) });
                }
            }

            let mut divide = None;
            let mut loads_flags = false;
            let mut memory: Vec<(Value, u8, Value)> = Vec::new();
            let mut addresses = Vec::new();
            for op in std::mem::take(&mut block.pcode.instructions) {
                match op.op {
                    Op::InstructionMarker => {
                        if std::mem::take(&mut loads_flags) {
                            output.push((Op::HookIf(self.trap_hook), r.trap_flag).into());
                        }
                        address = op.inputs.first().as_u64();
                        addresses.push(address);
                        output.push(op);
                        memory.clear();
                        for (shadow, register) in shadows.get(&address).into_iter().flatten() {
                            output.push((*shadow, Op::Copy, *register).into());
                        }
                        let mut bytes = [0; 16];
                        let _ = self.cpu.mem.read_bytes(address, &mut bytes, perm::NONE);
                        divide = None;
                        match decode::decode(&bytes, self.is_64bit) {
                            Some((PatchedInstruction::Divide { signed, size }, _)) => divide = Some((signed, size)),
                            Some((PatchedInstruction::LoadsFlags, _)) => loads_flags = true,
                            _ => {}
                        }
                        continue;
                    }
                    Op::Load(RAM_SPACE) => {
                        let source = op.inputs.first();
                        let size = op.output.size;
                        if let Some((.., value)) = memory.iter().find(|(a, s, _)| *a == source && *s == size) {
                            output.push((op.output, Op::Copy, *value).into());
                            forget_overwritten(&mut memory, op.output);
                            continue;
                        }
                        if self.enable_trace {
                            push_access(&mut output, tmp0, source, size, false);
                            output.push(op);
                            push_access_store(&mut output, self.trace_store, r.position, tmp0);
                        } else {
                            output.push(op);
                        }
                        forget_overwritten(&mut memory, op.output);
                        if !overlaps(source, op.output) {
                            memory.push((source, size, op.output.into()));
                        }
                        continue;
                    }
                    Op::Store(RAM_SPACE) => {
                        let [target, value] = op.inputs.get();
                        if self.enable_trace {
                            push_access(&mut output, tmp0, target, value.size(), true);
                            output.push(op);
                            push_access_store(&mut output, self.trace_store, r.position, tmp0);
                        } else {
                            output.push(op);
                        }
                        memory.clear();
                        memory.push((target, value.size(), value));
                        continue;
                    }
                    Op::Load(_) | Op::Store(_) => {
                        output.push((Op::Exception, (ExceptionCode::UnimplementedOp as u32, address)).into());
                        continue;
                    }
                    _ => {}
                }
                output.push(op);
                if op.output != VarNode::NONE {
                    forget_overwritten(&mut memory, op.output);
                }
                let is_division = matches!(op.op, Op::IntDiv | Op::IntSignedDiv);
                if let Some((signed, size)) = divide
                    && is_division
                {
                    let quotient = op.output;
                    let extend = if signed { Op::SignExtend } else { Op::ZeroExtend };
                    let wide = self.registers.shadows[SHADOW_COUNT - 1].truncate(quotient.size);
                    output.push((wide, extend, quotient.truncate(size)).into());
                    output.push((tmp0.truncate(1), Op::IntNotEqual, wide, quotient).into());
                    output.push((Op::HookIf(self.divide_hook), tmp0.truncate(1)).into());
                    divide = None;
                }
            }
            if loads_flags {
                output.push((Op::HookIf(self.trap_hook), r.trap_flag).into());
            }
            if self.enable_trace && (repeated.is_some() || is_repeat_exit(&block.exit, address)) {
                push_repeat_exit(&mut output, &block.exit, address, r, tmp0);
            }
            block.pcode.instructions = output;
            self.block_traces[id] =
                BlockTrace { count_offset, addresses: addresses.into(), shadows: shadows.clone() };
        }
    }
}

const MAX_INSTRUCTIONS_PER_BLOCK: usize = 64;

fn raw_exception(code: u32) -> Exception {
    Exception { code, value: 0 }
}

fn overlaps(value: Value, register: VarNode) -> bool {
    matches!(value, Value::Var(v) if v.id == register.id
        && v.offset < register.offset + register.size && register.offset < v.offset + v.size)
}

/// Forget the memory values that are at an address or in a register that `register` replaces.
fn forget_overwritten(memory: &mut Vec<(Value, u8, Value)>, register: VarNode) {
    memory.retain(|(address, _, value)| !overlaps(*address, register) && !overlaps(*value, register));
}

/// Compute the trace entry of a memory access in `entry`.
fn push_access(output: &mut Vec<pcode::Instruction>, entry: VarNode, address: Value, size: u8, is_write: bool) {
    let flags = if is_write { TRACE_WRITE } else { 0 } | if size > 8 { TRACE_TWICE } else { 0 };
    output.push(match address.size() {
        8 => (entry, Op::Copy, address).into(),
        _ => (entry, Op::ZeroExtend, address).into(),
    });
    output.push((entry, Op::IntLeft, entry, 2_u64).into());
    if flags != 0 {
        output.push((entry, Op::IntOr, entry, flags).into());
    }
}

fn push_access_store(output: &mut Vec<pcode::Instruction>, store: StoreRef, position: VarNode, entry: VarNode) {
    // Safety: each block starts with a check that the store has `TRACE_MARGIN` free entries.
    output.push(unsafe { store.store_unchecked(position, entry) });
    output.push((position, Op::IntAdd, position, 8_u64).into());
}

/// Whether the exit of a block goes back to the instruction at `address`.
fn is_repeat_exit(exit: &BlockExit, address: u64) -> bool {
    exit.targets().any(|target| matches!(target, Target::External(a) if a.const_eq(address)))
}

/// Set `repeat_pc` at the end of an iteration of the repeated string instruction at `address`.
fn push_repeat_exit(
    output: &mut Vec<pcode::Instruction>,
    exit: &BlockExit,
    address: u64,
    registers: &Registers,
    tmp0: VarNode,
) {
    let is_back = |target: &Target| matches!(target, Target::External(a) if a.const_eq(address));
    match exit {
        BlockExit::Jump { target } if is_back(target) => {
            output.push((registers.repeat_pc, Op::Copy, address).into());
        }
        BlockExit::Branch { cond, target, fallthrough } if is_back(target) || is_back(fallthrough) => {
            output.push((tmp0, Op::ZeroExtend, cond.truncate(1)).into());
            if is_back(fallthrough) {
                output.push((tmp0, Op::IntXor, tmp0, 1_u64).into());
            }
            output.push((registers.repeat_pc, Op::IntMul, tmp0, address).into());
        }
        _ => {}
    }
}

/// Find the registers that each instruction changes before its last operation that can fail.
fn collect_shadows(
    blocks: &[&mut icicle_cpu::lifter::Block],
    registers: &Registers,
) -> HashMap<u64, ShadowCopies> {
    let mut shadows: HashMap<u64, ShadowCopies> = HashMap::new();
    let mut written: Vec<VarNode> = Vec::new();
    let mut address = 0;
    for op in blocks.iter().flat_map(|b| &b.pcode.instructions) {
        match op.op {
            Op::InstructionMarker => {
                address = op.inputs.first().as_u64();
                written.clear();
            }
            Op::Load(_) | Op::Store(_) | Op::IntDiv | Op::IntSignedDiv | Op::IntRem | Op::IntSignedRem => {
                if !written.is_empty() {
                    let copies = shadows.entry(address).or_default();
                    for register in written.drain(..) {
                        // The last shadow register is for the check of a division.
                        if copies.len() < SHADOW_COUNT - 1 && !copies.iter().any(|(_, r)| *r == register) {
                            copies.push((registers.shadows[copies.len()].truncate(register.size), register));
                        }
                    }
                }
            }
            _ => {}
        }
        if op.output.id > 0 && op.output.size <= 16 && !written.contains(&op.output) {
            written.push(op.output);
        }
    }
    shadows
}

/// Replace the p-code of the instructions that the engine runs with an exit.
fn patch_system_instructions(
    bytes: Rc<Cell<[u8; 16]>>,
    is_64bit: bool,
) -> icicle_cpu::lifter::PcodePatcher {
    Box::new(move |block| {
        if let Some((PatchedInstruction::System(_), _)) = decode::decode(&bytes.get(), is_64bit)
            && let Some(marker) = block.instructions.first().copied()
        {
            block.instructions.clear();
            block.push(marker);
            block.push((Op::Exception, (SYSTEM_INSTRUCTION, 0_u64)));
        }
    })
}
