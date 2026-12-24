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
    cell::{Cell, RefCell},
    collections::{BTreeSet, HashMap, HashSet},
    rc::Rc,
};

use anyhow::{Result, anyhow};
use icicle_cpu::{
    Cpu, Exception, ExceptionCode, InternalError, StoreRef, ValueSource,
    lifter::{
        Block, BlockExit, BlockGroup, BlockKey, BlockLifter, BlockTable, Context, DecodeError,
        InstructionSource, Target,
    },
    mem::{MemError, MemoryMapping, Mmu, UnallocatedMemory, perm},
};
use indexmap::IndexMap;
use pcode::{Op, RAM_SPACE, Value, VarNode};

use super::{
    decode::{self, Decoded, OpcodeMap},
    lift::{Instruction, Patcher, SYSTEM_INSTRUCTION},
    optimize::{DeadWriteRemover, Simplifier},
    ram_layout::RamLayout,
    x87::X87,
};

/// The number of runs of a block in the interpreter before the JIT compiles it. The compilation costs about as much time
/// as 400 runs.
const HOT_THRESHOLD: u32 = 256;
/// The number of entries of the memory trace.
const TRACE_CAPACITY: usize = 1 << 16;
/// More entries than one block can add.
const TRACE_MARGIN: usize = 1 << 13;
/// The number of shadow registers of an instruction, see `Registers::shadows`.
const SHADOW_COUNT: usize = 24;
/// The number of blocks without an entry that the VM keeps.
const MAX_DEAD_BLOCKS: usize = 1 << 12;
const PAGE_SHIFT: u32 = 12;

/// Exception codes of this module. icicle uses the codes below 0x10000.
const TRACE_FULL: u32 = 0x1_0001;
const TRAP_FLAG_SET: u32 = 0x1_0003;
/// The guest is about to write to the block of code that runs, as Unicorn sees it.
const WRITE_TO_OWN_BLOCK: u32 = 0x1_0004;
/// The argument that has the index in `Vm::write_ranges` for the hook that finds such a write.
const RANGE_ARGUMENT: u16 = 7;

/// The flags of an entry of the memory trace, below the address.
const TRACE_WRITE: u64 = 1;
/// The processor makes two accesses of 8 bytes for the operand.
const TRACE_TWICE: u64 = 2;

/// A memory access of a p-code operation.
struct GuestAccess {
    address: u64,
    size: u8,
    is_write: bool,
    value: u128,
}

/// The largest number of accesses that the processor makes for one operation.
const MAX_ACCESS_PARTS: usize = 2;

impl GuestAccess {
    /// Get the address, the size and the value of each access that the processor makes.
    fn parts(&self) -> impl Iterator<Item = (u64, u8, u64)> + use<> {
        let count = if self.size > 8 { 2 } else { 1 };
        let (address, size, value) = (self.address, self.size.min(8), self.value);
        (0..count).map(move |i| (address.wrapping_add(8 * i), size, (value >> (64 * i)) as u64))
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
    /// The PC is at an instruction that the engine runs, or that the processor does not know, see `system`.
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
    /// Whether the run loop knows that the trap flag is set.
    trap_armed: VarNode,
    trap_flag: VarNode,
    temporaries: [VarNode; 2],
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
    /// The number of runs to add to the execution count of each instruction, because a block stopped before its end.
    /// It is empty if there are none.
    corrections: Vec<i64>,
    /// The shadow copies of the instructions of the block group, by address.
    shadows: Rc<HashMap<u64, ShadowCopies>>,
}

/// An instruction that stopped before its end.
struct Suspended {
    block: usize,
    offset: usize,
    /// The original registers, and their values in the middle of the instruction.
    partial: Vec<(VarNode, u128)>,
    /// The number of accesses of the operation at `offset` that the owner saw already.
    announced: usize,
    /// The number of accesses of the operation at `offset` that the memory trace has already.
    recorded: usize,
}

struct CodeSource<'a> {
    cpu: &'a mut Cpu,
    instruction: &'a Cell<Instruction>,
    is_64bit: bool,
}

impl InstructionSource for CodeSource<'_> {
    fn arch(&self) -> &icicle_cpu::Arch {
        &self.cpu.arch
    }

    fn read_bytes(&mut self, address: u64, buf: &mut [u8]) {
        self.cpu.read_bytes(address, buf);
        let instruction = Instruction::new(buf, self.is_64bit);
        instruction.normalize(buf);
        self.instruction.set(instruction);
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
    dead_write_remover: DeadWriteRemover,
    code: BlockTable,
    jit: icicle_jit::JIT,
    entries: HashMap<EntryKey, Entry>,
    /// The entries that have code in a page.
    entries_by_page: HashMap<u64, Vec<EntryKey>>,
    registers: Registers,
    x87: X87,
    trace_store: StoreRef,
    count_store: StoreRef,
    block_traces: Vec<BlockTrace>,
    suspended: Option<Suspended>,
    /// The block and the offset of the operation that continued last, and the number of its accesses that the memory
    /// trace had before.
    resumed: Option<(usize, usize, usize)>,
    last_instruction: Option<u64>,
    /// The blocks with `BlockTrace::corrections`.
    corrected_blocks: Vec<usize>,
    /// The instructions of dropped blocks, and how often they ran.
    dropped_executions: IndexMap<Box<[u64]>, u64>,
    /// The number of instructions that count but did not run.
    skipped_instructions: u64,
    /// The number of blocks in `code` that no entry uses.
    dead_blocks: usize,
    trace_hook: pcode::HookId,
    trap_hook: pcode::HookId,
    divide_hook: pcode::HookId,
    own_block_hook: pcode::HookId,
    ram_layout: Rc<RefCell<RamLayout>>,
    /// The start and the exclusive end of blocks that write to memory, as Unicorn builds them.
    write_ranges: Rc<RefCell<Vec<(u64, u64)>>>,
    /// The position in the memory trace after which the owner does not see the accesses, see `start_again`.
    quiet_from: Option<u64>,
    /// Whether the instruction that runs is one that started again.
    has_started_again: bool,
    /// The ranges, with inclusive ends, of code that must not run before the owner looks at it.
    watched_code: Vec<(u64, u64)>,
    watched_writes: Vec<(u64, u64)>,
    /// The pages that the guest can run without execute permission.
    executable_pages: BTreeSet<u64>,
    regions: Vec<Region>,
    /// The instruction that the lifter decoded last.
    instruction: Rc<Cell<Instruction>>,
    /// In `step`, stop before each memory access.
    stops_at_accesses: bool,
    /// See `run`.
    stops_between_blocks: bool,
    jit_context_is_stale: bool,
    is_64bit: bool,
    /// The number of runs of a block in the interpreter before the JIT compiles it. The JIT is off if there is none.
    pub jit_threshold: Option<u32>,
    pub enable_trace: bool,
    /// The instruction count at which the owner ends the run. An instruction that changes its own block stops before
    /// its second start if the count is there.
    pub count_limit: u64,
}

const SWITCH_TO_INTERPRETER: Exception = Exception::internal_error(InternalError::SwitchToInterpreter);

/// Write mapped memory one page at a time. A page that gets only zeros needs no memory of the host.
fn write_pages(mem: &mut Mmu, address: u64, data: &[u8]) -> Result<(), MemError> {
    let start = (0x1000 - (address as usize & 0xfff)) & 0xfff;
    let (head, body) = data.split_at(start.min(data.len()));
    mem.write_bytes_large(address, head, perm::NONE)?;
    let pages = body.chunks_exact(0x1000);
    let (tail, tail_offset) = (pages.remainder(), data.len() - pages.remainder().len());
    let mut zeros = 0;
    let mut next = address.wrapping_add(start as u64);
    for page in pages {
        if page.iter().all(|byte| *byte == 0) {
            zeros += 0x1000;
        } else {
            mem.fill_mem(next - zeros, zeros, 0)?;
            zeros = 0;
            // This write gives the page memory of its own.
            mem.write(next, [page[0]], perm::NONE)?;
            let index = mem.get_physical_index(next).ok_or(MemError::Unmapped)?;
            mem.get_physical_mut(index).data_mut().data.copy_from_slice(page);
        }
        next = next.wrapping_add(0x1000);
    }
    mem.fill_mem(next.wrapping_sub(zeros), zeros, 0)?;
    mem.write_bytes_large(address.wrapping_add(tail_offset as u64), tail, perm::NONE)
}

impl Vm {
    /// Build a VM for 32-bit or 64-bit x86.
    pub fn new(is_64bit: bool) -> Result<Self> {
        let (mut cpu, mut lifter) = super::sleigh::build(is_64bit)?;
        let mut add = |name: &str, size| {
            cpu.arch.sleigh.add_custom_reg(name, size).ok_or_else(|| anyhow!("add the register {name}"))
        };
        let registers = Registers {
            position: add("trace_position", 8)?,
            trap_armed: add("trace_trap_armed", 1)?,
            temporaries: [add("trace_tmp0", 8)?, add("trace_tmp1", 8)?],
            shadows: (0..SHADOW_COUNT)
                .map(|i| add(&format!("trace_shadow{i}"), 16))
                .collect::<Result<_>>()?,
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
        let divide_hook = cpu.add_hook(|cpu: &mut Cpu, _: u64| {
            cpu.exception = raw_exception(ExceptionCode::DivisionException as u32)
        });
        let ram_layout: Rc<RefCell<RamLayout>> = Rc::default();
        let write_ranges: Rc<RefCell<Vec<(u64, u64)>>> = Rc::default();
        let (layout, ranges) = (ram_layout.clone(), write_ranges.clone());
        let own_block_hook = cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
            let end = cpu.read_var::<u64>(position) as usize;
            let entry = cpu.trace[trace_store].data()[end - 8..end].try_into().expect("8 bytes");
            let entry = u64::from_le_bytes(entry);
            let size = if entry & TRACE_TWICE != 0 { 16 } else { 8 };
            let (begin, end) = ranges.borrow()[cpu.args[RANGE_ARGUMENT as usize] as usize];
            let address = ((entry as i64) >> 2) as u64;
            if layout.borrow().is_write_to_code(address, size, begin, end) {
                cpu.exception = raw_exception(WRITE_TO_OWN_BLOCK);
            }
        });

        let instruction: Rc<Cell<Instruction>> = Rc::default();
        let x87 = X87::new(&mut cpu)?;
        let mut patcher = Patcher::new(&mut cpu, x87, is_64bit, instruction.clone())?;
        let mut simplifier = Simplifier::default();
        lifter.patchers.push(Box::new(move |block| {
            patcher.patch(block);
            simplifier.run(block);
        }));
        cpu.mem.set_capacity(usize::MAX);
        let jit = icicle_jit::JIT::new(&cpu);
        Ok(Self {
            cpu,
            lifter,
            dead_write_remover: DeadWriteRemover::default(),
            code: BlockTable::default(),
            jit,
            entries: HashMap::new(),
            entries_by_page: HashMap::new(),
            registers,
            x87,
            trace_store,
            count_store,
            block_traces: Vec::new(),
            suspended: None,
            resumed: None,
            last_instruction: None,
            corrected_blocks: Vec::new(),
            dropped_executions: IndexMap::new(),
            skipped_instructions: 0,
            dead_blocks: 0,
            trace_hook,
            trap_hook,
            divide_hook,
            own_block_hook,
            ram_layout,
            write_ranges,
            quiet_from: None,
            has_started_again: false,
            count_limit: u64::MAX,
            watched_code: Vec::new(),
            watched_writes: Vec::new(),
            executable_pages: BTreeSet::new(),
            regions: Vec::new(),
            instruction,
            stops_at_accesses: false,
            stops_between_blocks: false,
            jit_context_is_stale: true,
            is_64bit,
            jit_threshold: Some(HOT_THRESHOLD),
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

    /// Whether the owner does not see the memory accesses.
    pub fn is_quiet(&self) -> bool {
        self.quiet_from.is_some()
    }

    /// Show the memory accesses to the owner again.
    pub fn end_quiet(&mut self) {
        if let Some(position) = self.quiet_from.take() {
            let end = self.cpu.read_var::<u64>(self.registers.position);
            self.cpu.write_var(self.registers.position, position.min(end));
        }
    }

    /// Forget the rest of an instruction that stopped before its end, so that it runs again from the start.
    pub fn drop_suspended(&mut self) {
        self.suspended = None;
    }

    pub fn is_suspended(&self) -> bool {
        self.suspended.is_some()
    }

    pub fn x87(&self) -> X87 {
        self.x87
    }

    /// Check if the guest can fetch the instruction at an address.
    pub fn find_fetch_fault(&mut self, address: u64) -> Option<VmExit> {
        self.get_or_lift((address, true)).err()
    }

    /// Get the range, with an inclusive end, of the translation at the PC.
    pub fn code_range_at_pc(&self) -> Option<(u64, u64)> {
        let group = self.entries.get(&(self.pc(), false))?.group;
        Some((group.start, group.end - 1))
    }

    /// The number of instructions that started. A repeated string instruction counts one for each iteration, and one
    /// for the check that ends it.
    pub fn instruction_count(&self) -> u64 {
        self.cpu.icount() + self.skipped_instructions
    }

    /// Count an instruction that does not run.
    pub fn count_skipped_instruction(&mut self, address: u64) {
        self.skipped_instructions += 1;
        self.add_dropped_executions([address].into(), 1);
        self.last_instruction = Some(address);
    }

    fn add_dropped_executions(&mut self, addresses: Box<[u64]>, count: u64) {
        *self.dropped_executions.entry(addresses).or_insert(0) += count;
    }

    /// The address of the instruction that ran last.
    pub fn last_instruction(&self) -> Option<u64> {
        self.last_instruction
    }

    /// Run at most `fuel` instructions. If `is_exact` is not set, the guest can stop before the last instructions, so
    /// that the PC stays at the start of a translation.
    pub fn run(&mut self, fuel: u64, is_exact: bool) -> VmExit {
        self.stops_between_blocks = !is_exact;
        self.cpu.update_fuel(fuel);
        let exit = self.run_blocks();
        self.stops_between_blocks = false;
        self.cpu.update_fuel(0);
        exit
    }

    /// Run the code at the PC to the end of its translation, also if it is watched.
    pub fn run_watched(&mut self, fuel: u64) -> VmExit {
        self.cpu.update_fuel(fuel);
        let exit = match self.get_or_lift((self.pc(), false)) {
            Ok(group) => self.run_group(group),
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
        let stops_at_accesses = stops_at_accesses && !self.is_quiet();
        let exit = if let Some(suspended) = self.suspended.take() {
            self.cpu.update_fuel(0);
            self.resume(suspended, stops_at_accesses)
        } else {
            self.cpu.update_fuel(1);
            let pc = self.pc();
            match self.get_or_lift((pc, true)) {
                Ok(group) => {
                    self.stops_at_accesses = stops_at_accesses;
                    let exit = self.interpret(group.blocks.0, 0, 0);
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
        for &(register, value) in &suspended.partial {
            self.write_wide(register, value);
        }
        self.note_partial_run(suspended.block, suspended.offset, 1);
        self.record_remaining_accesses(&suspended);
        self.resumed = Some((suspended.block, suspended.offset, suspended.recorded));
        self.stops_at_accesses = stops_at_accesses;
        let exit = self.interpret(suspended.block, suspended.offset, suspended.announced);
        self.stops_at_accesses = false;
        self.resumed = None;
        exit
    }

    /// Add the accesses of an operation that failed before, and that runs again, to the memory trace.
    fn record_remaining_accesses(&mut self, suspended: &Suspended) {
        let op = self.code.blocks[suspended.block].pcode.instructions[suspended.offset];
        if !self.enable_trace || suspended.recorded >= MAX_ACCESS_PARTS {
            return;
        }
        let access =
            self.get_access(&op).expect("only a memory access has accesses that are not in the trace");
        let position = self.cpu.read_var::<u64>(self.registers.position);
        let mut position = position as usize;
        for (address, ..) in access.parts().skip(suspended.recorded) {
            let entry = address << 2 | if access.is_write { TRACE_WRITE } else { 0 };
            let trace = self.cpu.trace[self.trace_store].data_mut();
            trace[position..position + 8].copy_from_slice(&entry.to_le_bytes());
            position += 8;
        }
        self.cpu.write_var::<u64>(self.registers.position, position as u64);
    }

    fn run_blocks(&mut self) -> VmExit {
        if let Some(suspended) = self.suspended.take()
            && let Some(exit) = self.finish_instruction(suspended)
        {
            return exit;
        }
        loop {
            if self.cpu.fuel.remaining <= 0 {
                return VmExit::Fuel;
            }
            let pc = self.pc();
            if self.find_compiled(pc) {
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
            if self.jit_threshold.is_some_and(|threshold| entry.runs > threshold) {
                self.compile(group);
                continue;
            }
            if let Some(exit) = self.run_group(group) {
                return exit;
            }
        }
    }

    /// Run a block group in the interpreter. The registers are correct only at some places in a block, see
    /// `DeadWriteRemover`, so run one instruction if the fuel ends in the block.
    fn run_group(&mut self, group: BlockGroup) -> Option<VmExit> {
        let size: u32 = self.code.blocks[group.range()].iter().map(|block| block.num_instructions).sum();
        if self.cpu.fuel.remaining >= size as i64 {
            return self.interpret(group.blocks.0, 0, 0);
        }
        if self.stops_between_blocks {
            self.cpu.write_pc(group.start);
            return Some(VmExit::Fuel);
        }
        match self.get_or_lift((group.start, true)) {
            Ok(group) => self.interpret(group.blocks.0, 0, 0),
            Err(exit) => Some(exit),
        }
    }

    /// Run an instruction that stopped before its end to its end.
    fn finish_instruction(&mut self, suspended: Suspended) -> Option<VmExit> {
        let fuel = std::mem::replace(&mut self.cpu.fuel.remaining, 0);
        let exit = self.resume(suspended, false);
        self.cpu.fuel.remaining = fuel;
        exit.filter(|exit| *exit != VmExit::Fuel)
    }

    /// Whether the JIT compiled the code at an address. The code then has the entry in the table of `lookup_fast`, that
    /// it shares with other addresses.
    fn find_compiled(&mut self, address: u64) -> bool {
        if self.jit.lookup_fast(address).is_some() {
            return true;
        }
        let function = self.jit.entry_points.get(&BlockKey { vaddr: address, isa_mode: 0 }).copied();
        if let Some(function) = function {
            self.jit.add_fast_lookup(address, function);
        }
        function.is_some()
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
            self.note_last_instruction(block, None);
            return None;
        }
        if self.cpu.exception == SWITCH_TO_INTERPRETER {
            // The fuel ends in the block.
            let start = self.code.blocks[block].entry.map(|key| (key.vaddr, false));
            return match start.and_then(|key| self.entries.get(&key)) {
                Some(entry) if entry.group.blocks.0 == block => self.run_group(entry.group),
                _ => self.interpret(block, offset, 0),
            };
        }
        // The compiled code takes the fuel of a block at the end of the block.
        self.cpu.fuel.remaining -= self.count_executed(block, offset) as i64;
        self.handle_stop(block, offset)
    }

    /// Run p-code in the interpreter to the end of the block group. Return `None` if the PC is at the next block. The
    /// owner saw the first `announced` accesses of the operation at `offset` already.
    fn interpret(&mut self, mut block: usize, mut offset: usize, mut announced: usize) -> Option<VmExit> {
        self.cpu.exception.clear();
        let code = std::mem::take(&mut self.code);
        let stop = loop {
            let pcode = &code.blocks[block].pcode;
            if self.stops_at_accesses {
                if let Some(stop) = self.interpret_with_stops(pcode, offset, &mut announced) {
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
                    self.note_last_instruction(block, None);
                    self.cpu.write_pc(address);
                    break None;
                }
                Target::Invalid(_, address) => {
                    self.note_last_instruction(block, None);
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
                self.suspended.as_mut().expect("the instruction was just suspended").announced = announced;
                Some(exit)
            }
        }
    }

    /// Run the p-code of a block, and stop before each memory access.
    fn interpret_with_stops(
        &mut self,
        block: &pcode::Block,
        offset: usize,
        announced: &mut usize,
    ) -> Option<(usize, Option<VmExit>)> {
        for (i, op) in block.instructions.iter().enumerate().skip(offset) {
            let skipped = std::mem::take(announced);
            if let Some(access) = self.get_access(op) {
                for (part, (address, size, value)) in access.parts().enumerate().skip(skipped) {
                    if self.can_access(address, access.is_write) {
                        *announced = part + 1;
                        let is_write = access.is_write;
                        return Some((i, Some(VmExit::BeforeAccess { address, size, is_write, value })));
                    }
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
        self.note_last_instruction(block, Some(offset));
        let instruction =
            self.code.blocks[block].pcode.address_of(offset).unwrap_or(self.code.blocks[block].start);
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
            WRITE_TO_OWN_BLOCK => return self.start_again(block, offset, instruction),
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
        Some(match ExceptionCode::from_u32(exception.code) {
            ExceptionCode::DivisionException => VmExit::DivideError,
            code if code as u32 == SYSTEM_INSTRUCTION => VmExit::System,
            ExceptionCode::InvalidInstruction => VmExit::System,
            code => VmExit::Unsupported(code as u32),
        })
    }

    /// Count an instruction and its accesses a second time, and end it. `offset` is before the operation that writes.
    ///
    /// If the write is not aligned, Unicorn does not call the hooks for memory accesses from the second start of the
    /// instruction to the next start of the emulation.
    fn start_again(&mut self, block: usize, offset: usize, instruction: u64) -> Option<VmExit> {
        let instructions = &self.code.blocks[block].pcode.instructions;
        let access = self.get_access(&instructions[offset + 1]).expect("the hook is before a write");
        let index = instructions[offset - 1].inputs.first().as_u64() as usize;
        let range = self.write_ranges.borrow()[index];
        let part = access.parts().find(|(address, size, _)| {
            self.ram_layout.borrow().is_write_to_code(*address, *size, range.0, range.1)
        });
        self.suspend(block, offset + 1);
        let mut stops_at_accesses = self.stops_at_accesses;
        if let Some((address, size, _)) = part
            && !self.has_started_again
            && self.can_access(address, true)
            && self.can_access(address.wrapping_add(size as u64 - 1), true)
        {
            let instructions = &self.code.blocks[block].pcode.instructions;
            let earlier = instructions[..offset].iter().rev().take_while(|op| op.op != Op::InstructionMarker);
            let is_access =
                |op: &&pcode::Instruction| matches!(op.op, Op::Load(RAM_SPACE) | Op::Store(RAM_SPACE));
            let count = earlier.filter(is_access).count();
            let position = self.cpu.read_var::<u64>(self.registers.position) as usize;
            let trace = self.cpu.trace[self.trace_store].data_mut();
            let entries = position - 8 * (count + 1)..position;
            trace.copy_within(entries.clone(), position);
            if address == access.address {
                // The first start of the instruction makes only the first part of the write.
                trace[position - 8] &= !(TRACE_TWICE as u8);
            }
            if self.instruction_count() >= self.count_limit {
                self.suspended = None;
                self.restore_shadows(block, instruction);
                self.cpu.write_pc(instruction);
                return Some(VmExit::Fuel);
            }
            self.cpu.write_var::<u64>(self.registers.position, (position + entries.len()) as u64);
            if !address.is_multiple_of(size as u64) {
                self.quiet_from.get_or_insert(position as u64);
                stops_at_accesses = false;
            }
            self.cpu.fuel.remaining -= 1;
            self.add_dropped_executions([instruction].into(), 1);
        }
        let suspended = self.suspended.take().expect("the instruction was just suspended");
        let fuel = std::mem::replace(&mut self.cpu.fuel.remaining, 0);
        let is_nested = std::mem::replace(&mut self.has_started_again, true);
        let exit = self.resume(suspended, stops_at_accesses);
        self.has_started_again = is_nested;
        self.cpu.fuel.remaining = fuel;
        exit.filter(|exit| *exit != VmExit::Fuel)
    }

    fn handle_memory_error(
        &mut self,
        code: ExceptionCode,
        block: usize,
        offset: usize,
        instruction: u64,
    ) -> Option<VmExit> {
        let op = self.code.blocks[block].pcode.instructions[offset];
        let access = self.get_access(&op).expect("only a memory access raises the exception");
        let (address, last) = (access.address, access.address.wrapping_add(access.size as u64 - 1));
        self.suspend_with_shadows(block, offset, instruction);
        let Some(fault) = self.find_fault(&access) else {
            if !access.is_write {
                return Some(VmExit::Unsupported(code as u32));
            }
            if !self.is_quiet()
                && self.watched_writes.iter().any(|(begin, end)| *begin <= last && address <= *end)
            {
                return Some(VmExit::WatchedWrite { address, size: access.size });
            }
            // The write changes code. Drop the translation, end the instruction, and look the next code up again.
            self.release_code_bytes(address, last);
            let suspended = self.suspended.take().expect("the instruction was just suspended");
            return self.finish_instruction(suspended);
        };
        self.forget_accesses(block, offset, &access, fault.0);
        Some(fault.1)
    }

    /// Get the memory access of an operation.
    fn get_access(&self, op: &pcode::Instruction) -> Option<GuestAccess> {
        let [address, value] = op.inputs.get();
        let (is_write, size) = match op.op {
            Op::Load(RAM_SPACE) => (false, op.output.size),
            Op::Store(RAM_SPACE) => (true, value.size()),
            _ => return None,
        };
        let value = if is_write { self.cpu.read_dynamic(value).zxt() } else { 0 };
        Some(GuestAccess { address: self.cpu.read_dynamic(address).zxt(), size, is_write, value })
    }

    fn can_access(&self, address: u64, is_write: bool) -> bool {
        let needed = if is_write { perm::WRITE } else { perm::READ };
        self.region_at(address).is_some_and(|region| region.perms & needed != 0)
    }

    /// Find the part of an access that fails. Return the number of accesses that the processor started in mapped
    /// memory, and the exit.
    fn find_fault(&self, access: &GuestAccess) -> Option<(usize, VmExit)> {
        let is_write = access.is_write;
        for (i, (address, size, value)) in access.parts().enumerate() {
            let last = address.wrapping_add(size as u64 - 1);
            let is_mapped = |address| self.region_at(address).is_some();
            let started = i + is_mapped(address) as usize;
            if !self.can_access(address, is_write) {
                let is_mapped = is_mapped(address);
                return Some((started, VmExit::Memory { address, size, is_write, is_mapped, value }));
            }
            if !self.can_access(last, is_write) {
                let page = last & !0xfff;
                let (size, value) =
                    if is_write { (1, value >> (8 * (page - address)) & 0xFF) } else { (size, value) };
                let is_mapped = is_mapped(page);
                return Some((started, VmExit::Memory { address: page, size, is_write, is_mapped, value }));
            }
        }
        None
    }

    /// Remove the parts of a failed access after the first `started` ones from the memory trace.
    fn forget_accesses(&mut self, block: usize, offset: usize, access: &GuestAccess, started: usize) {
        let suspended = self.suspended.as_mut().expect("the instruction was just suspended");
        let count = access.parts().count();
        let resumed = self.resumed.filter(|resumed| (resumed.0, resumed.1) == (block, offset));
        let kept = started.max(resumed.map_or(0, |resumed| resumed.2.min(count)));
        if !self.enable_trace || kept == count {
            return;
        }
        suspended.recorded = kept;
        let position = self.cpu.read_var::<u64>(self.registers.position);
        if resumed.is_none() && kept == 1 {
            // One entry has both parts.
            self.cpu.trace[self.trace_store].data_mut()[position as usize - 8] &= !(TRACE_TWICE as u8);
        } else {
            let removed = if resumed.is_none() { 1 } else { count - kept };
            self.cpu.write_var(self.registers.position, position - 8 * removed as u64);
        }
    }

    /// Record the instruction that ran last: the last of a block, or the last one before the p-code at `offset`.
    fn note_last_instruction(&mut self, block: usize, offset: Option<usize>) {
        let addresses = &self.block_traces[block].addresses;
        let executed = offset.map_or(addresses.len(), |offset| self.count_executed(block, offset));
        self.last_instruction =
            executed.checked_sub(1).and_then(|i| addresses.get(i).copied()).or(self.last_instruction);
    }

    fn count_executed(&self, block: usize, offset: usize) -> usize {
        let instructions = &self.code.blocks[block].pcode.instructions[..offset];
        instructions.iter().filter(|op| op.op == Op::InstructionMarker).count()
    }

    fn suspend(&mut self, block: usize, offset: usize) {
        self.note_partial_run(block, offset, -1);
        let pc = self.code.blocks[block].pcode.address_of(offset).unwrap_or(self.pc());
        self.cpu.write_pc(pc);
        self.suspended = Some(Suspended {
            block,
            offset,
            partial: Vec::new(),
            announced: MAX_ACCESS_PARTS,
            recorded: MAX_ACCESS_PARTS,
        });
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
            let trace = &mut self.block_traces[block];
            if executed < trace.addresses.len() {
                if trace.corrections.is_empty() {
                    trace.corrections = vec![0; trace.addresses.len()];
                    self.corrected_blocks.push(block);
                }
                trace.corrections[executed..].iter_mut().for_each(|correction| *correction += sign);
            }
        }
    }

    fn get_or_lift(&mut self, key: EntryKey) -> Result<BlockGroup, VmExit> {
        match self.entries.get(&key) {
            Some(entry) => Ok(entry.group),
            None => {
                self.free_dead_blocks();
                self.lift(key)
            }
        }
    }

    /// Drop all blocks if most of them are dead. The JIT cannot free the code of one block.
    fn free_dead_blocks(&mut self) {
        let live_blocks = self.code.blocks.len() - self.dead_blocks;
        if self.dead_blocks < MAX_DEAD_BLOCKS.max(live_blocks) || self.suspended.is_some() {
            return;
        }
        let mut executions = std::mem::take(&mut self.dropped_executions);
        self.drain_executions(|addresses, count| *executions.entry(addresses.into()).or_insert(0) += count);
        self.dropped_executions = executions;
        self.entries.clear();
        self.entries_by_page.clear();
        self.code = BlockTable::default();
        self.block_traces.clear();
        self.write_ranges.borrow_mut().clear();
        self.dead_blocks = 0;
        // Safety: no compiled code runs now, and the module has no references to it.
        unsafe { self.jit.reset() };
    }

    fn lift(&mut self, key: EntryKey) -> Result<BlockGroup, VmExit> {
        let (address, is_single) = key;
        self.code.disasm.clear();
        self.lifter.settings.max_instructions_per_block =
            if is_single { 1 } else { MAX_INSTRUCTIONS_PER_BLOCK };
        self.lifter.set_context(self.cpu.arch.isa_mode_context[0]);
        let mut source =
            CodeSource { cpu: &mut self.cpu, instruction: &self.instruction, is_64bit: self.is_64bit };
        let block_key = BlockKey { vaddr: address, isa_mode: 0 };
        let group = match self.lifter.lift_block(&mut Context::new(&mut source, &mut self.code, block_key)) {
            Ok(group) => group,
            Err(DecodeError::NonExecutableMemory) => {
                let fault = self.find_unfetchable_byte(address, 16);
                return Err(fault.unwrap_or(VmExit::Fetch { address, is_mapped: true }));
            }
            Err(_) => self.add_system_block(address)?,
        };
        self.instrument(&group);
        let temporaries = &self.cpu.arch.temporaries;
        let is_temporary = |id| id < 0 || temporaries.contains(&id);
        self.dead_write_remover.run(&mut self.code.blocks[group.range()], is_temporary);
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

    /// Add a block for an instruction that the specification does not have.
    fn add_system_block(&mut self, address: u64) -> Result<BlockGroup, VmExit> {
        let mut bytes = [0; 16];
        self.peek(address, &mut bytes);
        let length =
            decode::decode(&bytes, self.is_64bit).map_or(decode::MAX_LENGTH, |decoded| decoded.length);
        if let Some(fault) = self.find_unfetchable_byte(address, length as u64) {
            return Err(fault);
        }
        self.cpu.mem.ensure_executable(address, length as u64);
        let end = address + length as u64;
        let mut pcode = pcode::Block::new();
        pcode.push((Op::InstructionMarker, (address, length as u64)));
        pcode.push((Op::Exception, (SYSTEM_INSTRUCTION, 0_u64)));
        let target = Target::External(Value::Const(end, self.cpu.arch.reg_pc.size));
        let id = self.code.blocks.len();
        self.code.blocks.push(Block {
            pcode,
            entry: Some(BlockKey { vaddr: address, isa_mode: 0 }),
            start: address,
            end,
            context: 0,
            exit: BlockExit::Jump { target },
            breakpoints: 0,
            num_instructions: 1,
        });
        Ok(BlockGroup { blocks: (id, id + 1), start: address, end })
    }

    fn find_unfetchable_byte(&self, address: u64, size: u64) -> Option<VmExit> {
        let is_executable = |a: &u64| self.region_at(*a).is_some_and(|r| r.perms & perm::EXEC != 0);
        let address = (0..size).map(|i| address.wrapping_add(i)).find(|a| !is_executable(a))?;
        Some(VmExit::Fetch { address, is_mapped: self.region_at(address).is_some() })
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
        let overlaps = |key: &EntryKey| {
            self.entries.get(key).is_some_and(|e| e.group.start <= end && begin < e.group.end)
        };
        let mut keys: Vec<EntryKey> = if (end - begin) >> PAGE_SHIFT > self.entries_by_page.len() as u64 {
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
            self.dead_blocks += entry.group.range().len();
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
        let regions: Vec<Region> =
            self.regions[first..].iter().take_while(|r| r.begin <= end).copied().collect();
        for region in regions {
            let (from, to) = (region.begin.max(begin), region.end.min(end));
            self.update_permissions(from, to, region.perms);
            for page in self.executable_pages.range(from..=to).copied().collect::<Vec<_>>() {
                self.update_permissions(page, page | 0xfff, region.perms | perm::EXEC);
            }
            for (watch_begin, watch_end) in self.watched_writes.clone() {
                let (from, to) = (from.max(watch_begin), to.min(watch_end));
                if from > to {
                    continue;
                }
                self.update_permissions(from, to, region.perms & !perm::WRITE);
                let pages = self.executable_pages.range(from & !0xfff..=to).copied().collect::<Vec<_>>();
                for page in pages {
                    let perms = (region.perms | perm::EXEC) & !perm::WRITE;
                    self.update_permissions(page.max(from), (page | 0xfff).min(to), perms);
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

    /// Let the guest run the code of a page, and keep the permissions of its region.
    pub fn allow_execution(&mut self, page: u64) {
        self.executable_pages.insert(page);
        self.invalidate_code(page, page | 0xfff);
        self.update_protection(page, page | 0xfff);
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
    pub fn is_mapped(&self, begin: u64, end: u64) -> bool {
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
        self.ram_layout.borrow_mut().map(begin, end, perms & perm::EXEC != 0);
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
        self.executable_pages.retain(|page| !(begin..=end).contains(page));
        let regions = self.split_regions(begin, end);
        self.regions.drain(regions);
        self.ram_layout.borrow_mut().unmap(begin, end);
        self.cpu.mem.unmap_memory_len(begin, end - begin + 1);
        self.cpu.mem.mapping_changed = false;
        Ok(())
    }

    pub fn protect(&mut self, begin: u64, end: u64, perms: u8) -> Result<()> {
        if !self.is_mapped(begin, end) {
            return Err(anyhow!("0x{begin:x}-0x{end:x} is not mapped"));
        }
        self.invalidate_code(begin, end);
        self.executable_pages.retain(|page| !(begin..=end).contains(page));
        for i in self.split_regions(begin, end) {
            self.regions[i].perms = perms;
        }
        self.ram_layout.borrow_mut().protect(begin, end, perms & perm::EXEC != 0);
        self.update_protection(begin, end);
        Ok(())
    }

    /// Read memory, whatever its permissions are. Return false if a part of the range is not mapped.
    ///
    /// The last 15 bytes of the address space are never mapped.
    pub fn read(&mut self, address: u64, buf: &mut [u8]) -> bool {
        const LAST_ALIGNED: u64 = !0xf;
        if address > LAST_ALIGNED {
            return buf.is_empty();
        }
        if buf.len() < 0x1000 {
            return self.cpu.mem.read_bytes_large(address, buf, perm::NONE).is_ok();
        }
        let Some(last) = address.checked_add(buf.len() as u64 - 1) else { return false };
        if last > LAST_ALIGNED || !self.is_mapped(address, last) {
            return false;
        }
        buf.fill(0);
        for (start, data) in self.written_pages(address, last) {
            let offset = (start - address) as usize;
            buf[offset..offset + data.len()].copy_from_slice(data);
        }
        true
    }

    /// Get the address and the data of each page of a range that is not known to be zero. `end` is inclusive.
    ///
    /// The first and the last item hold only the part of the page in the range.
    pub fn written_pages(&self, begin: u64, end: u64) -> impl Iterator<Item = (u64, &[u8])> {
        (begin >> 12..=end >> 12).filter_map(move |page| {
            let index = self.cpu.mem.get_physical_index(page << 12).filter(|index| !index.is_zero_page())?;
            let from = if page == begin >> 12 { begin & 0xfff } else { 0 };
            let to = if page == end >> 12 { end & 0xfff } else { 0xfff };
            let data = &self.cpu.mem.get_physical(index).data().data;
            Some(((page << 12) + from, &data[from as usize..=to as usize]))
        })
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
        let is_written = if data.len() < 0x1000 {
            mem.write_bytes_large(address, data, perm::NONE).is_ok()
        } else {
            write_pages(mem, address, data).is_ok()
        };
        mem.detect_self_modifying_code = detects;
        is_written
    }

    /// Hand the address of each memory access since the last call to `consume`, and whether it is a write.
    pub fn drain_accesses(&mut self, mut consume: impl FnMut(u64, bool)) {
        let end = self.cpu.read_var::<u64>(self.registers.position);
        self.cpu.write_var::<u64>(self.registers.position, 0);
        let size = self.quiet_from.as_mut().map_or(end, |from| std::mem::take(from).min(end)) as usize;
        for entry in self.cpu.trace[self.trace_store].data()[..size].chunks_exact(8) {
            let entry = u64::from_le_bytes(entry.try_into().expect("8 bytes"));
            let (address, is_write) = (((entry as i64) >> 2) as u64, entry & TRACE_WRITE != 0);
            consume(address, is_write);
            if entry & TRACE_TWICE != 0 {
                consume(address.wrapping_add(8), is_write);
            }
        }
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, mut consume: impl FnMut(&[u64], u64)) {
        for (addresses, count) in std::mem::take(&mut self.dropped_executions) {
            consume(&addresses, count);
        }
        let store =
            self.cpu.trace[self.count_store].as_mut_any().downcast_mut::<Vec<u64>>().expect("a vector");
        let mut consume_block = |trace: &mut BlockTrace, count: &mut u64| {
            let total = std::mem::take(count) as i64;
            let corrections = std::mem::take(&mut trace.corrections);
            if corrections.is_empty() {
                if total > 0 {
                    consume(&trace.addresses, total as u64);
                }
                return;
            }
            for (address, correction) in trace.addresses.iter().zip(corrections) {
                if total + correction > 0 {
                    consume(std::slice::from_ref(address), (total + correction) as u64);
                }
            }
        };
        for block in self.corrected_blocks.drain(..) {
            consume_block(&mut self.block_traces[block], &mut store[block]);
        }
        for (block, count) in store.iter_mut().enumerate().filter(|(_, count)| **count != 0) {
            consume_block(&mut self.block_traces[block], count);
        }
    }

    /// Drop all translations.
    pub fn flush_code(&mut self) {
        self.invalidate_code(0, u64::MAX);
    }

    /// Add the p-code of this module to a new block group.
    fn instrument(&mut self, group: &BlockGroup) {
        let needed = group.blocks.1 * 8;
        let store =
            self.cpu.trace[self.count_store].as_mut_any().downcast_mut::<Vec<u64>>().expect("a vector");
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
        let ranges = find_block_ranges(&blocks, &mut self.cpu, self.is_64bit);
        let first_range = self.write_ranges.borrow().len();
        self.write_ranges.borrow_mut().extend(&ranges);
        let shadows = Rc::new(collect_shadows(&blocks, &self.registers, self.x87.operand.id));
        let mut address = 0;
        for (i, block) in blocks.into_iter().enumerate() {
            let id = group.blocks.0 + i;
            let mut output = Vec::with_capacity(block.pcode.instructions.len() * 2);
            let r = &self.registers;
            let [tmp0, tmp1] = r.temporaries;
            let mut count_offset = 0;
            if self.enable_trace {
                let limit = (TRACE_CAPACITY - TRACE_MARGIN) as u64 * 8;
                output.push((tmp0.truncate(1), Op::IntLessEqual, limit, r.position).into());
                output.push((Op::HookIf(self.trace_hook), tmp0.truncate(1)).into());
                if block.num_instructions > 0 {
                    let slot = id as u64 * 8;
                    // Safety: the store has a slot for each block.
                    output.push(unsafe { self.count_store.load_unchecked(tmp1, slot) });
                    output.push((tmp1, Op::IntAdd, tmp1, 1_u64).into());
                    count_offset = output.len();
                    // Safety: the store has a slot for each block.
                    output.push(unsafe { self.count_store.store_unchecked(slot, tmp1) });
                }
            }

            let mut divide = None;
            let mut loads_flags = false;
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
                        for (shadow, register) in shadows.get(&address).into_iter().flatten() {
                            output.push((*shadow, Op::Copy, *register).into());
                        }
                        let mut bytes = [0; 16];
                        let _ = self.cpu.mem.read_bytes(address, &mut bytes, perm::NONE);
                        divide = None;
                        if let Ok(decoded) = decode::decode(&bytes, self.is_64bit) {
                            divide = get_division(&decoded);
                            loads_flags = decoded.map == OpcodeMap::OneByte && decoded.opcode == 0x9D;
                        }
                        continue;
                    }
                    Op::Load(RAM_SPACE) => {
                        if self.enable_trace {
                            push_access(&mut output, tmp0, op.inputs.first(), op.output.size, false);
                            push_access_store(&mut output, self.trace_store, r.position, tmp0);
                        }
                    }
                    Op::Store(RAM_SPACE) => {
                        let [target, value] = op.inputs.get();
                        if self.enable_trace {
                            push_access(&mut output, tmp0, target, value.size(), true);
                            push_access_store(&mut output, self.trace_store, r.position, tmp0);
                            // Only a write to the same place of a page as the block can change it.
                            let before = value.size() as u64 - 1;
                            let size = target.size();
                            let i = ranges.iter().rposition(|range| range.0 <= address).unwrap_or(0);
                            let (range, index) = (ranges[i], first_range + i);
                            let start = Value::Const(
                                range.0.wrapping_sub(before) & u64::MAX >> (64 - 8 * size),
                                size,
                            );
                            let is_near = tmp0.truncate(1);
                            let length = range.1 - range.0 + before;
                            output.push((tmp1.truncate(size), Op::IntSub, target, start).into());
                            output.push((tmp1.truncate(2), Op::IntAnd, tmp1.truncate(2), 0xfff_u16).into());
                            output.push(
                                (is_near, Op::IntLess, tmp1.truncate(2), length.min(0x1000) as u16).into(),
                            );
                            output.push((Op::Arg(RANGE_ARGUMENT), index as u64).into());
                            output.push((Op::HookIf(self.own_block_hook), is_near).into());
                        }
                    }
                    Op::Load(_) | Op::Store(_) => {
                        output.push((Op::Exception, (ExceptionCode::UnimplementedOp as u32, address)).into());
                        continue;
                    }
                    _ => {}
                }
                output.push(op);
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
            block.pcode.instructions = output;
            self.block_traces[id] = BlockTrace {
                count_offset,
                addresses: addresses.into(),
                corrections: Vec::new(),
                shadows: shadows.clone(),
            };
        }
    }
}

const MAX_INSTRUCTIONS_PER_BLOCK: usize = 64;

fn raw_exception(code: u32) -> Exception {
    Exception { code, value: 0 }
}

/// Compute the trace entry of a memory access in `entry`.
fn push_access(
    output: &mut Vec<pcode::Instruction>,
    entry: VarNode,
    address: Value,
    size: u8,
    is_write: bool,
) {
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

fn push_access_store(
    output: &mut Vec<pcode::Instruction>,
    store: StoreRef,
    position: VarNode,
    entry: VarNode,
) {
    // Safety: each block starts with a check that the store has `TRACE_MARGIN` free entries.
    output.push(unsafe { store.store_unchecked(position, entry) });
    output.push((position, Op::IntAdd, position, 8_u64).into());
}

/// Get the start and the exclusive end of the blocks that Unicorn builds from the instructions of a block group. If the
/// group ends before the last of these blocks, as a group with one instruction does, the code after it counts too.
fn find_block_ranges(blocks: &[&mut Block], cpu: &mut Cpu, is_64bit: bool) -> Vec<(u64, u64)> {
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    let mut is_open = false;
    let mut next = None;
    let instructions = blocks.iter().flat_map(|block| &block.pcode.instructions);
    let mut addresses = instructions
        .filter(|op| op.op == Op::InstructionMarker)
        .map(|op| op.inputs.first().as_u64())
        .collect::<Vec<_>>()
        .into_iter();
    for _ in 0..MAX_INSTRUCTIONS_PER_BLOCK {
        let Some(address) = addresses.next().or(next.filter(|_| is_open)) else { break };
        let mut bytes = [0; 16];
        let _ = cpu.mem.read_bytes(address, &mut bytes, perm::NONE);
        let decoded = decode::decode(&bytes, is_64bit);
        let end = address + decoded.as_ref().map_or(1, |decoded| decoded.length as u64);
        match ranges.last_mut().filter(|_| is_open) {
            Some(range) => range.1 = end,
            None => ranges.push((address, end)),
        }
        is_open = decoded.as_ref().is_ok_and(|decoded| !ends_block(decoded));
        next = Some(end);
    }
    ranges
}

/// Whether an instruction is the last one of a block of Unicorn.
fn ends_block(decoded: &Decoded) -> bool {
    match (decoded.map, decoded.opcode) {
        (OpcodeMap::OneByte, 0x70..=0x7F | 0xE0..=0xE3 | 0xE8..=0xEB | 0x9A | 0x9D) => true,
        (OpcodeMap::OneByte, 0xC2 | 0xC3 | 0xCA..=0xCF | 0xF1 | 0xF4) => true,
        (OpcodeMap::OneByte, 0x07 | 0x17 | 0x1F | 0x8E | 0xC4 | 0xC5) => {
            !decoded.is_64bit || decoded.opcode == 0x8E
        }
        (OpcodeMap::OneByte, 0xFF) => matches!(decoded.reg(), 2..=5),
        (OpcodeMap::TwoByte, 0x05 | 0x0B | 0x34 | 0x35 | 0x80..=0x8F | 0xB2) => true,
        _ => decoded.is_repeated_string(),
    }
}

/// Get whether a division is signed, and the size of the divisor.
fn get_division(decoded: &Decoded) -> Option<(bool, u8)> {
    match (decoded.map, decoded.opcode, decoded.reg()) {
        (OpcodeMap::OneByte, 0xF6, reg @ (6 | 7)) => Some((reg == 7, 1)),
        (OpcodeMap::OneByte, 0xF7, reg @ (6 | 7)) => Some((reg == 7, decoded.operand_size)),
        _ => None,
    }
}

/// Find the registers that each instruction changes before its last operation that can fail.
fn collect_shadows(
    blocks: &[&mut Block],
    registers: &Registers,
    first_custom: i16,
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
            Op::Load(_) | Op::Store(_) | Op::IntDiv | Op::IntSignedDiv | Op::IntRem | Op::IntSignedRem
                if !written.is_empty() =>
            {
                let copies = shadows.entry(address).or_default();
                for register in written.drain(..) {
                    // The last shadow register is for the check of a division.
                    if copies.len() < SHADOW_COUNT - 1 && !copies.iter().any(|(_, r)| *r == register) {
                        copies.push((registers.shadows[copies.len()].truncate(register.size), register));
                    }
                }
            }
            _ => {}
        }
        if op.output.id > 0
            && op.output.id < first_custom
            && op.output.size <= 16
            && !written.contains(&op.output)
        {
            written.push(op.output);
        }
    }
    shadows
}
