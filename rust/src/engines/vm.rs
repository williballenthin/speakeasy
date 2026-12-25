//! The run loop of the CPU emulator: the code cache, the interpreter and JIT tiers, and the counters.
//!
//! icicle supplies the lifter, the p-code interpreter and the JIT. This module lifts guest code into blocks of p-code,
//! adds p-code that counts what the guest does, and runs the blocks:
//!
//!   - A block runs in the interpreter first. After `HOT_THRESHOLD` runs, the JIT compiles it, because the
//!     compilation of a block costs as much as many runs of it in the interpreter.
//!   - Each block adds one to its execution count. The addresses of its instructions are known, so the count gives
//!     the coverage and the execution count of each instruction.
//!   - In the interpreter, each memory access calls a hook that adds one to the counter of its page, see
//!     `access_counts`. The code of the JIT adds the accesses of a block to these counters at the end of the block.
//!   - A call from the run loop costs more than most blocks. When the calls of some functions are frequent, the JIT
//!     compiles their blocks into one function, so that the jumps between them need no call.
//!
//! The instructions that need the operating environment (interrupts, port I/O, segment loads) become exits, see
//! `decode`.
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashSet},
    rc::Rc,
};

use anyhow::{Result, anyhow};
use icicle_cpu::{
    Cpu, Exception, ExceptionCode, InternalError, StoreRef, ValueSource,
    lifter::{
        Block, BlockExit, BlockGroup, BlockKey, BlockLifter, BlockTable, Context, DecodeError,
        InstructionSource, Target,
    },
    mem::{MemError, MemoryMapping, Mmu, UnallocatedMemory, perm, physical::Index},
};
use indexmap::IndexMap;
use pcode::{Op, RAM_SPACE, Value, VarNode};
use rustc_hash::FxHashMap;

use super::{
    access_counts::{AccessCounts, AccessGroup, CountVariables},
    decode::{self, Decoded, OpcodeMap},
    jit,
    lift::{Instruction, Patcher, SYSTEM_INSTRUCTION},
    optimize::{DeadWriteRemover, DistanceTable, Simplifier, can_fail, sink_writes, truncate},
    vector,
    x87::X87,
};

/// The number of runs of a block in the interpreter before the JIT compiles it. The compilation costs about as much time
/// as 400 runs.
const HOT_THRESHOLD: u32 = 256;
/// The number of calls in a recording, see `Vm::merge_functions`.
const RECORDING_LENGTH: usize = 1 << 12;
/// The limits of the number of calls between two recordings. The compilation of an operation of p-code costs about as much
/// time as `CALLS_PER_OPERATION` calls.
const MIN_RECORDING_INTERVAL: u64 = 1 << 15;
const MAX_RECORDING_INTERVAL: u64 = 1 << 24;
const CALLS_PER_OPERATION: u64 = 1 << 9;
/// The number of operations of p-code in a function with the code of more than one entry.
const MAX_FUNCTION_SIZE: usize = 1 << 13;
/// The number of blocks in `Vm::interpreted_blocks`.
const MAX_INTERPRETED_BLOCKS: usize = 1 << 10;
/// The number of groups of memory accesses that a compiled block counts without a call for each access.
const BASE_COUNT: usize = 8;
/// The number of shadow registers of an instruction, see `Registers::shadows`.
const SHADOW_COUNT: usize = 24;
/// The number of blocks without an entry that the VM keeps.
const MAX_DEAD_BLOCKS: usize = 1 << 12;
const PAGE_SHIFT: u32 = 12;

/// The exception code of a set trap flag. icicle uses the codes below 0x10000.
const TRAP_FLAG_SET: u32 = 0x1_0001;
/// The exception code of a misaligned memory operand.
const MISALIGNED: u32 = 0x1_0002;
/// The argument that has the address for the hooks that count memory accesses.
const ADDRESS_ARGUMENT: u16 = 7;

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

    /// Get the address of the last byte.
    fn last(&self) -> u64 {
        self.address.wrapping_add(self.size as u64 - 1)
    }
}

/// Why the guest stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VmExit {
    /// The guest ran the number of instructions that the caller asked for.
    Fuel,
    /// The PC is at code that must not run before the owner looks at it, see `Vm::watch_code`.
    WatchedCode,
    /// The guest is about to write to memory that `Vm::watch_writes` watches.
    WatchedWrite { address: u64, size: u8 },
    /// The guest is about to access memory, see `Vm::step` and `Vm::watch_accesses`.
    BeforeAccess { address: u64, size: u8, is_write: bool, value: u64 },
    /// A memory access failed. The registers have the values from before the instruction.
    Memory { address: u64, size: u8, is_write: bool, is_mapped: bool, value: u64 },
    /// The PC is at code in memory that the guest cannot run. `address` is the first byte that it cannot fetch.
    Fetch { address: u64, is_mapped: bool },
    /// The PC is at an instruction that the engine runs, or that the processor does not know, see `system`.
    System,
    /// The PC is outside the range of `Vm::set_code_range`.
    LeftRange { address: u64 },
    /// The PC is at a division that fails.
    DivideError,
    /// The PC is at an instruction whose memory operand must have an aligned address.
    Misaligned,
    /// An instruction set the trap flag, and did not end yet.
    TrapFlag,
    /// The emulator cannot run the instruction at the PC.
    Unsupported(u32),
}

/// The registers that the p-code of this module uses.
struct Registers {
    /// Whether the run loop knows that the trap flag is set.
    trap_armed: VarNode,
    trap_flag: VarNode,
    temporary: VarNode,
    count: CountVariables,
    /// Zero, or the number after the index of a compiled block if its p-code did not count some of its memory accesses.
    skipped: VarNode,
    /// The addresses of the first accesses of the groups of a block.
    bases: Vec<VarNode>,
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
    /// The number of runs in the interpreter.
    runs: u32,
    /// The function of the JIT that has the code.
    function: Option<usize>,
    /// Whether the code must not run before the owner looks at it.
    is_watched: bool,
}

/// A call of a function of the JIT from the run loop.
struct Call {
    address: u64,
    /// The block that left the function.
    last_block: usize,
}

/// The code of one or more entries in the JIT.
struct Function {
    /// The addresses of the entries.
    addresses: Vec<u64>,
    /// The blocks in `Vm::compiled_blocks`.
    blocks: std::ops::Range<usize>,
}

/// What this module knows about a block in the JIT. Its p-code is the one of a block of the interpreter with other
/// counts of the memory accesses.
struct CompiledBlock {
    /// The block of the interpreter.
    source: usize,
    /// The position in the source of each operation. The p-code at the end that the source does not have gets the
    /// position after its last operation. There is one more position for the end of the block.
    positions: Vec<usize>,
    access_groups: Vec<AccessGroup>,
    /// Where the block goes most often, if the target of its exit is not constant.
    next: Option<u64>,
}

/// The blocks in the JIT.
type CompiledBlocks = Rc<RefCell<Vec<CompiledBlock>>>;

/// What this module knows about a block.
#[derive(Default)]
struct BlockInfo {
    /// Whether the p-code of the block adds one to the execution count.
    is_counted: bool,
    addresses: Box<[u64]>,
    /// The shadow copies of the instructions of the block group, by address.
    shadows: Rc<FxHashMap<u64, ShadowCopies>>,
}

/// An instruction that stopped before its end.
struct Suspended {
    block: usize,
    offset: usize,
    /// The original registers, and their values in the middle of the instruction.
    partial: Vec<(VarNode, u128)>,
    /// The number of accesses of the operation at `offset` that the owner saw already.
    announced: usize,
    /// Whether the operation at `offset` stopped at a watched access, so that it must run in spite of the watch.
    is_watched: bool,
}

/// Memory whose accesses stop the guest. `end` is inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AccessWatch {
    pub begin: u64,
    pub end: u64,
    /// icicle's READ and WRITE bits, for the accesses that stop the guest.
    pub accesses: u8,
}

fn get_access_bit(is_write: bool) -> u8 {
    if is_write { perm::WRITE } else { perm::READ }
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

/// A page of memory that is mapped at more than one address.
///
/// icicle keeps the permissions of a page with its data, and the views of a page can have different permissions. So only
/// the active view has the page. The others have no access, and an access moves the page to them.
struct SharedPage {
    active: u64,
    views: Vec<u64>,
}

/// A range of mapped memory. `end` is inclusive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub begin: u64,
    pub end: u64,
    /// icicle's READ, WRITE and EXEC permission bits.
    pub perms: u8,
}

/// The addresses where the guest can run, and the address outside of them where it starts.
struct CodeRange {
    begin: u64,
    /// The distance from the first to the last address.
    length: u64,
    start: Option<u64>,
}

const ALL_CODE: CodeRange = CodeRange { begin: 0, length: u64::MAX, start: None };

pub struct Vm {
    pub cpu: Box<Cpu>,
    lifter: BlockLifter,
    dead_write_remover: DeadWriteRemover,
    code: BlockTable,
    jit: jit::Jit,
    entries: FxHashMap<EntryKey, Entry>,
    functions: Vec<Function>,
    /// The blocks in the JIT. They have no p-code after the compilation.
    compiled_blocks: Vec<Block>,
    compiled_infos: CompiledBlocks,
    /// The setting of `set_function_merging`.
    is_merging_enabled: bool,
    /// Whether the JIT merges functions now. It does not while a range limits the guest.
    is_merging: bool,
    /// The number of functions that the run loop calls before it records the calls.
    calls_to_recording: u64,
    /// The value of `calls_to_recording` after the last recording.
    recording_interval: u64,
    recording: Vec<Call>,
    /// The entries that have code in a page.
    entries_by_page: FxHashMap<u64, Vec<EntryKey>>,
    registers: Registers,
    x87: X87,
    count_store: StoreRef,
    /// The blocks that ran in the interpreter since the last call of `drain_executions`.
    interpreted_blocks: Vec<usize>,
    /// Whether each block can have a count in `count_store`.
    has_counts: bool,
    block_infos: Vec<BlockInfo>,
    suspended: Option<Suspended>,
    last_instruction: Option<u64>,
    /// The instructions of dropped blocks and of blocks that stopped before their end, and how often they ran.
    other_executions: IndexMap<Box<[u64]>, u64>,
    /// The store of the `AccessCounts`.
    access_store: StoreRef,
    /// The number of blocks in `code` and `compiled_blocks` that no entry uses.
    dead_blocks: usize,
    /// The hooks that count a read and a write.
    access_hooks: [pcode::HookId; 2],
    /// The hook that counts the accesses of the groups that the p-code of a block did not count.
    group_hook: pcode::HookId,
    trap_hook: pcode::HookId,
    divide_hook: pcode::HookId,
    alignment_hook: pcode::HookId,
    /// The ranges, with inclusive ends, of code that must not run before the owner looks at it.
    watched_code: Vec<(u64, u64)>,
    watched_writes: Vec<(u64, u64)>,
    watched_accesses: Vec<AccessWatch>,
    code_range: CodeRange,
    /// Whether the memory of `watched_accesses` has its usual permissions, while a watched access runs.
    is_watch_paused: bool,
    /// The pages that the guest can run without execute permission.
    executable_pages: BTreeSet<u64>,
    regions: Vec<Region>,
    /// The pages that have more than one view, by the address of each view.
    shared_pages: BTreeMap<u64, Rc<RefCell<SharedPage>>>,
    /// The instruction that the lifter decoded last.
    instruction: Rc<Cell<Instruction>>,
    /// In `step`, stop before each memory access.
    stops_at_accesses: bool,
    jit_context_is_stale: bool,
    is_64bit: bool,
    /// The number of runs of a block in the interpreter before the JIT compiles it. The JIT is off if there is none.
    pub jit_threshold: Option<u32>,
    pub enable_trace: bool,
}

/// Whether a range overlaps one of `ranges`, which are in the order of their addresses and do not overlap. The ends are
/// inclusive.
pub fn overlaps_sorted(ranges: &[(u64, u64)], begin: u64, end: u64) -> bool {
    let first = ranges.partition_point(|range| range.1 < begin);
    ranges.get(first).is_some_and(|range| range.0 <= end)
}

const SWITCH_TO_INTERPRETER: Exception = Exception::internal_error(InternalError::SwitchToInterpreter);

fn get_store<T: 'static>(cpu: &mut Cpu, store: StoreRef) -> &mut T {
    cpu.trace[store].as_mut_any().downcast_mut().expect("the store has one type")
}

/// Get the address of an access of a group.
fn get_address(cpu: &Cpu, group: &AccessGroup, distance: i64) -> u64 {
    let base: u64 = cpu.read_dynamic(group.base).zxt();
    truncate(base.wrapping_add_signed(distance), group.base.size())
}

/// Count the accesses of a group before `offset`.
fn count_group(cpu: &mut Cpu, store: StoreRef, group: &AccessGroup, offset: usize) {
    for (_, distance, is_write) in group.accesses.iter().take_while(|(position, ..)| *position < offset) {
        let address = get_address(cpu, group, *distance);
        get_store::<AccessCounts>(cpu, store).add(address, *is_write);
    }
}

/// Give a read-only page its own memory when the emulator writes to it.
///
/// All read-only pages without a write share one page of zeros. By default, a write changes that page.
fn separate_writes_to_unused_pages(mem: &mut Mmu) -> Result<()> {
    let page = UnallocatedMemory { perm: perm::MAP | perm::READ | perm::INIT, value: 0 };
    mem.map_memory_len(0, 0x1000, MemoryMapping::Unallocated(page));
    mem.read::<1>(0, perm::READ).map_err(|error| anyhow!("read a new page: {error}"))?;
    let index = mem.get_physical_index(0).filter(Index::is_zero_page);
    mem.get_physical_mut(index.ok_or_else(|| anyhow!("a new page has memory"))?).copy_on_write = true;
    mem.unmap_memory_len(0, 0x1000);
    mem.mapping_changed = false;
    Ok(())
}

/// Write mapped memory one page at a time. A page that gets only zeros needs no memory of the host.
fn write_pages(mem: &mut Mmu, address: u64, data: &[u8]) -> Result<(), MemError> {
    let start = (0x1000 - (address as usize & 0xfff)) & 0xfff;
    let (head, body) = data.split_at(start.min(data.len()));
    mem.write_bytes_large(address, head, perm::NONE)?;
    let (pages, tail) = body.as_chunks::<0x1000>();
    let tail_offset = data.len() - tail.len();
    let mut zeros = 0;
    let mut next = address.wrapping_add(start as u64);
    for page in pages {
        if page.iter().all(|byte| *byte == 0) {
            zeros += 0x1000;
            // `fill_mem` does not record the page.
            if mem.get_physical_index(next).is_some_and(|index| !index.is_zero_page()) {
                mem.modified.insert(next);
            }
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
            trap_armed: add("trace_trap_armed", 1)?,
            temporary: add("trace_tmp", 8)?,
            count: CountVariables {
                address: add("trace_address", 8)?,
                page: add("trace_page", 8)?,
                counts: add("trace_counts", 8)?,
                value: add("trace_value", 8)?,
                state: add("trace_state", 8)?,
            },
            skipped: add("trace_skipped", 8)?,
            bases: (0..BASE_COUNT).map(|i| add(&format!("trace_base{i}"), 8)).collect::<Result<_>>()?,
            shadows: (0..SHADOW_COUNT)
                .map(|i| add(&format!("trace_shadow{i}"), 16))
                .collect::<Result<_>>()?,
            trap_flag: cpu.arch.sleigh.get_varnode("TF").ok_or_else(|| anyhow!("no register TF"))?,
        };
        let CountVariables { address, page, counts, value, state } = registers.count;
        let temporaries = [registers.temporary, address, page, counts, value, state, registers.skipped];
        cpu.arch.temporaries.extend(temporaries.map(|register| register.id));

        let count_store = cpu.trace.register_store(vec![0u64; 1 << 12]);
        let access_store = cpu.trace.register_store(AccessCounts::new(is_64bit));
        let access_hooks = [false, true].map(|is_write| {
            cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
                let address = cpu.args[ADDRESS_ARGUMENT as usize] as u64;
                get_store::<AccessCounts>(cpu, access_store).add(address, is_write);
            })
        });
        let compiled_infos = CompiledBlocks::default();
        let infos = compiled_infos.clone();
        let skipped = registers.skipped;
        let group_hook = cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
            let infos = infos.borrow();
            let block = &infos[cpu.read_var::<u64>(skipped) as usize - 1];
            // The first count of an access to a page changes the result for the page.
            let mut is_done = [false; BASE_COUNT];
            for (group, is_done) in block.access_groups.iter().zip(&mut is_done) {
                let lowest = get_address(cpu, group, group.range.0);
                *is_done = get_store::<AccessCounts>(cpu, access_store).is_counted(lowest, group);
            }
            for (group, _) in block.access_groups.iter().zip(is_done).filter(|(_, is_done)| !is_done) {
                count_group(cpu, access_store, group, usize::MAX);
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
        let alignment_hook = cpu.add_hook(|cpu: &mut Cpu, _: u64| cpu.exception = raw_exception(MISALIGNED));
        let instruction: Rc<Cell<Instruction>> = Rc::default();
        let x87 = X87::new(&mut cpu)?;
        let mut patcher = Patcher::new(&mut cpu, x87, is_64bit, instruction.clone())?;
        let mut simplifier = Simplifier::default();
        lifter.patchers.push(Box::new(move |block| {
            patcher.patch(block);
            simplifier.run(block);
        }));
        cpu.mem.set_capacity(usize::MAX);
        separate_writes_to_unused_pages(&mut cpu.mem)?;
        let jit = jit::Jit::new(&cpu);
        Ok(Self {
            cpu,
            lifter,
            dead_write_remover: DeadWriteRemover::default(),
            code: BlockTable::default(),
            jit,
            entries: FxHashMap::default(),
            functions: Vec::new(),
            compiled_blocks: Vec::new(),
            compiled_infos,
            is_merging_enabled: true,
            is_merging: true,
            calls_to_recording: MIN_RECORDING_INTERVAL,
            recording_interval: MIN_RECORDING_INTERVAL,
            recording: Vec::new(),
            entries_by_page: FxHashMap::default(),
            registers,
            x87,
            count_store,
            interpreted_blocks: Vec::new(),
            has_counts: false,
            block_infos: Vec::new(),
            suspended: None,
            last_instruction: None,
            other_executions: IndexMap::new(),
            access_store,
            dead_blocks: 0,
            access_hooks,
            group_hook,
            trap_hook,
            divide_hook,
            alignment_hook,
            watched_code: Vec::new(),
            watched_writes: Vec::new(),
            watched_accesses: Vec::new(),
            code_range: ALL_CODE,
            is_watch_paused: false,
            executable_pages: BTreeSet::new(),
            regions: Vec::new(),
            shared_pages: BTreeMap::new(),
            instruction,
            stops_at_accesses: false,
            jit_context_is_stale: true,
            is_64bit,
            jit_threshold: jit::IS_AVAILABLE.then_some(HOT_THRESHOLD),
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

    pub fn x87(&self) -> X87 {
        self.x87
    }

    /// Get the range, with an inclusive end, of the translation at the PC.
    pub fn code_range_at_pc(&self) -> Option<(u64, u64)> {
        let group = self.entries.get(&(self.pc(), false))?.group;
        Some((group.start, group.end - 1))
    }

    /// The number of instructions that started. A repeated string instruction counts one for each iteration, and one
    /// for the check that ends it.
    pub fn instruction_count(&self) -> u64 {
        self.cpu.icount()
    }

    /// The address of the instruction that ran last.
    pub fn last_instruction(&self) -> Option<u64> {
        self.last_instruction
    }

    /// Run at most `fuel` instructions.
    pub fn run(&mut self, fuel: u64) -> VmExit {
        self.update_function_merging();
        self.cpu.update_fuel(fuel);
        let exit = self.run_blocks();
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
        self.stops_at_accesses = stops_at_accesses;
        let exit = if let Some(suspended) = self.suspended.take() {
            self.cpu.update_fuel(0);
            self.resume(suspended)
        } else {
            self.cpu.update_fuel(1);
            let group = match self.leave_range(self.pc()) {
                Some(exit) => Err(exit),
                None => self.get_or_lift((self.pc(), true)),
            };
            match group {
                Ok(group) => self.interpret(group.blocks.0, 0, 0),
                Err(exit) => Some(exit),
            }
        };
        self.stops_at_accesses = false;
        self.cpu.update_fuel(0);
        exit.unwrap_or(VmExit::Fuel)
    }

    fn resume(&mut self, suspended: Suspended) -> Option<VmExit> {
        for &(register, value) in &suspended.partial {
            self.write_wide(register, value);
        }
        if suspended.is_watched {
            let access = self.get_access_at(suspended.block, suspended.offset);
            if let Some((part, exit)) = self.find_watched_part(&access, suspended.announced) {
                let (block, offset) = (suspended.block, suspended.offset);
                self.suspend_with_shadows(block, offset, self.get_address_at(block, offset));
                self.mark_watched_part(part);
                return Some(exit);
            }
            self.run_watched_access(suspended.block, suspended.offset, &access);
            return self.interpret(suspended.block, suspended.offset + 1, 0);
        }
        self.interpret(suspended.block, suspended.offset, suspended.announced)
    }

    /// Run the memory access at `offset` of `block`, whose memory is watched.
    fn run_watched_access(&mut self, block: usize, offset: usize, access: &GuestAccess) {
        let (begin, end) = (access.address, access.last());
        self.is_watch_paused = true;
        if access.is_write {
            self.release_code_bytes(begin, end);
        } else {
            self.update_protection(begin & !0xfff, end | 0xfff);
        }
        self.cpu.exception.clear();
        let op = self.code.blocks[block].pcode.instructions[offset];
        // Safety: `lift` checks that the p-code of each block is valid.
        unsafe { self.cpu.interpret_unchecked(&op) };
        let code = self.cpu.exception.code;
        assert_eq!(code, ExceptionCode::None as u32, "the access at {begin:#x} has all permissions");
        self.is_watch_paused = false;
        self.update_protection(begin & !0xfff, end | 0xfff);
    }

    /// Find the first part of an access, from the part number `first`, that overlaps watched memory.
    fn find_watched_part(&self, access: &GuestAccess, first: usize) -> Option<(usize, VmExit)> {
        let is_write = access.is_write;
        let mut parts = access.parts().enumerate().skip(first);
        let (part, (address, size, value)) = parts.find(|(_, (address, size, _))| {
            self.is_access_watched(*address, address.wrapping_add(*size as u64 - 1), is_write)
        })?;
        Some((part, VmExit::BeforeAccess { address, size, is_write, value }))
    }

    /// Record that the suspended instruction stopped at a part of a watched access.
    fn mark_watched_part(&mut self, part: usize) {
        let suspended = self.suspended.as_mut().expect("the instruction was just suspended");
        (suspended.is_watched, suspended.announced) = (true, part + 1);
    }

    /// Whether `watch_accesses` watches a part of a range. `end` is inclusive.
    pub fn is_access_watched(&self, begin: u64, end: u64, is_write: bool) -> bool {
        let bit = get_access_bit(is_write);
        let overlaps = |watch: &AccessWatch| watch.begin <= end && begin <= watch.end;
        self.watched_accesses.iter().any(|watch| watch.accesses & bit != 0 && overlaps(watch))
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
            if let Some(exit) = self.leave_range(pc) {
                return exit;
            }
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
            if entry.function.is_some() {
                // The code at another address has the place in the table of `lookup_fast`.
                let function = self.jit.entry_points[&BlockKey { vaddr: pc, isa_mode: 0 }];
                self.jit.add_fast_lookup(pc, function);
                continue;
            }
            entry.runs += 1;
            if self.jit_threshold.is_some_and(|threshold| entry.runs > threshold) {
                self.compile(vec![pc], &FxHashMap::default());
                continue;
            }
            if let Some(exit) = self.run_group(group) {
                return exit;
            }
        }
    }

    #[inline(always)]
    fn is_in_range(&self, pc: u64) -> bool {
        pc.wrapping_sub(self.code_range.begin) <= self.code_range.length
    }

    #[inline(always)]
    fn leave_range(&self, pc: u64) -> Option<VmExit> {
        let is_allowed = self.is_in_range(pc) || self.code_range.start == Some(pc);
        (!is_allowed).then_some(VmExit::LeftRange { address: pc })
    }

    /// Run a block group in the interpreter. The registers are correct only at some places in a block, see
    /// `DeadWriteRemover`, so run one instruction if the fuel ends in the block.
    fn run_group(&mut self, group: BlockGroup) -> Option<VmExit> {
        let size: u32 = self.code.blocks[group.range()].iter().map(|block| block.num_instructions).sum();
        if self.cpu.fuel.remaining >= size as i64 {
            return self.interpret(group.blocks.0, 0, 0);
        }
        match self.get_or_lift((group.start, true)) {
            Ok(group) => self.interpret(group.blocks.0, 0, 0),
            Err(exit) => Some(exit),
        }
    }

    /// Run an instruction that stopped before its end to its end.
    fn finish_instruction(&mut self, suspended: Suspended) -> Option<VmExit> {
        let fuel = std::mem::replace(&mut self.cpu.fuel.remaining, 0);
        let exit = self.resume(suspended);
        self.cpu.fuel.remaining = fuel;
        exit.filter(|exit| *exit != VmExit::Fuel)
    }

    /// Run compiled code from `pc` until the guest stops or gets to code that is not compiled.
    fn run_compiled(&mut self, pc: u64) -> Option<VmExit> {
        if self.jit_context_is_stale {
            self.cpu.update_jit_context();
            self.jit_context_is_stale = false;
        }
        self.cpu.exception.clear();
        self.has_counts = true;
        if self.calls_to_recording > 0 {
            self.calls_to_recording = self.call_functions(pc, self.calls_to_recording, |_| {});
        } else {
            let mut recording = std::mem::take(&mut self.recording);
            let limit = RECORDING_LENGTH - recording.len();
            self.call_functions(pc, limit as u64, |call| recording.push(call));
            self.recording = recording;
        }
        let (compiled, offset) = (self.cpu.block_id as usize, self.cpu.block_offset as usize);
        let (block, offset) = {
            let info = &self.compiled_infos.borrow()[compiled];
            (info.source, info.positions[offset])
        };
        if self.recording.len() == RECORDING_LENGTH {
            self.merge_functions();
        }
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
        self.count_partial_run(block, offset, None);
        for group in &self.compiled_infos.borrow()[compiled].access_groups {
            count_group(&mut self.cpu, self.access_store, group, offset);
        }
        if let Some(access) = self.get_access(&self.code.blocks[block].pcode.instructions[offset]) {
            // The hook after the access reads the argument if the interpreter continues.
            self.cpu.args[ADDRESS_ARGUMENT as usize] = access.address as u128;
        }
        // The compiled code takes the fuel of a block at the end of the block.
        self.cpu.fuel.remaining -= self.count_executed(block, offset) as i64;
        self.handle_stop(block, offset)
    }

    /// Call the function at the PC, up to `limit` times, until the guest leaves the range of `set_code_range`. Return the
    /// rest of the limit.
    fn call_functions(&mut self, pc: u64, limit: u64, mut record: impl FnMut(Call)) -> u64 {
        let mut address = pc;
        let mut remaining = limit;
        while remaining > 0
            && let Some(function) = self.jit.lookup_fast(address)
        {
            // Safety: the JIT compiled the function for this CPU, and `invalidate_code` removes stale functions.
            let next = unsafe { function(self.cpu.as_mut(), address) };
            record(Call { address, last_block: self.cpu.block_id as usize });
            if self.cpu.exception.code != ExceptionCode::None as u32 {
                break;
            }
            address = next;
            remaining -= 1;
            if !self.is_in_range(next) {
                break;
            }
        }
        remaining
    }

    /// Run p-code in the interpreter to the end of the block group. Return `None` if the PC is at the next block. The
    /// owner saw the first `announced` accesses of the operation at `offset` already.
    fn interpret(&mut self, mut block: usize, mut offset: usize, mut announced: usize) -> Option<VmExit> {
        self.cpu.exception.clear();
        // The first instruction of the first block that did not start yet, if the block runs from its middle.
        let mut resumed = (offset > 0).then(|| self.count_executed(block, offset));
        let code = std::mem::take(&mut self.code);
        let stop = loop {
            if self.interpreted_blocks.len() < MAX_INTERPRETED_BLOCKS {
                self.interpreted_blocks.push(block);
            } else {
                self.has_counts = true;
            }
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
            if let Some(first) = resumed.take() {
                self.count_instructions(block, first..self.block_infos[block].addresses.len());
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
        let (offset, exit) = stop?;
        self.count_partial_run(block, offset, resumed);
        match exit {
            None => self.handle_stop(block, offset),
            Some(exit) => {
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
            let part = std::mem::take(announced);
            if let Some(access) = self.get_access(op)
                && let Some((address, size, value)) = access.parts().nth(part)
                && self.can_access(address, access.is_write)
            {
                *announced = part + 1;
                let is_write = access.is_write;
                return Some((i, Some(VmExit::BeforeAccess { address, size, is_write, value })));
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
        let instruction = self.get_address_at(block, offset);
        if exception.code == TRAP_FLAG_SET {
            self.cpu.write_var::<u8>(self.registers.trap_armed, 1);
            self.suspend(block, offset);
            return Some(VmExit::TrapFlag);
        }
        if exception.code == MISALIGNED {
            self.restore_shadows(block, instruction);
            self.cpu.write_pc(instruction);
            return Some(VmExit::Misaligned);
        }
        match ExceptionCode::from_u32(exception.code) {
            ExceptionCode::InstructionLimit => {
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
        self.restore_shadows(block, instruction);
        self.cpu.write_pc(instruction);
        Some(match ExceptionCode::from_u32(exception.code) {
            ExceptionCode::DivisionException => VmExit::DivideError,
            code if code as u32 == SYSTEM_INSTRUCTION => VmExit::System,
            ExceptionCode::InvalidInstruction => VmExit::System,
            code => VmExit::Unsupported(code as u32),
        })
    }

    fn handle_memory_error(
        &mut self,
        code: ExceptionCode,
        block: usize,
        offset: usize,
        instruction: u64,
    ) -> Option<VmExit> {
        let access = self.get_access_at(block, offset);
        let (address, last) = (access.address, access.last());
        self.suspend_with_shadows(block, offset, instruction);
        let Some((announced, fault)) = self.find_fault(&access) else {
            if self.activate_pages(address, last) {
                let suspended = self.suspended.take().expect("the instruction was just suspended");
                return self.finish_instruction(suspended);
            }
            let overlaps = |(begin, end): &(u64, u64)| *begin <= last && address <= *end;
            if access.is_write && self.watched_writes.iter().any(overlaps) {
                return Some(VmExit::WatchedWrite { address, size: access.size });
            }
            if let Some((part, exit)) = self.find_watched_part(&access, 0) {
                self.mark_watched_part(part);
                return Some(exit);
            }
            if !access.is_write {
                return Some(VmExit::Unsupported(code as u32));
            }
            // The write changes code. Drop the translation, end the instruction, and look the next code up again.
            self.release_code_bytes(address, last);
            let suspended = self.suspended.take().expect("the instruction was just suspended");
            return self.finish_instruction(suspended);
        };
        self.suspended.as_mut().expect("the instruction was just suspended").announced = announced;
        Some(fault)
    }

    /// Get the memory access at `offset` of `block`.
    fn get_access_at(&self, block: usize, offset: usize) -> GuestAccess {
        let op = self.code.blocks[block].pcode.instructions[offset];
        self.get_access(&op).expect("the operation accesses memory")
    }

    /// Get the address of the instruction at `offset` of `block`.
    fn get_address_at(&self, block: usize, offset: usize) -> u64 {
        let block = &self.code.blocks[block];
        block.pcode.address_of(offset).unwrap_or(block.start)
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

    /// Find the part of an access that fails. Return the exit and the number of parts that `step` stops at before it.
    fn find_fault(&self, access: &GuestAccess) -> Option<(usize, VmExit)> {
        let is_write = access.is_write;
        let is_mapped = |address| self.region_at(address).is_some();
        for (part, (address, size, value)) in access.parts().enumerate() {
            let last = address.wrapping_add(size as u64 - 1);
            if !self.can_access(address, is_write) {
                let is_mapped = is_mapped(address);
                return Some((part, VmExit::Memory { address, size, is_write, is_mapped, value }));
            }
            if !self.can_access(last, is_write) {
                let page = last & !0xfff;
                let (size, value) =
                    if is_write { (1, value >> (8 * (page - address)) & 0xFF) } else { (size, value) };
                let is_mapped = is_mapped(page);
                return Some((part + 1, VmExit::Memory { address: page, size, is_write, is_mapped, value }));
            }
        }
        None
    }

    /// Record the instruction that ran last: the last of a block, or the last one before the p-code at `offset`.
    fn note_last_instruction(&mut self, block: usize, offset: Option<usize>) {
        let addresses = &self.block_infos[block].addresses;
        let executed = offset.map_or(addresses.len(), |offset| self.count_executed(block, offset));
        self.last_instruction =
            executed.checked_sub(1).and_then(|i| addresses.get(i).copied()).or(self.last_instruction);
    }

    fn count_executed(&self, block: usize, offset: usize) -> usize {
        let instructions = &self.code.blocks[block].pcode.instructions[..offset];
        instructions.iter().filter(|op| op.op == Op::InstructionMarker).count()
    }

    fn suspend(&mut self, block: usize, offset: usize) {
        let pc = self.code.blocks[block].pcode.address_of(offset).unwrap_or(self.pc());
        self.cpu.write_pc(pc);
        let (partial, announced) = (Vec::new(), MAX_ACCESS_PARTS);
        self.suspended = Some(Suspended { block, offset, partial, announced, is_watched: false });
    }

    fn suspend_with_shadows(&mut self, block: usize, offset: usize, instruction: u64) {
        self.suspend(block, offset);
        let partial = self.restore_shadows(block, instruction);
        self.suspended.as_mut().expect("the instruction was just suspended").partial = partial;
    }

    /// Give the registers the values from before `instruction`. Return the values that they had.
    fn restore_shadows(&mut self, block: usize, instruction: u64) -> Vec<(VarNode, u128)> {
        let shadows = self.block_infos[block].shadows.clone();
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

    /// Count one run of some of the instructions of a block.
    fn count_instructions(&mut self, block: usize, instructions: std::ops::Range<usize>) {
        if self.enable_trace && !instructions.is_empty() {
            let addresses = self.block_infos[block].addresses[instructions].into();
            *self.other_executions.entry(addresses).or_insert(0) += 1;
        }
    }

    /// Correct the counts of a block that stopped at `offset`. If it did not run from its start, `resumed` is the first
    /// instruction that it started.
    fn count_partial_run(&mut self, block: usize, offset: usize, resumed: Option<usize>) {
        if resumed.is_none() && self.block_infos[block].is_counted {
            self.get_block_counts()[block] -= 1;
        }
        self.count_instructions(block, resumed.unwrap_or(0)..self.count_executed(block, offset));
    }

    fn get_block_counts(&mut self) -> &mut Vec<u64> {
        get_store(&mut self.cpu, self.count_store)
    }

    fn get_access_counts(&mut self) -> &mut AccessCounts {
        get_store(&mut self.cpu, self.access_store)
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
        let live_blocks = self.code.blocks.len() + self.compiled_blocks.len() - self.dead_blocks;
        if self.dead_blocks < MAX_DEAD_BLOCKS.max(live_blocks) || self.suspended.is_some() {
            return;
        }
        let mut executions = std::mem::take(&mut self.other_executions);
        self.drain_executions(|addresses, count| *executions.entry(addresses.into()).or_insert(0) += count);
        self.other_executions = executions;
        self.entries.clear();
        self.entries_by_page.clear();
        self.functions.clear();
        self.compiled_blocks.clear();
        self.compiled_infos.borrow_mut().clear();
        self.recording.clear();
        self.code = BlockTable::default();
        self.block_infos.clear();
        self.dead_blocks = 0;
        // Safety: no compiled code runs now, and the module has no references to it.
        unsafe { self.jit.reset() };
    }

    fn lift(&mut self, key: EntryKey) -> Result<BlockGroup, VmExit> {
        let (address, is_single) = key;
        self.activate_pages(address, address.saturating_add(decode::MAX_LENGTH as u64));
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
        let is_watched = overlaps_sorted(&self.watched_code, address, last);
        self.entries.insert(key, Entry { group, runs: 0, function: None, is_watched });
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

    /// Compile the code of the entries at some addresses into one function. `next` tells where blocks without a constant
    /// target go most often.
    fn compile(&mut self, addresses: Vec<u64>, next: &FxHashMap<usize, u64>) {
        let start = self.compiled_blocks.len();
        for address in &addresses {
            let group = self.entries[&(*address, false)].group;
            // The blocks of a group are one after the other in both tables.
            let first = self.compiled_blocks.len();
            for source in group.range() {
                let (mut block, info) = self.build_compiled_block(source, next.get(&source).copied());
                for target in get_targets(&mut block.exit) {
                    if let Target::Internal(id) = target {
                        *id = *id - group.blocks.0 + first;
                    }
                }
                self.compiled_blocks.push(block);
                self.compiled_infos.borrow_mut().push(info);
            }
        }
        let blocks = start..self.compiled_blocks.len();
        let targets: Vec<usize> = blocks.clone().collect();
        let result = self.jit.compile(&jit::CompilationTarget::new(&self.compiled_blocks, &targets));
        for block in &mut self.compiled_blocks[blocks.clone()] {
            block.pcode = pcode::Block::new();
        }
        if let Err(error) = result {
            log::warn!("0x{:x}: the JIT cannot compile the code: {error}", addresses[0]);
            self.dead_blocks += blocks.len();
            for address in &addresses {
                self.entries.get_mut(&(*address, false)).expect("the address has an entry").runs = 0;
            }
            return;
        }
        for address in &addresses {
            let entry = self.entries.get_mut(&(*address, false)).expect("the address has an entry");
            if let Some(function) = entry.function.replace(self.functions.len()) {
                self.dead_blocks += std::mem::take(&mut self.functions[function].blocks).len();
            }
        }
        self.functions.push(Function { addresses, blocks });
    }

    /// Compile the functions that the recording has most often into one function.
    ///
    /// A jump in a function costs much less than a call from the run loop. The jumps to constant addresses stay in the
    /// function if it has their target. The recording shows where the other jumps and the returns go most often.
    fn merge_functions(&mut self) {
        let recording = std::mem::take(&mut self.recording);
        let mut counts: IndexMap<usize, usize> = IndexMap::new();
        let mut targets: FxHashMap<usize, FxHashMap<u64, usize>> = FxHashMap::default();
        for (i, call) in recording.iter().enumerate() {
            let entry = self.entries.get(&(call.address, false));
            if let Some(function) = entry.and_then(|entry| entry.function) {
                *counts.entry(function).or_default() += 1;
            }
            if let Some(next) = recording.get(i + 1) {
                *targets.entry(call.last_block).or_default().entry(next.address).or_default() += 1;
            }
        }
        counts.sort_by(|_, a, _, b| b.cmp(a));
        let mut functions = Vec::new();
        let mut size = 0;
        for (function, count) in counts {
            let blocks = self.functions[function].blocks.clone();
            let function_size: usize =
                self.compiled_infos.borrow()[blocks].iter().map(|info| info.positions.len()).sum();
            if count >= RECORDING_LENGTH / 256 && size + function_size <= MAX_FUNCTION_SIZE {
                size += function_size;
                functions.push(function);
            }
        }

        let addresses: Vec<u64> = functions
            .iter()
            .flat_map(|function| self.functions[*function].addresses.iter().copied())
            .collect();
        let mut next: FxHashMap<usize, u64> = FxHashMap::default();
        let mut is_changed = functions.len() > 1;
        for block in functions.iter().flat_map(|function| self.functions[*function].blocks.clone()) {
            let info = &self.compiled_infos.borrow()[block];
            let most_often =
                targets.get(&block).and_then(|targets| targets.iter().max_by_key(|(_, count)| **count));
            let target =
                most_often.map(|(address, _)| *address).filter(|address| addresses.contains(address));
            let has_constant_target = matches!(
                self.code.blocks[info.source].exit,
                BlockExit::Branch { .. } | BlockExit::Jump { target: Target::External(Value::Const(..)) }
            );
            is_changed |= info.next.is_none() && target.is_some() && !has_constant_target;
            if let Some(target) = info.next.or(target) {
                next.insert(info.source, target);
            }
        }
        if is_changed {
            self.recording_interval = MIN_RECORDING_INTERVAL.max(size as u64 * CALLS_PER_OPERATION);
            self.compile(addresses, &next);
        } else {
            self.recording_interval = (self.recording_interval * 2).min(MAX_RECORDING_INTERVAL);
        }
        self.calls_to_recording = self.recording_interval;
    }

    /// Build the block for the JIT from a block of the interpreter.
    ///
    /// The p-code of the interpreter calls a hook for each memory access. The JIT gets p-code that counts the accesses of
    /// the block at its end, because a call from compiled code costs more than most blocks.
    fn build_compiled_block(&self, source: usize, next: Option<u64>) -> (Block, CompiledBlock) {
        let block = &self.code.blocks[source];
        let registers = &self.registers;
        let mut output = Vec::with_capacity(block.pcode.instructions.len() * 2);
        let mut positions = Vec::with_capacity(output.capacity());
        let mut access_groups: Vec<AccessGroup> = Vec::new();
        // The index of the last group, and the distance of its base, for each value of `DistanceTable`.
        let mut last_groups: FxHashMap<usize, (usize, u64)> = FxHashMap::default();
        let mut distances = DistanceTable::default();
        let mut ops = block.pcode.instructions.iter().enumerate();
        while let Some((position, op)) = ops.next() {
            distances.update(op);
            if op.op != Op::Arg(ADDRESS_ARGUMENT) {
                output.push(*op);
                positions.push(position);
                continue;
            }
            let address = op.inputs.first();
            let (value, distance) = distances.resolve(address);
            let known = last_groups.get(&value).and_then(|(index, base)| {
                let distance = sign_extend(distance.wrapping_sub(*base), address.size());
                let range = access_groups[*index].range;
                let range = (range.0.min(distance), range.1.max(distance));
                (range.1 - range.0 < 1 << PAGE_SHIFT).then_some((*index, distance, range))
            });
            let (index, distance, range) = match known {
                Some(known) => known,
                None if access_groups.len() == BASE_COUNT => {
                    // The hook of the interpreter counts the access.
                    output.push(*op);
                    positions.push(position);
                    continue;
                }
                None => {
                    let base = registers.bases[access_groups.len()].truncate(address.size());
                    output.push((base, Op::Copy, address).into());
                    positions.push(position);
                    last_groups.insert(value, (access_groups.len(), distance));
                    access_groups.push(AccessGroup {
                        base: base.into(),
                        range: (0, 0),
                        accesses: Vec::new(),
                    });
                    (access_groups.len() - 1, 0, (0, 0))
                }
            };
            let (position, op) = ops.next().expect("an access follows its address");
            output.push(*op);
            positions.push(position);
            distances.update(op);
            ops.next();
            let group = &mut access_groups[index];
            group.range = range;
            group.accesses.push((position, distance, matches!(op.op, Op::Store(_))));
        }

        if !access_groups.is_empty() {
            let counts: &AccessCounts =
                self.cpu.trace[self.access_store].as_any().downcast_ref().expect("the store has one type");
            output.push((registers.skipped, Op::Copy, 0_u64).into());
            for group in &access_groups {
                counts.emit(&mut output, self.access_store, registers.count, registers.skipped, group);
            }
            let number = self.compiled_blocks.len() as u64 + 1;
            output.push((registers.skipped, Op::IntMul, registers.skipped, number).into());
            output.push((Op::HookIf(self.group_hook), registers.skipped).into());
        }
        let exit = link_exit(block.exit, next, registers.temporary.truncate(1), &mut output);
        positions.resize(output.len() + 1, block.pcode.instructions.len());
        for op in &output {
            assert!(self.cpu.validate(op), "invalid p-code: {op:?}");
        }
        let mut pcode = pcode::Block::new();
        pcode.instructions = output;
        (Block { pcode, exit, ..block.clone() }, CompiledBlock { source, positions, access_groups, next })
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

    /// Drop the compiled code of a function. Its entries run in the interpreter again.
    fn drop_function(&mut self, function: usize) {
        let Function { addresses, blocks } = &self.functions[function];
        self.jit.invalidate(blocks.start);
        self.dead_blocks += blocks.len();
        for address in addresses {
            if let Some(entry) = self.entries.get_mut(&(*address, false)) {
                (entry.function, entry.runs) = (None, 0);
            }
        }
    }

    /// Set whether the JIT compiles the code of more than one entry into one function. If it does not, the run loop sees
    /// the address of each block that the guest goes to from another block.
    pub fn set_function_merging(&mut self, is_enabled: bool) {
        self.is_merging_enabled = is_enabled;
    }

    /// Merge functions only if the setting allows it and the run loop does not have to compare the address of each block
    /// with a range.
    fn update_function_merging(&mut self) {
        let is_enabled = self.is_merging_enabled && self.code_range.start.is_none();
        if is_enabled == self.is_merging {
            return;
        }
        self.is_merging = is_enabled;
        self.recording.clear();
        self.recording_interval = MIN_RECORDING_INTERVAL;
        self.calls_to_recording = if is_enabled { MIN_RECORDING_INTERVAL } else { u64::MAX };
        if !is_enabled {
            let mut functions: Vec<usize> =
                self.entries.values().filter_map(|entry| entry.function).collect();
            functions.sort_unstable();
            functions.dedup();
            for function in functions {
                if self.functions[function].addresses.len() > 1 {
                    self.drop_function(function);
                }
            }
        }
    }

    /// Drop the translations of the code in a range. `end` is inclusive.
    pub fn invalidate_code(&mut self, begin: u64, end: u64) {
        for key in self.keys_overlapping(begin, end) {
            let entry = self.entries.remove(&key).expect("the key is from the entries");
            if let Some(function) = entry.function {
                self.drop_function(function);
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
            for (from, to, watched) in self.split_at_watches(from, to) {
                self.update_permissions(from, to, region.perms & !watched);
                let pages = self.executable_pages.range(from & !0xfff..=to).copied().collect::<Vec<_>>();
                for page in pages {
                    let perms = (region.perms | perm::EXEC) & !watched;
                    self.update_permissions(page.max(from), (page | 0xfff).min(to), perms);
                }
            }
        }
        for key in self.keys_overlapping(begin, end) {
            let group = self.entries[&key].group;
            self.cpu.mem.ensure_executable(group.start, group.end - group.start);
        }
        for page in self.inactive_views(begin, end) {
            self.update_permissions(page, page | 0xfff, perm::NONE);
        }
    }

    /// Split a range where the watches of memory change. Get each part with the permissions that the watches take from
    /// it. The ends are inclusive.
    fn split_at_watches(&self, begin: u64, end: u64) -> Vec<(u64, u64, u8)> {
        let writes = self.watched_writes.iter().map(|(begin, end)| (*begin, *end, perm::WRITE));
        let accesses = self.watched_accesses.iter().filter(|_| !self.is_watch_paused);
        let watches: Vec<_> = accesses
            .map(|watch| (watch.begin, watch.end, watch.accesses))
            .chain(writes)
            .filter(|(watch_begin, watch_end, _)| *watch_begin <= end && begin <= *watch_end)
            .collect();
        let mut starts = vec![begin];
        starts.extend(watches.iter().map(|watch| watch.0).filter(|start| *start > begin));
        starts.extend(watches.iter().filter(|watch| watch.1 < end).map(|watch| watch.1 + 1));
        starts.sort_unstable();
        starts.dedup();
        let ends = starts.iter().skip(1).map(|next| next - 1).chain([end]);
        let get_watched = |from: u64, to: u64| {
            let overlapping = watches.iter().filter(|(begin, end, _)| *begin <= from && to <= *end);
            overlapping.fold(0, |watched, (_, _, bits)| watched | bits)
        };
        starts.iter().zip(ends).map(|(from, to)| (*from, to, get_watched(*from, to))).collect()
    }

    fn update_permissions(&mut self, begin: u64, end: u64, perms: u8) {
        self.separate_unused_pages(begin, end);
        self.cpu.mem.update_perm(begin, end - begin + 1, perms).expect("the range is mapped");
        self.cpu.mem.mapping_changed = false;
    }

    /// Take the pages in a range that were read but not written away from the page of zeros that they share, because a
    /// change of their permissions changes that page. `end` is inclusive.
    fn separate_unused_pages(&mut self, begin: u64, end: u64) {
        let entries = self.cpu.mem.mapping.overlapping_iter((begin & !0xfff)..=end);
        let pages: Vec<u64> = entries
            .filter_map(|(start, _, entry)| match entry {
                Some(MemoryMapping::Physical(entry)) if entry.index.is_zero_page() => Some(start & !0xfff),
                _ => None,
            })
            .collect();
        for page in pages {
            let index = self.cpu.mem.get_physical_index(page).expect("the page has an index");
            let perms = self.cpu.mem.get_physical(index).data().perm[0];
            self.map_page(page, None);
            self.cpu.mem.update_perm(page, 0x1000, perms).expect("the page is mapped");
        }
    }

    /// Get the pages of a range whose data is at another view. `end` is inclusive.
    fn inactive_views(&self, begin: u64, end: u64) -> Vec<u64> {
        let pages = self.shared_pages.range(begin & !0xfff..=end);
        pages.filter(|(page, shared)| shared.borrow().active != **page).map(|(page, _)| *page).collect()
    }

    /// Move the data of the shared pages in a range to it. `end` is inclusive. Return whether a page moved.
    fn activate_pages(&mut self, begin: u64, end: u64) -> bool {
        if self.shared_pages.is_empty() {
            return false;
        }
        let pages = self.inactive_views(begin, end);
        for &page in &pages {
            let previous = std::mem::replace(&mut self.shared_pages[&page].borrow_mut().active, page);
            self.invalidate_code(previous, previous | 0xfff);
            let physical = self.find_physical(previous);
            self.map_page(previous, None);
            self.map_page(page, physical);
            self.update_protection(page, page | 0xfff);
        }
        !pages.is_empty()
    }

    /// Get the memory of the host of a page. A page without one has only zeros.
    fn find_physical(&self, address: u64) -> Option<Index> {
        self.cpu.mem.get_physical_index(address).filter(|index| !index.is_zero_page())
    }

    /// Replace the mapping of a page. The page has no permissions.
    fn map_page(&mut self, page: u64, physical: Option<Index>) {
        let mem = &mut self.cpu.mem;
        mem.unmap_memory_len(page, 0x1000);
        let is_mapped = match physical {
            Some(index) => mem.map_physical(page, index),
            None => {
                let memory = UnallocatedMemory { perm: perm::MAP | perm::INIT, value: 0 };
                mem.map_memory_len(page, 0x1000, MemoryMapping::Unallocated(memory))
            }
        };
        assert!(is_mapped, "the page at {page:#x} was just unmapped");
        mem.mapping_changed = false;
    }

    /// Make the pages of a mapped range views of the pages at `source`. The data of the range is lost. A page that is a
    /// view already does not change.
    pub fn share_pages(&mut self, address: u64, source: u64, size: u64) {
        self.invalidate_code(address, address + (size - 1));
        for offset in (0..size).step_by(0x1000) {
            let (page, other) = (address + offset, source + offset);
            if self.shared_pages.contains_key(&page) {
                continue;
            }
            let new = || Rc::new(RefCell::new(SharedPage { active: other, views: vec![other] }));
            let shared = self.shared_pages.entry(other).or_insert_with(new).clone();
            shared.borrow_mut().views.push(page);
            self.shared_pages.insert(page, shared);
            self.map_page(page, None);
        }
    }

    /// Remove the views in a range that the owner unmaps. The other views keep the data.
    fn remove_views(&mut self, begin: u64, end: u64) {
        let pages: Vec<u64> = self.shared_pages.range(begin..=end).map(|(page, _)| *page).collect();
        for page in pages {
            let shared = self.shared_pages[&page].clone();
            shared.borrow_mut().views.retain(|view| *view != page);
            let (is_active, other) = (shared.borrow().active == page, shared.borrow().views.first().copied());
            if let Some(other) = other.filter(|_| is_active) {
                self.activate_pages(other, other);
            }
            self.shared_pages.remove(&page);
            if let [last] = shared.borrow().views[..] {
                self.shared_pages.remove(&last);
                self.cpu.mem.modified.insert(last);
            }
        }
    }

    /// Set the ranges of code that must not run before the owner looks at it. They have inclusive ends, are in the order
    /// of their addresses, and do not overlap.
    pub fn watch_code(&mut self, ranges: Vec<(u64, u64)>) {
        let previous: HashSet<(u64, u64)> = self.watched_code.iter().copied().collect();
        let next: HashSet<(u64, u64)> = ranges.iter().copied().collect();
        for (begin, end) in previous.symmetric_difference(&next) {
            self.invalidate_code(*begin, *end);
        }
        self.watched_code = ranges;
    }

    /// Stop the guest before it writes to a range. `end` is inclusive.
    pub fn watch_writes(&mut self, begin: u64, end: u64) {
        self.watched_writes.push((begin, end));
        self.update_protection(begin & !0xfff, end | 0xfff);
    }

    /// Stop the guest before it accesses some memory. An access that does not touch this memory has its usual speed.
    pub fn watch_accesses(&mut self, watches: Vec<AccessWatch>) {
        let previous = std::mem::replace(&mut self.watched_accesses, watches);
        let is_same =
            |watch: &&AccessWatch| self.watched_accesses.contains(watch) && previous.contains(watch);
        let changed = previous.iter().chain(&self.watched_accesses).filter(|watch| !is_same(watch));
        for AccessWatch { begin, end, .. } in changed.copied().collect::<Vec<_>>() {
            self.update_protection(begin & !0xfff, end | 0xfff);
        }
    }

    /// Stop the guest when the PC is outside a range at the start of a block, or remove the limit. `end` is inclusive.
    ///
    /// The guest can be outside the range when it starts. It does not stop at this address.
    pub fn set_code_range(&mut self, range: Option<(u64, u64)>) {
        self.code_range = range.map_or(ALL_CODE, |(begin, end)| CodeRange {
            begin,
            length: end - begin,
            start: Some(self.pc()),
        });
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
        if !self.watched_accesses.is_empty() {
            self.update_protection(begin, end);
        }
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
        self.remove_views(begin, end);
        self.invalidate_code(begin, end);
        self.executable_pages.retain(|page| !(begin..=end).contains(page));
        let regions = self.split_regions(begin, end);
        self.regions.drain(regions);
        self.get_access_counts().count_pages(begin >> PAGE_SHIFT, end >> PAGE_SHIFT);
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
        if buf.len() < 0x1000 && self.shared_pages.is_empty() {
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
        // Only a page with memory of the host and a view of a shared page can have data. The mapping gives its ranges from
        // the last to the first.
        let ranges = self.cpu.mem.get_mapping().overlapping_iter((begin & !0xfff, end | 0xfff));
        let ranges: Vec<_> = ranges
            .map(|(start, size, mapping)| {
                (start, start + (size - 1), matches!(mapping, Some(MemoryMapping::Physical(_))))
            })
            .collect();
        let pages = ranges.into_iter().rev().flat_map(|(start, last, is_physical)| {
            let physical = is_physical.then_some(start >> 12..=last >> 12).into_iter().flatten();
            let shared = (!is_physical).then(|| self.shared_pages.range(start..=last));
            physical.chain(shared.into_iter().flatten().map(|(page, _)| page >> 12))
        });
        pages.filter_map(move |page| {
            let index = self.find_physical(self.active_address(page << 12))?;
            let from = if page == begin >> 12 { begin & 0xfff } else { 0 };
            let to = if page == end >> 12 { end & 0xfff } else { 0xfff };
            let data = &self.cpu.mem.get_physical(index).data().data;
            Some(((page << 12) + from, &data[from as usize..=to as usize]))
        })
    }

    /// Get the pages whose data changed since the last call, in the order of their addresses. Each view of a shared page
    /// is in the result, and also pages that are not mapped now.
    ///
    /// The result has no pages that the owner unmapped and mapped again and that nobody wrote after it.
    pub fn take_changed_pages(&mut self) -> Vec<u64> {
        let mem = &mut self.cpu.mem;
        let mut pages: Vec<u64> = mem.modified.iter().copied().collect();
        for page in &pages {
            if let Some(index) = mem.get_physical_index(*page) {
                mem.get_physical_mut(index).modified = false;
            }
        }
        mem.clear_page_modification_log();
        pages.extend(self.shared_pages.keys());
        pages.sort_unstable();
        pages.dedup();
        pages
    }

    /// Get the address of the active view of a byte.
    fn active_address(&self, address: u64) -> u64 {
        match self.shared_pages.get(&(address & !0xfff)) {
            Some(shared) => shared.borrow().active | address & 0xfff,
            None => address,
        }
    }

    /// Read memory. The bytes that are not mapped do not change.
    pub fn peek(&self, address: u64, buf: &mut [u8]) {
        for (i, byte) in buf.iter_mut().enumerate() {
            let address = address.wrapping_add(i as u64);
            if let Some(physical) = self.cpu.mem.get_physical_index(self.active_address(address)) {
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
        self.activate_pages(address, last);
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

    /// Count the memory accesses in the pages of a range for each address, until the range is unmapped.
    pub fn count_addresses(&mut self, begin: u64, end: u64) {
        self.get_access_counts().count_addresses(begin >> PAGE_SHIFT, end >> PAGE_SHIFT);
    }

    /// Count a memory access that no p-code makes.
    pub fn count_access(&mut self, address: u64, is_write: bool) {
        if self.enable_trace {
            self.get_access_counts().add(address, is_write);
        }
    }

    /// Hand the counts of memory accesses since the last call to `consume`, see `AccessCounts::drain`.
    pub fn drain_accesses(&mut self, consume: impl FnMut(u64, u64, u64)) {
        self.get_access_counts().drain(consume);
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, mut consume: impl FnMut(&[u64], u64)) {
        for (addresses, count) in std::mem::take(&mut self.other_executions) {
            consume(&addresses, count);
        }
        let mut counts = std::mem::take(self.get_block_counts());
        for block in self.interpreted_blocks.drain(..) {
            if counts[block] != 0 {
                consume(&self.block_infos[block].addresses, std::mem::take(&mut counts[block]));
            }
        }
        let count = if std::mem::take(&mut self.has_counts) { self.block_infos.len() } else { 0 };
        for (infos, counts) in self.block_infos[..count].chunks(64).zip(counts.chunks_mut(64)) {
            if counts.iter().fold(0, |all, count| all | count) == 0 {
                continue;
            }
            for (info, count) in infos.iter().zip(counts).filter(|(_, count)| **count != 0) {
                consume(&info.addresses, std::mem::take(count));
            }
        }
        *self.get_block_counts() = counts;
    }

    /// Drop all translations.
    pub fn flush_code(&mut self) {
        self.invalidate_code(0, u64::MAX);
    }

    /// Add the p-code of this module to a new block group.
    fn instrument(&mut self, group: &BlockGroup) {
        let counts = self.get_block_counts();
        if counts.len() < group.blocks.1 {
            counts.resize(group.blocks.1 * 2, 0);
            self.jit_context_is_stale = true;
        }
        self.block_infos.resize_with(group.blocks.1, BlockInfo::default);

        let mut blocks: Vec<_> = self.code.blocks[group.range()].iter_mut().collect();
        for block in &mut blocks {
            // The lifter adds a marker and `Op::Invalid`, but not to a block that it finished before.
            if block.pcode.instructions.last().is_some_and(|op| op.op == Op::Invalid)
                && matches!(block.exit, BlockExit::Jump { target: Target::Invalid(..) })
            {
                let size = block.pcode.instructions.len();
                block.pcode.instructions.truncate(size - 2);
                block.num_instructions -= 1;
            }
            for target in get_targets(&mut block.exit) {
                if let Target::Invalid(_, address) = *target {
                    *target = Target::External(Value::Const(address, self.cpu.arch.reg_pc.size));
                }
            }
        }
        for block in &mut blocks {
            sink_writes(&mut block.pcode.instructions);
        }
        let shadows = Rc::new(collect_shadows(&blocks, &self.registers, self.x87.operand.id));
        let mut address = 0;
        for (i, block) in blocks.into_iter().enumerate() {
            let id = group.blocks.0 + i;
            let mut output = Vec::with_capacity(block.pcode.instructions.len() * 2);
            let r = &self.registers;
            let tmp = r.temporary;
            let is_counted = self.enable_trace && block.num_instructions > 0;
            if is_counted {
                let slot = id as u64 * 8;
                // Safety: the store has a slot for each block.
                output.push(unsafe { self.count_store.load_unchecked(tmp, slot) });
                output.push((tmp, Op::IntAdd, tmp, 1_u64).into());
                // Safety: the store has a slot for each block.
                output.push(unsafe { self.count_store.store_unchecked(slot, tmp) });
            }

            let mut divide = None;
            let mut loads_flags = false;
            let mut needs_alignment = false;
            let mut addresses = Vec::new();
            for op in std::mem::take(&mut block.pcode.instructions) {
                if matches!(op.op, Op::Load(RAM_SPACE) | Op::Store(RAM_SPACE))
                    && std::mem::take(&mut needs_alignment)
                {
                    let offset = tmp.truncate(1);
                    let address = match op.inputs.first() {
                        Value::Const(address, _) => Value::Const(address & 0xFF, 1),
                        Value::Var(address) => address.truncate(1).into(),
                    };
                    output.push((offset, Op::IntAnd, address, 15_u8).into());
                    output.push((Op::HookIf(self.alignment_hook), offset).into());
                }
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
                        needs_alignment = false;
                        if let Ok(decoded) = decode::decode(&bytes, self.is_64bit) {
                            divide = get_division(&decoded);
                            needs_alignment = vector::needs_alignment(&decoded);
                            loads_flags = decoded.map == OpcodeMap::OneByte && decoded.opcode == 0x9D;
                        }
                        continue;
                    }
                    Op::Load(RAM_SPACE) | Op::Store(RAM_SPACE) if self.enable_trace => {
                        let hook = self.access_hooks[(op.op == Op::Store(RAM_SPACE)) as usize];
                        output.push((Op::Arg(ADDRESS_ARGUMENT), op.inputs.first()).into());
                        output.push(op);
                        output.push(Op::Hook(hook).into());
                        continue;
                    }
                    Op::Load(RAM_SPACE) | Op::Store(RAM_SPACE) => {}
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
                    output.push((tmp.truncate(1), Op::IntNotEqual, wide, quotient).into());
                    output.push((Op::HookIf(self.divide_hook), tmp.truncate(1)).into());
                    divide = None;
                }
            }
            if loads_flags {
                output.push((Op::HookIf(self.trap_hook), r.trap_flag).into());
            }
            block.pcode.instructions = output;
            self.block_infos[id] =
                BlockInfo { is_counted, addresses: addresses.into(), shadows: shadows.clone() };
        }
    }
}

const MAX_INSTRUCTIONS_PER_BLOCK: usize = 64;

fn sign_extend(value: u64, size: u8) -> i64 {
    let shift = 64 - 8 * size as u32;
    ((value << shift) as i64) >> shift
}

fn get_targets(exit: &mut BlockExit) -> Vec<&mut Target> {
    match exit {
        BlockExit::Jump { target } => vec![target],
        BlockExit::Branch { target, fallthrough, .. } => vec![target, fallthrough],
        BlockExit::Call { .. } | BlockExit::Return { .. } => Vec::new(),
    }
}

/// Get an exit that does the same and that can be a jump in a function. `next` is the address where an exit without a
/// constant target goes most often. `is_next` is a variable for the comparison with it.
fn link_exit(
    exit: BlockExit,
    next: Option<u64>,
    is_next: VarNode,
    output: &mut Vec<pcode::Instruction>,
) -> BlockExit {
    let target = match exit {
        BlockExit::Call { target, .. } | BlockExit::Return { target } => target,
        BlockExit::Jump { target: Target::External(target) } => target,
        _ => return exit,
    };
    match next {
        Some(next) if matches!(target, Value::Var(_)) => {
            let next = Value::Const(next, target.size());
            output.push((is_next, Op::IntEqual, target, next).into());
            BlockExit::Branch {
                cond: is_next.into(),
                target: Target::External(next),
                fallthrough: Target::External(target),
            }
        }
        _ => BlockExit::Jump { target: Target::External(target) },
    }
}

fn raw_exception(code: u32) -> Exception {
    Exception { code, value: 0 }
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
) -> FxHashMap<u64, ShadowCopies> {
    let mut shadows: FxHashMap<u64, ShadowCopies> = FxHashMap::default();
    let mut written: Vec<VarNode> = Vec::new();
    let mut address = 0;
    for op in blocks.iter().flat_map(|b| &b.pcode.instructions) {
        match op.op {
            Op::InstructionMarker => {
                address = op.inputs.first().as_u64();
                written.clear();
            }
            _ if can_fail(op) && !written.is_empty() => {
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
