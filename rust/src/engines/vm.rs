//! The run loop of the CPU emulator: the code cache, the interpreter and JIT tiers, and the counters.
//!
//! icicle supplies the lifter, the p-code interpreter and the JIT. This module lifts guest code into blocks of p-code,
//! adds p-code that counts what the guest does, and runs the blocks:
//!
//!   - A block runs in the interpreter first. After `HOT_THRESHOLD` runs, the JIT compiles it, because the
//!     compilation of a block costs as much as many runs of it in the interpreter.
//!   - Each block adds one to its execution count. The addresses of its instructions are known, so the count gives
//!     the coverage and the execution count of each instruction.
//!   - Each memory access calls a hook that adds one to the counter of its page, see `access_counts`.
//!
//! The instructions that need the operating environment (interrupts, port I/O, segment loads) become exits, see
//! `decode`.
use std::{
    cell::{Cell, RefCell},
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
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

use super::{
    access_counts::AccessCounts,
    decode::{self, Decoded, OpcodeMap},
    lift::{Instruction, Patcher, SYSTEM_INSTRUCTION},
    optimize::{DeadWriteRemover, Simplifier},
    vector,
    x87::X87,
};

/// The number of runs of a block in the interpreter before the JIT compiles it. The compilation costs about as much time
/// as 400 runs.
const HOT_THRESHOLD: u32 = 256;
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
    /// The guest goes from other code into a range that stops it, see `Vm::set_code_ranges`.
    EnteredRange { address: u64 },
    /// The PC is at code that did not run before in its current form, see `Vm::track_new_code`.
    NewCode { address: u64 },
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
struct BlockInfo {
    /// Whether the p-code of the block adds one to the execution count.
    is_counted: bool,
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

/// A range of code, with an inclusive end, whose entries from other groups of ranges the VM records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeRange {
    pub begin: u64,
    pub end: u64,
    pub group: u64,
    /// Whether an entry stops the guest.
    pub is_stop: bool,
}

/// A place where the guest went into a code range or into new code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CodeEntry {
    pub address: u64,
    /// The instruction that ran before.
    pub from: Option<u64>,
    /// The number of instructions that started before.
    pub time: u64,
}

/// The entries into a code range from one group of ranges.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RangeEntries {
    /// The group, or `None` for the entry before the guest was in a range.
    pub source: Option<u64>,
    pub last: CodeEntry,
    pub count: u64,
}

/// The addresses where the current code range does not change, as the first address and the distance to the last.
type Span = (u64, u64);
const ALL_ADDRESSES: Span = (0, u64::MAX);

/// The code ranges, in the order of their addresses.
struct CodeRanges {
    ranges: Vec<(CodeRange, Vec<RangeEntries>)>,
    /// The group of the range that the guest entered last. Code outside all ranges does not change it.
    current: Option<u64>,
    span: Span,
}

/// The memory where the VM looks for new code.
struct NewCode {
    /// The data of the pages when the VM looked at them last.
    known: HashMap<u64, Box<[u8]>>,
    entries: Vec<CodeEntry>,
    is_stop: bool,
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
    count_store: StoreRef,
    block_infos: Vec<BlockInfo>,
    suspended: Option<Suspended>,
    last_instruction: Option<u64>,
    /// The instructions of dropped blocks and of blocks that stopped before their end, and how often they ran.
    other_executions: IndexMap<Box<[u64]>, u64>,
    accesses: Rc<RefCell<AccessCounts>>,
    /// The number of blocks in `code` that no entry uses.
    dead_blocks: usize,
    /// The hooks that count a read and a write.
    access_hooks: [pcode::HookId; 2],
    trap_hook: pcode::HookId,
    divide_hook: pcode::HookId,
    alignment_hook: pcode::HookId,
    /// The ranges, with inclusive ends, of code that must not run before the owner looks at it.
    watched_code: Vec<(u64, u64)>,
    watched_writes: Vec<(u64, u64)>,
    watched_accesses: Vec<AccessWatch>,
    code_ranges: CodeRanges,
    new_code: Option<NewCode>,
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
            shadows: (0..SHADOW_COUNT)
                .map(|i| add(&format!("trace_shadow{i}"), 16))
                .collect::<Result<_>>()?,
            trap_flag: cpu.arch.sleigh.get_varnode("TF").ok_or_else(|| anyhow!("no register TF"))?,
        };
        cpu.arch.temporaries.push(registers.temporary.id);

        let count_store = cpu.trace.register_store(vec![0u64; 1 << 12]);
        let accesses: Rc<RefCell<AccessCounts>> = Rc::default();
        let access_hooks = [false, true].map(|is_write| {
            let accesses = accesses.clone();
            cpu.add_hook(move |cpu: &mut Cpu, _: u64| {
                accesses.borrow_mut().add(cpu.args[ADDRESS_ARGUMENT as usize] as u64, is_write);
            })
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
            count_store,
            block_infos: Vec::new(),
            suspended: None,
            last_instruction: None,
            other_executions: IndexMap::new(),
            accesses,
            dead_blocks: 0,
            access_hooks,
            trap_hook,
            divide_hook,
            alignment_hook,
            watched_code: Vec::new(),
            watched_writes: Vec::new(),
            watched_accesses: Vec::new(),
            code_ranges: CodeRanges { ranges: Vec::new(), current: None, span: ALL_ADDRESSES },
            new_code: None,
            is_watch_paused: false,
            executable_pages: BTreeSet::new(),
            regions: Vec::new(),
            shared_pages: BTreeMap::new(),
            instruction,
            stops_at_accesses: false,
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
            let entered = if self.is_in_span(self.pc()) { None } else { self.enter_span((self.pc(), true)) };
            match entered.map_or_else(|| self.get_or_lift((self.pc(), true)), Err) {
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
            if !self.is_in_span(pc)
                && let Some(exit) = self.enter_span((pc, false))
            {
                return exit;
            }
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

    #[inline(always)]
    fn is_in_span(&self, pc: u64) -> bool {
        pc.wrapping_sub(self.code_ranges.span.0) <= self.code_ranges.span.1
    }

    /// Find the code range of an address, and record an entry into it. Return an exit if the entry stops the guest.
    fn enter_span(&mut self, key: EntryKey) -> Option<VmExit> {
        // Report new code before the entry, so that the owner can change the range of the code.
        if self.new_code.is_some()
            && let Err(exit @ VmExit::NewCode { .. }) = self.get_or_lift(key)
        {
            return Some(exit);
        }
        let pc = key.0;
        let entry = CodeEntry { address: pc, from: self.last_instruction, time: self.instruction_count() };
        let CodeRanges { ranges, current, span } = &mut self.code_ranges;
        let index = ranges.partition_point(|(range, _)| range.end < pc);
        let begin = if index == 0 { 0 } else { ranges[index - 1].0.end + 1 };
        let Some((range, entries)) = ranges.get_mut(index).filter(|(range, _)| range.begin <= pc) else {
            let end = ranges.get(index).map_or(u64::MAX, |(range, _)| range.begin - 1);
            *span = (begin, end - begin);
            return None;
        };
        *span = (range.begin, range.end - range.begin);
        let source = current.replace(range.group);
        if source == Some(range.group) {
            return None;
        }
        match entries.iter_mut().find(|entries| entries.source == source) {
            Some(entries) => (entries.last, entries.count) = (entry, entries.count + 1),
            None => entries.push(RangeEntries { source, last: entry, count: 1 }),
        }
        range.is_stop.then_some(VmExit::EnteredRange { address: pc })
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
        while self.is_in_span(next)
            && let Some(function) = self.jit.lookup_fast(next)
        {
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
        self.count_partial_run(block, offset, None);
        // The compiled code takes the fuel of a block at the end of the block.
        self.cpu.fuel.remaining -= self.count_executed(block, offset) as i64;
        self.handle_stop(block, offset)
    }

    /// Run p-code in the interpreter to the end of the block group. Return `None` if the PC is at the next block. The
    /// owner saw the first `announced` accesses of the operation at `offset` already.
    fn interpret(&mut self, mut block: usize, mut offset: usize, mut announced: usize) -> Option<VmExit> {
        self.cpu.exception.clear();
        // The first instruction of the first block that did not start yet, if the block runs from its middle.
        let mut resumed = (offset > 0).then(|| self.count_executed(block, offset));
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
        self.cpu.trace[self.count_store].as_mut_any().downcast_mut().expect("the store is a vector")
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
        let mut executions = std::mem::take(&mut self.other_executions);
        self.drain_executions(|addresses, count| *executions.entry(addresses.into()).or_insert(0) += count);
        self.other_executions = executions;
        self.entries.clear();
        self.entries_by_page.clear();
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
        if self.find_new_code(address, last) {
            self.dead_blocks += group.range().len();
            return Err(VmExit::NewCode { address });
        }
        let is_watched = overlaps_sorted(&self.watched_code, address, last);
        self.entries.insert(key, Entry { group, runs: 0, is_watched });
        for page in address >> PAGE_SHIFT..=last >> PAGE_SHIFT {
            self.entries_by_page.entry(page).or_default().push(key);
        }
        Ok(group)
    }

    /// Record the code of a new translation if it differs from the known data. `last` is inclusive. Return whether it
    /// stops the guest.
    fn find_new_code(&mut self, address: u64, last: u64) -> bool {
        let Some(mut new_code) = self.new_code.take() else { return false };
        let pages: Vec<(u64, &[u8])> = self.written_pages(address & !0xfff, last | 0xfff).collect();
        let is_new = pages.iter().any(|(page, data)| {
            let range = (address.max(*page) - page) as usize..=(last.min(page | 0xfff) - page) as usize;
            new_code.known.get(page).is_none_or(|known| known[range.clone()] != data[range])
        });
        if is_new {
            new_code.known.extend(pages.into_iter().map(|(page, data)| (page, data.into())));
            let (from, time) = (self.last_instruction, self.instruction_count());
            new_code.entries.push(CodeEntry { address, from, time });
        }
        let is_stop = is_new && new_code.is_stop;
        self.new_code = Some(new_code);
        is_stop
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
        self.cpu.mem.update_perm(begin, end - begin + 1, perms).expect("the range is mapped");
        self.cpu.mem.mapping_changed = false;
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

    /// Set the ranges of code whose entries the VM records. They are in the order of their addresses and do not overlap.
    /// A range takes over the last entries of the ranges before that are in it.
    ///
    /// The guest enters a range when it comes from a range of another group, also if it ran code outside all ranges in
    /// between.
    pub fn set_code_ranges(&mut self, ranges: Vec<CodeRange>) {
        let previous = std::mem::take(&mut self.code_ranges.ranges);
        let with_entries = |range: CodeRange| {
            let mut entries: Vec<RangeEntries> = Vec::new();
            for other in previous.iter().flat_map(|(_, entries)| entries) {
                if !(range.begin..=range.end).contains(&other.last.address) {
                    continue;
                }
                match entries.iter_mut().find(|entries| entries.source == other.source) {
                    Some(entries) => {
                        entries.count += other.count;
                        if other.last.time > entries.last.time {
                            entries.last = other.last;
                        }
                    }
                    None => entries.push(*other),
                }
            }
            (range, entries)
        };
        self.code_ranges.span =
            if ranges.is_empty() { ALL_ADDRESSES } else { (self.pc().wrapping_add(1), 0) };
        self.code_ranges.ranges = ranges.into_iter().map(with_entries).collect();
    }

    pub fn code_ranges(&self) -> &[(CodeRange, Vec<RangeEntries>)] {
        &self.code_ranges.ranges
    }

    /// Record the first run of code that changed since now or since the last record for its page, or stop doing so. With
    /// `is_stop`, the guest stops before it runs the code.
    pub fn track_new_code(&mut self, is_enabled: bool, is_stop: bool) {
        if !is_enabled {
            self.new_code = None;
        } else if let Some(new_code) = &mut self.new_code {
            new_code.is_stop = is_stop;
        } else {
            self.new_code = Some(NewCode { known: HashMap::new(), entries: Vec::new(), is_stop });
            self.add_known_code(0, u64::MAX);
        }
    }

    /// Take the current data of a range as known, so that its code is not new. `end` is inclusive.
    pub fn add_known_code(&mut self, begin: u64, end: u64) {
        let Some(mut new_code) = self.new_code.take() else { return };
        for region in self.regions.iter().filter(|region| region.begin <= end && begin <= region.end) {
            let pages = self.written_pages(region.begin.max(begin) & !0xfff, region.end.min(end) | 0xfff);
            new_code.known.extend(pages.map(|(page, data)| (page, data.into())));
        }
        self.new_code = Some(new_code);
    }

    /// Take the records of `track_new_code` since the last call.
    pub fn drain_new_code(&mut self) -> Vec<CodeEntry> {
        self.new_code.as_mut().map(|new_code| std::mem::take(&mut new_code.entries)).unwrap_or_default()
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
        self.accesses.borrow_mut().count_pages(begin >> PAGE_SHIFT, end >> PAGE_SHIFT);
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
        self.accesses.borrow_mut().count_addresses(begin >> PAGE_SHIFT, end >> PAGE_SHIFT);
    }

    /// Count a memory access that no p-code makes.
    pub fn count_access(&mut self, address: u64, is_write: bool) {
        if self.enable_trace {
            self.accesses.borrow_mut().add(address, is_write);
        }
    }

    /// Hand the counts of memory accesses since the last call to `consume`, see `AccessCounts::drain`.
    pub fn drain_accesses(&mut self, consume: impl FnMut(u64, u64, u64)) {
        self.accesses.borrow_mut().drain(consume);
    }

    /// Hand the addresses of instructions, and how often they ran since the last call, to `consume`.
    pub fn drain_executions(&mut self, mut consume: impl FnMut(&[u64], u64)) {
        for (addresses, count) in std::mem::take(&mut self.other_executions) {
            consume(&addresses, count);
        }
        let mut counts = std::mem::take(self.get_block_counts());
        for (info, count) in self.block_infos.iter().zip(&mut counts).filter(|(_, count)| **count != 0) {
            consume(&info.addresses, std::mem::take(count));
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
            if let BlockExit::Jump { target: Target::Invalid(_, address) } = block.exit {
                let size = block.pcode.instructions.len();
                block.pcode.instructions.truncate(size - 2);
                block.num_instructions -= 1;
                let address = Value::Const(address, self.cpu.arch.reg_pc.size);
                block.exit = BlockExit::Jump { target: Target::External(address) };
            }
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
