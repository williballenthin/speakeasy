//! Simplification of the p-code of guest code.
//!
//! `Simplifier` computes operations on constants, removes copies, and removes branches with a constant condition, for
//! one instruction. `remove_dead_writes` removes the writes of values that nothing reads, for a block of code.
use std::collections::HashSet;

use icicle_cpu::{
    ExceptionCode, RegValue, ValueSource,
    exec::interpreter::{self, PcodeExecutor},
    lifter::{Block, BlockExit, Target},
};
use pcode::{Instruction, Op, PcodeLabel, RAM_SPACE, Value, VarId, VarNode};
use rustc_hash::FxHashMap;

/// Runs one operation with constant inputs.
#[derive(Default)]
struct ConstantExecutor {
    output: u128,
    has_failed: bool,
}

impl ValueSource for ConstantExecutor {
    fn read_var<R: RegValue>(&self, _: VarNode) -> R {
        unreachable!("the inputs are constant")
    }

    fn write_var<R: RegValue>(&mut self, _: VarNode, value: R) {
        self.output = value.to_dynamic().zxt();
    }
}

impl PcodeExecutor for ConstantExecutor {
    fn invalid_instruction(&mut self) {
        self.has_failed = true;
    }

    fn exception(&mut self, _: ExceptionCode, _: u64) {
        self.has_failed = true;
    }

    fn next_instruction(&mut self, _: u64, _: u64) {
        self.has_failed = true;
    }

    fn load_mem<const N: usize>(&mut self, _: pcode::MemId, _: u64) -> Option<[u8; N]> {
        self.has_failed = true;
        None
    }

    fn store_mem<const N: usize>(&mut self, _: pcode::MemId, _: u64, _: [u8; N]) -> Option<()> {
        self.has_failed = true;
        None
    }

    fn set_arg(&mut self, _: u16, _: u128) {
        self.has_failed = true;
    }

    fn call_helper(&mut self, _: u16, _: VarNode, _: [Value; 2]) {
        self.has_failed = true;
    }

    fn call_hook(&mut self, _: pcode::HookId) {
        self.has_failed = true;
    }

    fn is_big_endian(&self) -> bool {
        false
    }
}

/// A table with an entry for each variable, that is fast to clear.
struct VariableTable<T> {
    /// The entries of the registers and of the temporaries, each with the generation that set it.
    entries: [Vec<(u32, T)>; 2],
    generation: u32,
}

impl<T> Default for VariableTable<T> {
    fn default() -> Self {
        Self { entries: Default::default(), generation: 1 }
    }
}

impl<T: Copy + Default> VariableTable<T> {
    fn clear(&mut self) {
        self.generation += 1;
    }

    fn get(&self, id: VarId) -> T {
        match self.entries[(id < 0) as usize].get(id.unsigned_abs() as usize) {
            Some((generation, value)) if *generation == self.generation => *value,
            _ => T::default(),
        }
    }

    fn set(&mut self, id: VarId, value: T) {
        let entries = &mut self.entries[(id < 0) as usize];
        let index = id.unsigned_abs() as usize;
        if index >= entries.len() {
            entries.resize(index + 1, (0, T::default()));
        }
        entries[index] = (self.generation, value);
    }
}

/// What the last write to a variable was.
#[derive(Clone, Copy, Default)]
struct Definition {
    /// The number of writes to the variable.
    version: u32,
    /// The bytes of the variable that are equal to `value`.
    offset: u8,
    size: u8,
    value: Option<Value>,
    /// The `version` of the variable in `value` at the time of the write.
    value_version: u32,
}

#[derive(Default)]
pub struct Simplifier {
    definitions: VariableTable<Definition>,
}

pub fn truncate(value: u64, size: u8) -> u64 {
    if size >= 8 { value } else { value & ((1 << (8 * size)) - 1) }
}

impl Simplifier {
    /// Simplify the p-code of one instruction. The block has its labels and its branches.
    pub fn run(&mut self, block: &mut pcode::Block) {
        self.definitions.clear();
        // A label that only forward branches use is reachable if the pass kept one of the branches.
        let mut seen: HashSet<PcodeLabel> = HashSet::new();
        let mut reachable: HashSet<PcodeLabel> = HashSet::new();
        for op in &block.instructions {
            match op.op {
                Op::PcodeLabel(label) => _ = seen.insert(label),
                Op::PcodeBranch(label) if seen.contains(&label) => _ = reachable.insert(label),
                _ => {}
            }
        }

        // The label of a branch that is always taken, while the pass skips the operations before the label.
        let mut skips_to: Option<PcodeLabel> = None;
        let instructions = std::mem::take(&mut block.instructions);
        for op in instructions {
            if let Op::PcodeLabel(label) = op.op {
                if reachable.contains(&label) {
                    if let Some(target) = skips_to.take_if(|target| *target != label) {
                        block.push((Op::PcodeBranch(target), 1_u8));
                        reachable.insert(target);
                    }
                    skips_to = None;
                    self.definitions.clear();
                    block.push(op);
                } else if skips_to == Some(label) {
                    skips_to = None;
                }
                continue;
            }
            if skips_to.is_some() {
                continue;
            }
            let [a, b] = op.inputs.get().map(|input| self.resolve(input));
            let op = Instruction::from((op.output, op.op, [a, b]));
            match op.op {
                Op::PcodeBranch(label) => {
                    match a {
                        Value::Const(0, _) => {}
                        Value::Const(..) if !seen_before(block, label) => skips_to = Some(label),
                        _ => {
                            reachable.insert(label);
                            block.push(op);
                        }
                    }
                    continue;
                }
                Op::Branch(_) if a.const_eq(0) => continue,
                _ => {}
            }
            let op = simplify(op);
            if op.op.has_side_effects() {
                if matches!(op.op, Op::PcodeOp(_) | Op::Hook(_) | Op::HookIf(_)) {
                    self.definitions.clear();
                }
            } else if op.op == Op::Copy && op.inputs.first() == Value::Var(op.output) {
                continue;
            }
            self.define(&op);
            block.push(op);
        }
        if let Some(target) = skips_to {
            block.push((Op::PcodeBranch(target), 1_u8));
        }
    }

    /// Get the constant or the variable that an input is a copy of.
    fn resolve(&self, input: Value) -> Value {
        let Value::Var(var) = input else { return input };
        let definition = self.definitions.get(var.id);
        let Some(value) = definition.value else { return input };
        if var.offset < definition.offset || var.offset + var.size > definition.offset + definition.size {
            return input;
        }
        let offset = var.offset - definition.offset;
        match value {
            Value::Const(value, _) if var.size <= 8 && offset < 8 => {
                Value::Const(truncate(value >> (8 * offset), var.size), var.size)
            }
            Value::Var(source) if self.definitions.get(source.id).version == definition.value_version => {
                Value::Var(VarNode { id: source.id, offset: source.offset + offset, size: var.size })
            }
            _ => input,
        }
    }

    fn define(&mut self, op: &Instruction) {
        let output = op.output;
        if output == VarNode::NONE {
            return;
        }
        let version = self.definitions.get(output.id).version + 1;
        let mut definition = Definition { version, ..Definition::default() };
        if op.op == Op::Copy {
            let value = op.inputs.first();
            let source_version = match value {
                Value::Var(source) if source.id == output.id => None,
                Value::Var(source) => Some(self.definitions.get(source.id).version),
                Value::Const(..) => (output.size <= 8).then_some(0),
            };
            if let Some(value_version) = source_version {
                let (offset, size) = (output.offset, output.size);
                definition = Definition { version, offset, size, value: Some(value), value_version };
            }
        }
        self.definitions.set(output.id, definition);
    }
}

fn seen_before(block: &pcode::Block, label: PcodeLabel) -> bool {
    block.instructions.iter().any(|op| op.op == Op::PcodeLabel(label))
}

/// Replace an operation by a copy if its result is one of its inputs or a constant.
fn simplify(op: Instruction) -> Instruction {
    let [a, b] = op.inputs.get();
    let size = op.output.size;
    if op.op == Op::Copy || op.op.has_side_effects() || op.op.is_float() || matches!(op.op, Op::Select(_)) {
        return op;
    }
    let is_constant = |value: Value| matches!(value, Value::Const(..));
    let is_unary = b == Value::invalid();
    if size <= 8 && is_constant(a) && (is_constant(b) || is_unary) {
        let mut executor = ConstantExecutor::default();
        interpreter::interpret(&mut executor, &op);
        if !executor.has_failed {
            return op.output.copy_from(Value::Const(truncate(executor.output as u64, size), size));
        }
        return op;
    }
    let zero = Value::Const(0, size);
    let result = match op.op {
        Op::IntAdd | Op::IntOr | Op::IntXor if a.const_eq(0) => Some(b),
        Op::IntAdd
        | Op::IntSub
        | Op::IntOr
        | Op::IntXor
        | Op::IntLeft
        | Op::IntRight
        | Op::IntSignedRight
            if b.const_eq(0) =>
        {
            Some(a)
        }
        Op::IntXor | Op::IntSub if a == b && size <= 8 => Some(zero),
        Op::IntAnd if (a.const_eq(0) || b.const_eq(0)) && size <= 8 => Some(zero),
        Op::ZeroExtend | Op::SignExtend => Some(a),
        _ => None,
    };
    match result {
        Some(value) if value.size() == size => op.output.copy_from(value),
        _ => op,
    }
}

/// Whether the guest can stop at an operation of an instruction that changes registers.
pub fn can_fail(op: &Instruction) -> bool {
    matches!(
        op.op,
        Op::Load(_) | Op::Store(_) | Op::IntDiv | Op::IntSignedDiv | Op::IntRem | Op::IntSignedRem
    )
}

/// Get the variables that an operation reads.
fn get_sources(op: &Instruction) -> impl Iterator<Item = VarId> {
    let condition = if let Op::Select(condition) = op.op { Some(condition) } else { None };
    let sources = op.inputs.get().into_iter().filter_map(|input| match input {
        Value::Var(var) if var != VarNode::NONE => Some(var.id),
        _ => None,
    });
    sources.chain(condition)
}

/// Move operations after the last operation of their instruction that can fail, if the result stays the same.
///
/// If the instruction then has no changed register when it fails, it needs no copies of the registers.
pub fn sink_writes(ops: &mut [Instruction]) {
    let mut kept = Vec::new();
    let mut moved = Vec::new();
    let mut reads: Vec<VarId> = Vec::new();
    let mut writes: Vec<VarId> = Vec::new();
    for ops in ops.chunk_by_mut(|_, next| next.op != Op::InstructionMarker) {
        let Some(last) = ops.iter().rposition(can_fail) else { continue };
        reads.clear();
        writes.clear();
        let mut is_fixed = false;
        for op in ops[..=last].iter().rev() {
            let output = op.output.id;
            let can_move = !is_fixed
                && !op.op.has_side_effects()
                && !can_fail(op)
                && !reads.contains(&output)
                && !writes.contains(&output)
                && get_sources(op).all(|source| !writes.contains(&source));
            if can_move {
                moved.push(*op);
                continue;
            }
            is_fixed |= op.op.has_side_effects() && !can_fail(op);
            reads.extend(get_sources(op));
            writes.push(output);
            kept.push(*op);
        }
        for (op, new) in ops.iter_mut().zip(kept.drain(..).rev().chain(moved.drain(..).rev())) {
            *op = new;
        }
    }
}

/// Finds values in a block that have a constant distance from each other.
#[derive(Default)]
pub struct DistanceTable {
    /// The number of a value, and the distance of the variable from it.
    values: FxHashMap<VarNode, (usize, u64)>,
    value_count: usize,
}

impl DistanceTable {
    /// Get the number of a value, and the distance of the input from this value.
    pub fn resolve(&mut self, input: Value) -> (usize, u64) {
        match input {
            Value::Const(value, _) => (0, value),
            Value::Var(var) => *self.values.entry(var).or_insert_with(|| {
                self.value_count += 1;
                (self.value_count, 0)
            }),
        }
    }

    /// Follow an operation of the block.
    pub fn update(&mut self, op: &Instruction) {
        let output = op.output;
        let size = output.size;
        let result = match (op.op, op.inputs.get()) {
            (Op::Copy, [value, _]) => Some((value, 0)),
            (Op::IntAdd, [value, Value::Const(offset, _)]) => Some((value, offset)),
            (Op::IntSub, [value, Value::Const(offset, _)]) => Some((value, offset.wrapping_neg())),
            _ => None,
        };
        let result = result.filter(|(value, _)| value.size() == size).map(|(value, offset)| {
            let (number, distance) = self.resolve(value);
            (number, truncate(distance.wrapping_add(offset), size))
        });
        if matches!(op.op, Op::PcodeOp(_) | Op::Hook(_) | Op::HookIf(_)) {
            self.values.clear();
        }
        self.values.retain(|var, _| var.id != output.id);
        if let Some(result) = result {
            self.values.insert(output, result);
        }
    }
}

/// Get a bit for each byte of a variable.
fn get_bytes(var: VarNode) -> u64 {
    (u64::MAX >> (64 - var.size.clamp(1, 64) as u32)) << var.offset
}

/// Whether the guest can stop at an operation, or the operation can read any register.
fn is_observer(op: &Instruction) -> bool {
    matches!(
        op.op,
        Op::Load(RAM_SPACE)
            | Op::Store(RAM_SPACE)
            | Op::IntDiv
            | Op::IntSignedDiv
            | Op::IntRem
            | Op::IntSignedRem
            | Op::PcodeOp(_)
            | Op::Hook(_)
            | Op::HookIf(_)
            | Op::Exception
            | Op::Invalid
    )
}

fn get_exit_values(exit: &BlockExit) -> [Value; 3] {
    let get_target = |target: &Target| match target {
        Target::External(value) => *value,
        _ => Value::invalid(),
    };
    match exit {
        BlockExit::Jump { target } => [get_target(target), Value::invalid(), Value::invalid()],
        BlockExit::Branch { cond, target, fallthrough } => {
            [*cond, get_target(target), get_target(fallthrough)]
        }
        BlockExit::Call { target, .. } | BlockExit::Return { target } => {
            [*target, Value::invalid(), Value::invalid()]
        }
    }
}

/// Removes the writes that nothing reads.
///
/// The guest sees the correct registers at the end of the block, before each operation that can stop the guest, and
/// after an instruction that has such an operation. It does not see them at the start of other instructions.
#[derive(Default)]
pub struct DeadWriteRemover {
    /// The bytes of each variable that the block writes later and does not read before. The table has no entry for a
    /// variable that the block does not use later.
    overwritten: VariableTable<Option<u64>>,
    /// The bytes of each temporary that the block wrote.
    written: VariableTable<u64>,
    /// The temporaries that keep a value between the blocks of a group.
    shared: HashSet<VarId>,
    /// The registers with bits in `overwritten`.
    overwritten_registers: Vec<VarId>,
}

impl DeadWriteRemover {
    /// Remove the dead writes of the blocks of one group. `is_temporary` tells which variables have no value after
    /// the group.
    pub fn run(&mut self, blocks: &mut [Block], is_temporary: impl Fn(VarId) -> bool) {
        self.shared.clear();
        if blocks.len() > 1 {
            for block in blocks.iter() {
                self.find_shared(block, &is_temporary);
            }
        }
        for (i, block) in blocks.iter_mut().enumerate() {
            self.clean(block, i == 0, &is_temporary);
        }
    }

    fn find_shared(&mut self, block: &Block, is_temporary: &impl Fn(VarId) -> bool) {
        self.written.clear();
        let mut read = |written: &VariableTable<u64>, value: Value| {
            if let Value::Var(var) = value
                && is_temporary(var.id)
                && get_bytes(var) & !written.get(var.id) != 0
            {
                self.shared.insert(var.id);
            }
        };
        for op in &block.pcode.instructions {
            op.inputs.get().into_iter().for_each(|value| read(&self.written, value));
            if op.output != VarNode::NONE {
                self.written.set(op.output.id, self.written.get(op.output.id) | get_bytes(op.output));
            }
        }
        get_exit_values(&block.exit).into_iter().for_each(|value| read(&self.written, value));
    }

    fn clean(&mut self, block: &mut Block, is_first: bool, is_temporary: &impl Fn(VarId) -> bool) {
        let ops = &mut block.pcode.instructions;
        // Whether the guest can see the registers at the start of each instruction, from the last to the first.
        let mut visible_starts = Vec::new();
        let mut has_observer = !is_first;
        for op in ops.iter() {
            if op.op == Op::InstructionMarker {
                visible_starts.push(has_observer);
                has_observer = !is_first;
            }
            has_observer |= is_observer(op);
        }

        self.overwritten.clear();
        self.overwritten_registers.clear();
        for value in get_exit_values(&block.exit) {
            self.read(value, is_temporary);
        }
        let mut live = Vec::with_capacity(ops.len());
        for op in ops.iter().rev() {
            if op.output != VarNode::NONE && op.output.size > 0 {
                let (id, bytes) = (op.output.id, get_bytes(op.output));
                let overwritten = self.get_overwritten(id, is_temporary);
                if !op.op.has_side_effects() && overwritten & bytes == bytes {
                    continue;
                }
                self.overwritten.set(id, Some(overwritten | bytes));
                if !is_temporary(id) {
                    self.overwritten_registers.push(id);
                }
            }
            let is_visible = op.op == Op::InstructionMarker && visible_starts.pop() == Some(true);
            if is_visible || is_observer(op) {
                for id in self.overwritten_registers.drain(..) {
                    self.overwritten.set(id, Some(0));
                }
            }
            if let Op::Select(condition) = op.op {
                self.read(Value::Var(VarNode::new(condition, 1)), is_temporary);
            }
            for value in op.inputs.get() {
                self.read(value, is_temporary);
            }
            live.push(*op);
        }
        live.reverse();
        *ops = live;
    }

    fn get_overwritten(&self, id: VarId, is_temporary: &impl Fn(VarId) -> bool) -> u64 {
        let is_unused_later = || is_temporary(id) && !self.shared.contains(&id);
        self.overwritten.get(id).unwrap_or_else(|| if is_unused_later() { u64::MAX } else { 0 })
    }

    fn read(&mut self, value: Value, is_temporary: &impl Fn(VarId) -> bool) {
        if let Value::Var(var) = value
            && var != VarNode::NONE
        {
            let overwritten = self.get_overwritten(var.id, is_temporary);
            self.overwritten.set(var.id, Some(overwritten & !get_bytes(var)));
        }
    }
}
