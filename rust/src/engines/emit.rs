//! P-code for one instruction: its operands, its flags, and its accesses to memory.
use anyhow::{Result, anyhow};
use icicle_cpu::Cpu;
use pcode::{Block, BranchHint, Op, RAM_SPACE, Value, VarNode};

use super::decode::{Decoded, FS, GS};

pub const RAX: u8 = 0;
pub const RCX: u8 = 1;
pub const RDX: u8 = 2;
pub const RBX: u8 = 3;
pub const RSP: u8 = 4;
pub const RSI: u8 = 6;
pub const RDI: u8 = 7;

/// The registers of the flags. Each has one byte.
#[derive(Clone, Copy)]
pub struct Flags {
    pub carry: VarNode,
    pub parity: VarNode,
    pub adjust: VarNode,
    pub zero: VarNode,
    pub sign: VarNode,
    pub overflow: VarNode,
    pub direction: VarNode,
}

pub struct Registers {
    /// The general purpose registers, in their full size.
    pub general: Vec<VarNode>,
    pub xmm: Vec<VarNode>,
    pub mxcsr: VarNode,
    pub segments: [VarNode; 6],
    pub segment_bases: [VarNode; 2],
    pub flags: Flags,
    /// The condition of `Emitter::select`.
    condition: VarNode,
    /// The flags that `popf` changes: the number of the first bit, the number of bits, and the register.
    pub all_flags: Vec<(u8, u8, VarNode)>,
}

impl Registers {
    pub fn new(cpu: &mut Cpu, is_64bit: bool) -> Result<Self> {
        let condition = cpu
            .arch
            .sleigh
            .add_custom_reg("select_condition", 1)
            .ok_or_else(|| anyhow!("add the register select_condition"))?;
        let get = |name: &str| cpu.arch.sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"));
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
        let count = general.len();
        let all_flags = [
            (0, 1, "CF"),
            (2, 1, "PF"),
            (4, 1, "AF"),
            (6, 1, "ZF"),
            (7, 1, "SF"),
            (8, 1, "TF"),
            (9, 1, "IF"),
            (10, 1, "DF"),
            (11, 1, "OF"),
            (12, 2, "IOPL"),
            (14, 1, "NT"),
            (18, 1, "AC"),
            (21, 1, "ID"),
        ];
        Ok(Self {
            general,
            condition,
            xmm: (0..count).map(|i| get(&format!("XMM{i}"))).collect::<Result<_>>()?,
            mxcsr: get("MXCSR")?,
            segments: [get("ES")?, get("CS")?, get("SS")?, get("DS")?, get("FS")?, get("GS")?],
            segment_bases: [get("FS_OFFSET")?, get("GS_OFFSET")?],
            flags: Flags {
                carry: get("CF")?,
                parity: get("PF")?,
                adjust: get("AF")?,
                zero: get("ZF")?,
                sign: get("SF")?,
                overflow: get("OF")?,
                direction: get("DF")?,
            },
            all_flags: all_flags
                .into_iter()
                .map(|(bit, count, name)| Ok((bit, count, get(name)?)))
                .collect::<Result<_>>()?,
        })
    }
}

/// Where an operand is. The address of a memory operand has the base of its segment.
#[derive(Clone, Copy)]
pub enum Operand {
    Register(u8),
    Memory(Value),
}

/// The p-code of one instruction.
pub struct Emitter<'a> {
    pub block: &'a mut Block,
    pub registers: &'a Registers,
    pub decoded: Decoded,
    pub address: u64,
}

impl Emitter<'_> {
    pub fn pointer_size(&self) -> u8 {
        if self.decoded.is_64bit { 8 } else { 4 }
    }

    pub fn compute(&mut self, size: u8, op: Op, a: impl Into<Value>, b: impl Into<Value>) -> VarNode {
        let output = self.block.alloc_tmp(size);
        self.block.push((output, op, a, b));
        output
    }

    pub fn convert(&mut self, size: u8, op: Op, a: impl Into<Value>) -> VarNode {
        let output = self.block.alloc_tmp(size);
        self.block.push((output, op, a.into()));
        output
    }

    pub fn copy(&mut self, output: VarNode, value: impl Into<Value>) {
        self.block.push((output, Op::Copy, value.into()));
    }

    pub fn load(&mut self, output: VarNode, address: Value) {
        self.block.push((output, Op::Load(RAM_SPACE), address));
    }

    pub fn store(&mut self, address: Value, value: impl Into<Value>) {
        self.block.push((Op::Store(RAM_SPACE), (address, value.into())));
    }

    pub fn offset(&mut self, address: Value, offset: u64) -> Value {
        if offset == 0 {
            return address;
        }
        let size = address.size();
        self.compute(size, Op::IntAdd, address, Value::Const(offset, size)).into()
    }

    /// Get the address of the memory operand, with the base of its segment.
    pub fn operand_address(&mut self) -> Value {
        let offset = self.operand_offset();
        self.linear_address(offset)
    }

    /// Get the offset of the memory operand in its segment.
    pub fn operand_offset(&mut self) -> Value {
        let operand = self.decoded.memory.expect("the instruction has a memory operand");
        let size = self.decoded.address_size;
        let constant = |value: u64| Value::Const(value & u64::MAX >> (64 - 8 * size as u32), size);
        let mut displacement = operand.displacement as u64;
        if operand.rip_relative {
            displacement = displacement.wrapping_add(self.next_address());
        }
        let mut address: Option<Value> = None;
        for (register, scale) in [(operand.base, 1), (operand.index, operand.scale)] {
            let Some(register) = register else { continue };
            let mut value: Value = self.registers.general[register as usize].truncate(size).into();
            if scale > 1 {
                value = self.compute(size, Op::IntMul, value, Value::Const(scale as u64, size)).into();
            }
            address = Some(match address {
                Some(sum) => self.compute(size, Op::IntAdd, sum, value).into(),
                None => value,
            });
        }
        match address {
            Some(sum) if displacement != 0 => {
                self.compute(size, Op::IntAdd, sum, constant(displacement)).into()
            }
            Some(sum) => sum,
            None => constant(displacement),
        }
    }

    /// Get the address in memory of an offset in the segment of the instruction.
    pub fn linear_address(&mut self, offset: Value) -> Value {
        let size = self.pointer_size();
        let address = match offset {
            Value::Const(offset, _) => Value::Const(offset, size),
            Value::Var(register) if register.size < size => self.convert(size, Op::ZeroExtend, offset).into(),
            _ => offset,
        };
        match self.decoded.segment {
            Some(segment @ (FS | GS)) => {
                let base = self.registers.segment_bases[(segment - FS) as usize].truncate(size);
                self.compute(size, Op::IntAdd, address, base).into()
            }
            _ => address,
        }
    }

    /// Get a general purpose register. Without a REX prefix, the byte registers 4 to 7 are the second bytes of the
    /// first four registers.
    pub fn register(&self, index: u8, size: u8) -> VarNode {
        if size == 1 && self.decoded.rex == 0 && (4..8).contains(&index) {
            return self.registers.general[index as usize - 4].slice(1, 1);
        }
        self.registers.general[index as usize].truncate(size)
    }

    /// Write a general purpose register. In 64-bit code, a write of 4 bytes clears the upper half.
    pub fn set_register(&mut self, index: u8, value: impl Into<Value>) {
        let value = value.into();
        let size = value.size();
        let register = self.register(index, size);
        if size == 4 && self.decoded.is_64bit {
            self.zero_extend(self.registers.general[index as usize], value);
        } else {
            self.copy(register, value);
        }
    }

    pub fn zero_extend(&mut self, output: VarNode, value: impl Into<Value>) {
        match value.into() {
            Value::Const(value, _) => self.copy(output, Value::Const(value, output.size)),
            value if value.size() == output.size => self.copy(output, value),
            value => self.block.push((output, Op::ZeroExtend, value)),
        }
    }

    /// Get a value in a temporary, with zeros in the upper bytes.
    pub fn extend(&mut self, value: impl Into<Value>, size: u8) -> VarNode {
        let output = self.block.alloc_tmp(size);
        self.zero_extend(output, value);
        output
    }

    pub fn constant(&self, value: u64, size: u8) -> Value {
        Value::Const(value & u64::MAX >> (64 - 8 * size as u32), size)
    }

    /// Get the operand that the ModRM byte selects.
    pub fn operand(&mut self) -> Operand {
        if self.decoded.is_memory() {
            Operand::Memory(self.operand_address())
        } else {
            Operand::Register(self.decoded.rm())
        }
    }

    pub fn read(&mut self, operand: Operand, size: u8) -> VarNode {
        let value = self.block.alloc_tmp(size);
        match operand {
            Operand::Register(index) => self.copy(value, self.register(index, size)),
            Operand::Memory(address) => self.load(value, address),
        }
        value
    }

    pub fn write(&mut self, operand: Operand, value: impl Into<Value>) {
        match operand {
            Operand::Register(index) => self.set_register(index, value),
            Operand::Memory(address) => self.store(address, value),
        }
    }

    /// Set the condition of `select`. An instruction can do this only once: the optimizer of icicle does not know that
    /// a selection reads the condition.
    pub fn set_condition(&mut self, condition: VarNode) {
        self.copy(self.registers.condition, condition);
    }

    /// Get `then` if the condition is not zero, or else `otherwise`.
    pub fn select(&mut self, then: impl Into<Value>, otherwise: impl Into<Value>) -> VarNode {
        let then = then.into();
        self.compute(then.size(), Op::Select(self.registers.condition.id), then, otherwise)
    }

    pub fn is_zero(&mut self, value: impl Into<Value>) -> VarNode {
        let value = value.into();
        self.compute(1, Op::IntEqual, value, Value::Const(0, value.size()))
    }

    pub fn is_negative(&mut self, value: VarNode) -> VarNode {
        self.compute(1, Op::IntSignedLess, value, Value::Const(0, value.size))
    }

    /// Whether the lowest byte of a value has an even number of bits.
    pub fn has_even_parity(&mut self, value: VarNode) -> VarNode {
        let count = self.convert(1, Op::IntCountOnes, value.truncate(1));
        let odd = self.compute(1, Op::IntAnd, count, 1_u8);
        self.compute(1, Op::IntXor, odd, 1_u8)
    }

    /// Set the zero flag, the sign flag and the parity flag for a result.
    pub fn set_result_flags(&mut self, result: VarNode) {
        let flags = self.registers.flags;
        self.block.push((flags.zero, Op::IntEqual, result, Value::Const(0, result.size)));
        self.block.push((flags.sign, Op::IntSignedLess, result, Value::Const(0, result.size)));
        let parity = self.has_even_parity(result);
        self.copy(flags.parity, parity);
    }

    /// Set the flags for `a - b`, and get the difference.
    pub fn compare(&mut self, a: VarNode, b: VarNode) -> VarNode {
        let flags = self.registers.flags;
        let result = self.compute(a.size, Op::IntSub, a, b);
        self.block.push((flags.carry, Op::IntLess, a, b));
        self.block.push((flags.overflow, Op::IntSignedBorrow, a, b));
        let mixed = self.compute(1, Op::IntXor, a.truncate(1), b.truncate(1));
        let mixed = self.compute(1, Op::IntXor, mixed, result.truncate(1));
        let mixed = self.compute(1, Op::IntRight, mixed, 4_u8);
        self.block.push((flags.adjust, Op::IntAnd, mixed, 1_u8));
        self.set_result_flags(result);
        result
    }

    pub fn code_address(&self, address: u64) -> Value {
        Value::Const(address, self.pointer_size())
    }

    /// Get the address of the next instruction.
    pub fn next_address(&self) -> u64 {
        self.address + self.decoded.length as u64
    }

    /// Go to the next instruction if `condition` is not zero.
    pub fn skip_rest_if(&mut self, condition: VarNode) {
        let next = self.code_address(self.next_address());
        self.block.push((Op::Branch(BranchHint::Jump), (condition, next)));
    }

    /// Run the instruction again.
    pub fn repeat(&mut self) {
        let start = self.code_address(self.address);
        self.block.push((Op::Branch(BranchHint::Jump), (1_u8, start)));
    }

    /// Get the address of a stack slot, relative to the stack pointer.
    pub fn stack_address(&mut self, offset: i64) -> Value {
        let size = self.pointer_size();
        self.offset(self.register(RSP, size).into(), self.constant(offset as u64, size).as_u64())
    }

    pub fn move_stack_pointer(&mut self, offset: i64) {
        let address = self.stack_address(offset);
        self.copy(self.register(RSP, self.pointer_size()), address);
    }

    pub fn push(&mut self, value: impl Into<Value>) {
        let value = value.into();
        let size = value.size() as i64;
        let address = self.stack_address(-size);
        self.store(address, value);
        self.copy(self.register(RSP, self.pointer_size()), address);
    }
}
