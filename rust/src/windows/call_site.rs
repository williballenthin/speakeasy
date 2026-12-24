//! Find the instruction that called an API, from the state of the guest at the API.
use std::{collections::HashMap, rc::Rc};

use crate::{
    bail,
    disasm::{Disassembler, Instruction, InstructionDetail, Operand, Reg},
    errors::Result,
    winenv::arch::{ARCH_AMD64, lookup_register},
};

const MAX_INSTRUCTION_SIZE: usize = 15;
const PAGE_SIZE: u64 = 0x1000;
const MAX_THUNK_JUMPS: usize = 4;
/// The number of instructions that each cache of the decoder keeps.
const CACHE_SIZE: usize = 4096;

/// An instruction and its operands.
pub type DecodedInstruction = Rc<(Instruction, InstructionDetail)>;

/// The bytes and the address of code.
type CodeKey = (Vec<u8>, u64);

/// The registers and the memory of the guest.
pub trait GuestState {
    /// Read a register by its name, for example `eax`.
    fn read_register(&mut self, name: &str) -> Result<u64>;

    /// Read memory. The result is an error if a part of the range is not mapped.
    fn read_memory(&mut self, address: u64, size: usize) -> Result<Vec<u8>>;
}

/// Find the instruction that took the guest to the API at `entry`, from the return address of the API call.
///
/// The guest must be at the API. There, each register has the value that it had at the call instruction, but the stack
/// pointer is at the return address.
///
/// Return the address of the call instruction that ends at the return address, if its target is `entry`. If its target
/// is a thunk of `jmp` instructions that goes to `entry`, return the address of the last `jmp`. Return `None` if no such
/// call ends at the return address, for example when a `jmp` or a `ret` took the guest to the API.
pub fn find_call_site(
    decoder: &mut CallSiteDecoder,
    guest: &mut dyn GuestState,
    return_address: u64,
    entry: u64,
) -> Result<Option<u64>> {
    Guest { decoder, state: guest, return_address }.find_call_site(entry)
}

/// Decode the instructions that take the guest to an API.
///
/// The guest calls the same APIs from the same places many times, so the decoder keeps the decoded instructions by their
/// bytes and address.
pub struct CallSiteDecoder {
    engine: Disassembler,
    ptr_size: usize,
    calls: HashMap<CodeKey, Rc<[DecodedInstruction]>>,
    instructions: HashMap<CodeKey, Option<DecodedInstruction>>,
}

impl CallSiteDecoder {
    pub fn new(arch: u32) -> Result<Self> {
        Ok(Self {
            engine: Disassembler::new(arch)?,
            ptr_size: if arch == ARCH_AMD64 { 8 } else { 4 },
            calls: HashMap::new(),
            instructions: HashMap::new(),
        })
    }

    /// Get the call instructions in `code` at `start` that end at the end of `code`, shortest first.
    pub fn get_calls_before(&mut self, code: Vec<u8>, start: u64) -> Rc<[DecodedInstruction]> {
        let key = (code, start);
        if let Some(calls) = self.calls.get(&key) {
            return calls.clone();
        }
        let mut calls = Vec::new();
        for (offset, _) in key.0.iter().enumerate().rev() {
            let (code, address) = (&key.0[offset..], start.wrapping_add(offset as u64));
            let is_call = self.engine.disasm_one(code, address).is_some_and(|instruction| {
                instruction.size == code.len() && has_word(&instruction.mnemonic, "call")
            });
            if is_call {
                calls.extend(self.engine.disasm_detail(code, address).map(Rc::new));
            }
        }
        let calls: Rc<[DecodedInstruction]> = calls.into();
        if self.calls.len() == CACHE_SIZE {
            self.calls.clear();
        }
        self.calls.insert(key, calls.clone());
        calls
    }

    pub fn get_instruction(&mut self, code: Vec<u8>, address: u64) -> Option<DecodedInstruction> {
        let key = (code, address);
        if let Some(instruction) = self.instructions.get(&key) {
            return instruction.clone();
        }
        let instruction = self.engine.disasm_detail(&key.0, address).map(Rc::new);
        if self.instructions.len() == CACHE_SIZE {
            self.instructions.clear();
        }
        self.instructions.insert(key, instruction.clone());
        instruction
    }
}

/// Test whether a mnemonic has a word. A mnemonic can have prefixes, for example `bnd call`.
fn has_word(mnemonic: &str, word: &str) -> bool {
    mnemonic.split_whitespace().any(|part| part == word)
}

/// The registers and the memory of the guest at an API whose call returns to `return_address`.
struct Guest<'a> {
    decoder: &'a mut CallSiteDecoder,
    state: &'a mut dyn GuestState,
    return_address: u64,
}

impl Guest<'_> {
    fn get_mask(&self) -> u64 {
        if self.decoder.ptr_size == 8 { u64::MAX } else { u32::MAX.into() }
    }

    fn find_call_site(&mut self, entry: u64) -> Result<Option<u64>> {
        let end = self.return_address;
        let mut start = end.checked_sub(MAX_INSTRUCTION_SIZE as u64);
        let mut code = start.map(|start| self.read(start, MAX_INSTRUCTION_SIZE)).unwrap_or_default();
        if code.is_empty() {
            let page = end & !(PAGE_SIZE - 1);
            let page_start = start.unwrap_or(0).max(page);
            code = self.read(page_start, (end - page_start) as usize);
            start = Some(page_start);
        }
        // Try the shortest call first, because the bytes before a short call can decode to a longer call.
        let calls = self.decoder.get_calls_before(code, start.unwrap_or(0));
        for (index, call) in calls.iter().enumerate() {
            let target = self.get_target(call, true)?;
            let Some(mut site) = self.get_last_instruction(call.0.address, target, entry)? else { continue };
            // The byte before a call can be a REX prefix that does not change the target, or the last byte of the
            // instruction before it. Compilers do not use such a prefix, except a linker with import optimization,
            // which also puts a 5-byte nop after the call.
            if let Some(longer) = calls.get(index + 1)
                && longer.1.rex != 0
                && call.1.rex == 0
                && longer.0.address.wrapping_add(1) == call.0.address
                && self.is_nop_after_import_call(end)
            {
                let target = self.get_target(longer, true)?;
                if let Some(prefixed) = self.get_last_instruction(longer.0.address, target, entry)? {
                    site = prefixed;
                }
            }
            return Ok(Some(site));
        }
        Ok(None)
    }

    fn is_nop_after_import_call(&mut self, address: u64) -> bool {
        let code = self.read_code(address);
        let nop = self.decoder.get_instruction(code, address);
        nop.is_some_and(|nop| nop.0.mnemonic == "nop" && nop.0.size == 5)
    }

    /// Get the instruction that goes to `entry`, when the call at `site` goes to `target`.
    ///
    /// This is `site`, or the last `jmp` of the thunk at `target`. Return `None` if the call does not come to `entry`.
    fn get_last_instruction(
        &mut self,
        mut site: u64,
        mut target: Option<u64>,
        entry: u64,
    ) -> Result<Option<u64>> {
        for _ in 0..=MAX_THUNK_JUMPS {
            let Some(address) = target else { return Ok(None) };
            if address == entry {
                return Ok(Some(site));
            }
            target = self.get_jump_target(address)?;
            site = address;
        }
        Ok(None)
    }

    /// Get the target of the `jmp` at `address`, or `None` if there is no `jmp` at `address`.
    fn get_jump_target(&mut self, address: u64) -> Result<Option<u64>> {
        let code = self.read_code(address);
        match self.decoder.get_instruction(code, address) {
            Some(jump) if has_word(&jump.0.mnemonic, "jmp") => self.get_target(&jump, false),
            _ => Ok(None),
        }
    }

    /// Get the target of a `call` or `jmp` instruction from the registers and the memory of the guest.
    ///
    /// Return `None` if the operand is in memory that is not mapped, or if it uses a register or a segment that this
    /// function does not read.
    fn get_target(&mut self, instruction: &DecodedInstruction, is_call: bool) -> Result<Option<u64>> {
        let (instruction, detail) = &**instruction;
        let [operand] = detail.operands.as_slice() else {
            bail!(Value, "'{}' does not have one operand", instruction.mnemonic);
        };
        match *operand {
            Operand::Imm(value) => Ok(Some(value as u64 & self.get_mask())),
            Operand::Reg(reg) => self.read_register(reg, is_call),
            Operand::Mem { segment, base, index, scale, disp } => {
                // The guest sets a base for these segments, and the other segments start at 0.
                if matches!(self.decoder.engine.get_reg_name(segment).as_deref(), Some("fs" | "gs")) {
                    return Ok(None);
                }
                let mut address = disp as u64;
                if self.decoder.engine.get_reg_name(base).as_deref() == Some("rip") {
                    address = address.wrapping_add(instruction.address).wrapping_add(instruction.size as u64);
                } else if !base.is_none() {
                    let Some(base) = self.read_register(base, is_call)? else { return Ok(None) };
                    address = address.wrapping_add(base);
                }
                if !index.is_none() {
                    let Some(index) = self.read_register(index, is_call)? else { return Ok(None) };
                    address = address.wrapping_add(index.wrapping_mul(scale as u64));
                }
                Ok(self.read_pointer(address & self.get_mask()))
            }
        }
    }

    /// Read the value that a register had at a `call` or `jmp` instruction, or `None` for other registers.
    fn read_register(&mut self, reg: Reg, is_call: bool) -> Result<Option<u64>> {
        let name = self.decoder.engine.get_reg_name(reg).filter(|name| lookup_register(name).is_some());
        let Some(name) = name else { return Ok(None) };
        let mut value = self.state.read_register(&name)?;
        if is_call && ["esp", "rsp"].contains(&name.as_str()) {
            // The call instruction pushed the return address.
            value = value.wrapping_add(self.decoder.ptr_size as u64);
        }
        Ok(Some(value & self.get_mask()))
    }

    fn read_pointer(&mut self, address: u64) -> Option<u64> {
        let data = self.read(address, self.decoder.ptr_size);
        (!data.is_empty()).then(|| data.iter().rev().fold(0, |value, byte| (value << 8) | u64::from(*byte)))
    }

    /// Read the bytes of the instruction at `address`, up to the end of the mapped memory.
    fn read_code(&mut self, address: u64) -> Vec<u8> {
        let code = self.read(address, MAX_INSTRUCTION_SIZE);
        if code.is_empty() {
            self.read(address, MAX_INSTRUCTION_SIZE.min((PAGE_SIZE - address % PAGE_SIZE) as usize))
        } else {
            code
        }
    }

    /// Read memory. Return no bytes if a part of the range is not mapped.
    fn read(&mut self, address: u64, size: usize) -> Vec<u8> {
        if u128::from(address) + size as u128 > u128::from(self.get_mask()) + 1 {
            return Vec::new();
        }
        self.state.read_memory(address, size).unwrap_or_default()
    }
}
