//! The operations on registers, the stack, strings and hooks that do not depend on Windows.
use std::{cell::RefCell, ops::Range, rc::Rc};

use indexmap::{IndexMap, IndexSet};

use crate::{
    artifacts::is_zero,
    common::{ApiHook, Hook, HookId, HookKind, InstructionCallback, MemAccessKind, OriginalApi, PERM_MEM_RW},
    errors::Result,
    memmgr::{MapOptions, MemMap, PAGE_SIZE},
    profiler::Run,
    profiler_events::{StackEntry, TracePosition},
    report::Report,
    shared::Shared,
    util::wildcard::matches_wildcard,
    version,
    windows::{loaders::RuntimeModule, winemu::WindowsEmulator},
    winenv::{
        api::api::ReturnValue,
        arch as e_arch,
        codepage::{decode_ansi, decode_utf16, encode_ansi, encode_utf16},
    },
};

/// Convert the IEEE 754 bits of a double to an x87 80-bit register value.
fn double_bits_to_fp80(bits: u64) -> u128 {
    let sign = (bits >> 63) << 15;
    let exponent = (bits >> 52) & 0x7FF;
    let fraction = bits & ((1 << 52) - 1);
    let (mantissa, sign_exponent) = match exponent {
        0x7FF => ((1 << 63) | (fraction << 11), sign | 0x7FFF),
        0 if fraction == 0 => (0, sign),
        0 => {
            let shift = 53 - (64 - fraction.leading_zeros() as u64);
            (fraction << (11 + shift), sign | (16383 - 1022 - shift))
        }
        _ => ((1 << 63) | (fraction << 11), sign | (exponent + 16383 - 1023)),
    };
    (sign_exponent as u128) << 64 | mantissa as u128
}

/// Convert an x87 80-bit register value to the IEEE 754 bits of a double.
fn fp80_to_double_bits(value: u128) -> u64 {
    let mantissa = value as u64;
    let sign_exponent = (value >> 64) as i32 & 0xFFFF;
    let sign = if sign_exponent & 0x8000 != 0 { -1.0 } else { 1.0 };
    let exponent = sign_exponent & 0x7FFF;
    let value = if exponent == 0x7FFF {
        if mantissa & !(1 << 63) != 0 {
            return 0x7FF8_0000_0000_0000;
        }
        f64::INFINITY
    } else {
        // The first factor keeps the product exact, so that only the second product rounds.
        let power = |exponent: i32| f64::from_bits(((exponent + 1023) as u64) << 52);
        let exponent = (exponent - 16383 - 63).clamp(-1300, 1300);
        let first = exponent.clamp(-900, 900);
        mantissa as f64 * power(first) * power(exponent - first)
    };
    (sign * value).to_bits()
}

/// A dynamic code region of the current run, which the emulator watches for writes after a snapshot.
#[derive(Clone, Debug)]
struct DynCodeWatch {
    base: u64,
    size: u64,
    snapshots: usize,
}

/// The dynamic code regions of the current run that the emulator watches, by base address.
#[derive(Debug, Default)]
pub struct DynCodeWatches {
    /// The regions whose writes stop the engine.
    hooked: IndexMap<u64, DynCodeWatch>,
    /// The regions that changed after their last snapshot. The engine stops when control comes into one from outside.
    changed: IndexMap<u64, DynCodeWatch>,
    /// The starts of new regions, with inclusive ends. The first instruction that runs in one fires the dynamic code
    /// hooks.
    entries: Vec<(u64, u64)>,
}

const MIN_STRING_LENGTH: usize = 4;

fn is_printable(byte: u8) -> bool {
    (0x20..=0x7F).contains(&byte)
}

/// Find the ranges of the ANSI strings of at least 4 characters in a buffer.
pub(crate) fn find_ansi_strings(data: &[u8]) -> impl Iterator<Item = Range<usize>> {
    let mut start = 0;
    std::iter::from_fn(move || {
        // A string that starts in the next 4 bytes contains the byte at `middle`.
        while let Some(&byte) = data.get(start + MIN_STRING_LENGTH - 1) {
            let middle = start + MIN_STRING_LENGTH - 1;
            if !is_printable(byte) {
                start = middle + 1;
                continue;
            }
            let before = data[start..middle].iter().rev().take_while(|byte| is_printable(**byte)).count();
            let after = data[middle..].iter().take_while(|byte| is_printable(**byte)).count();
            let found = middle - before..middle + after;
            start = found.end;
            if found.len() >= MIN_STRING_LENGTH {
                return Some(found);
            }
        }
        None
    })
}

/// Find the ranges of the UTF-16LE strings of at least 4 characters in a buffer.
pub(crate) fn find_unicode_strings(data: &[u8]) -> impl Iterator<Item = Range<usize>> {
    const MIN_SIZE: usize = 2 * MIN_STRING_LENGTH;
    let is_character = |bytes: &[u8]| is_printable(bytes[0]) && bytes[1] == 0;
    let mut start = 0;
    std::iter::from_fn(move || {
        while start + MIN_SIZE <= data.len() {
            // A string that starts in the next 8 bytes contains the byte at `middle`.
            let middle = start + MIN_SIZE - 1;
            let character = if data[middle] == 0 { middle - 1 } else { middle };
            if !data.get(character..character + 2).is_some_and(is_character) {
                start = middle + 1;
                continue;
            }
            let before =
                data[start..character].rchunks_exact(2).take_while(|bytes| is_character(bytes)).count();
            let characters = data[character..].as_chunks::<2>().0.iter();
            let after = characters.take_while(|bytes| is_character(bytes.as_slice())).count();
            let found = character - 2 * before..character + 2 * after;
            start = found.end;
            if found.len() >= MIN_SIZE {
                return Some(found);
            }
        }
        None
    })
}

pub(crate) fn decode_unicode_string(data: &[u8]) -> String {
    data.iter().step_by(2).map(|byte| *byte as char).collect()
}

/// Get the offset and the text of each ANSI string of at least 4 characters in a buffer.
pub fn get_ansi_strings(data: &[u8]) -> Vec<(usize, String)> {
    find_ansi_strings(data).map(|range| (range.start, decode_ansi(&data[range]))).collect()
}

/// Get the offset and the text of each UTF-16LE string of at least 4 characters in a buffer.
pub fn get_unicode_strings(data: &[u8]) -> Vec<(usize, String)> {
    find_unicode_strings(data).map(|range| (range.start, decode_unicode_string(&data[range]))).collect()
}

/// The offsets and texts of the ANSI strings, and of the UTF-16 strings.
pub type MemStrings = (Vec<(usize, String)>, Vec<(usize, String)>);

const HAS_WILDCARD: [char; 2] = ['?', '*'];

/// The registers that a report names, for x86 and x64.
const REGISTERS_X86: [(&str, e_arch::Register); 9] = [
    ("esp", e_arch::X86_REG_ESP),
    ("ebp", e_arch::X86_REG_EBP),
    ("eip", e_arch::X86_REG_EIP),
    ("esi", e_arch::X86_REG_ESI),
    ("edi", e_arch::X86_REG_EDI),
    ("eax", e_arch::X86_REG_EAX),
    ("ebx", e_arch::X86_REG_EBX),
    ("ecx", e_arch::X86_REG_ECX),
    ("edx", e_arch::X86_REG_EDX),
];
const REGISTERS_AMD64: [(&str, e_arch::Register); 17] = [
    ("rsp", e_arch::AMD64_REG_RSP),
    ("rbp", e_arch::AMD64_REG_RBP),
    ("rip", e_arch::AMD64_REG_RIP),
    ("rsi", e_arch::AMD64_REG_RSI),
    ("rdi", e_arch::AMD64_REG_RDI),
    ("rax", e_arch::AMD64_REG_RAX),
    ("rbx", e_arch::AMD64_REG_RBX),
    ("rcx", e_arch::AMD64_REG_RCX),
    ("rdx", e_arch::AMD64_REG_RDX),
    ("r8", e_arch::AMD64_REG_R8),
    ("r9", e_arch::AMD64_REG_R9),
    ("r10", e_arch::AMD64_REG_R10),
    ("r11", e_arch::AMD64_REG_R11),
    ("r12", e_arch::AMD64_REG_R12),
    ("r13", e_arch::AMD64_REG_R13),
    ("r14", e_arch::AMD64_REG_R14),
    ("r15", e_arch::AMD64_REG_R15),
];
/// The registers of the first four arguments of a call on x64.
const ARGUMENT_REGISTERS: [e_arch::Register; 4] =
    [e_arch::AMD64_REG_RCX, e_arch::AMD64_REG_RDX, e_arch::AMD64_REG_R8, e_arch::AMD64_REG_R9];

impl WindowsEmulator {
    /// Get whether the emulator counts the instructions of each run, for `instruction_count` and `pos.tick`.
    ///
    /// `memory.accesses` and an instruction limit each need the count.
    pub fn counts_instructions(&self) -> bool {
        self.config.memory.accesses || self.config.limits.instructions > 0
    }

    /// Get the instruction count of `run` for a report position, or `None` if nothing counts instructions.
    pub fn get_tick(&self, run: Option<&Shared<Run>>) -> Option<u64> {
        self.counts_instructions().then(|| run.map_or(0, |run| run.borrow().instr_cnt))
    }

    /// Get the report of the runs.
    pub fn get_report(&mut self) -> Result<Report> {
        let counts_instructions = self.counts_instructions();
        self.profiler.get_report(counts_instructions)
    }

    /// Get the report of the runs as a JSON string.
    pub fn get_json_report(&mut self) -> Result<String> {
        let counts_instructions = self.counts_instructions();
        self.profiler.get_json_report(counts_instructions)
    }

    /// Get the version of the emulator.
    pub fn get_emu_version(&self) -> &'static str {
        version::VERSION
    }

    /// Get the human readable OS version string.
    pub fn get_osver_string(&self) -> Option<String> {
        let version = &self.config.system.os_ver;
        Some(format!("{}.{}_{}", version.name, version.major?, version.minor?))
    }

    /// Write a value to a register.
    pub fn reg_write(&mut self, register: e_arch::Register, value: u64) {
        if let Err(error) = self.emu_eng.reg_write(register, value) {
            log::error!("{error}");
        }
    }

    /// Read a value from a register.
    pub fn reg_read(&mut self, register: e_arch::Register) -> u64 {
        self.emu_eng.reg_read(register).unwrap_or_else(|error| {
            log::error!("{error}");
            0
        })
    }

    /// Disassemble the instruction at the start of `data`, as its mnemonic, its operands and both.
    ///
    /// The result is `EmuError::Cpu` if no instruction decodes.
    pub fn disasm(&self, data: &[u8], address: u64) -> Result<(String, String, String)> {
        let Some(instruction) = self.disasm_eng.disasm_one(data, address) else {
            crate::bail!(Cpu, "Failed to disasm at address: 0x{address:x}");
        };
        let text = format!("{} {}", instruction.mnemonic, instruction.op_str);
        Ok((instruction.mnemonic, instruction.op_str, text))
    }

    /// Get the disassembly of the instruction at an address.
    pub fn get_disasm(&mut self, address: u64, size: usize) -> Result<(String, String, String)> {
        let data = self.mem_read(address, size)?;
        self.disasm(&data, address)
    }

    /// Get the general-purpose registers and the instruction pointer by name.
    pub fn get_register_state(&mut self) -> IndexMap<String, u64> {
        let registers = if self.is_x64() { &REGISTERS_AMD64[..] } else { &REGISTERS_X86[..] };
        registers.iter().map(|(name, register)| (name.to_string(), self.reg_read(*register))).collect()
    }

    /// Get the bytes of a pointer-sized value. A value that does not fit is an error.
    pub fn pack_ptr(&self, value: u64) -> Result<Vec<u8>> {
        if self.ptr_size == 4 && value > u32::MAX as u64 {
            crate::bail!(Value, "int too big to convert");
        }
        Ok(value.to_le_bytes()[..self.ptr_size].to_vec())
    }

    /// Set the arguments of a function call, then push `ret_addr` and set the stack pointer.
    ///
    /// On x86 fastcall, the first two arguments go in ECX and EDX. On x64, the first four go in RCX, RDX, R8 and R9.
    /// The other arguments go on the stack. On x64, if `home_space` is true, the method also reserves the 32-byte home
    /// space above the return address.
    pub fn set_func_args(
        &mut self,
        stack_addr: u64,
        ret_addr: u64,
        args: &[u64],
        conv: u32,
        home_space: bool,
    ) -> Result<()> {
        let registers: &[e_arch::Register] = if self.is_x64() {
            &ARGUMENT_REGISTERS
        } else if conv == e_arch::CALL_CONV_FASTCALL {
            &[e_arch::X86_REG_ECX, e_arch::X86_REG_EDX]
        } else {
            &[]
        };
        for (register, arg) in registers.iter().zip(args) {
            self.reg_write(*register, *arg);
        }

        let ptr_size = self.ptr_size as u64;
        let mut sp = stack_addr;
        for arg in args.iter().skip(registers.len()).rev() {
            sp = sp.wrapping_sub(ptr_size);
            let data = self.pack_ptr(*arg)?;
            self.mem_write(sp, &data)?;
        }
        if self.is_x64() && home_space {
            sp = sp.wrapping_sub(0x20);
        }
        sp = sp.wrapping_sub(ptr_size);
        let data = self.pack_ptr(ret_addr)?;
        self.mem_write(sp, &data)?;
        self.set_stack_ptr(sp);
        Ok(())
    }

    /// Read the arguments of a function at its entry, for a calling convention.
    pub fn get_func_argv(&mut self, callconv: u32, argc: usize) -> Result<Vec<u64>> {
        let ptr_size = self.ptr_size as u64;
        // The stack arguments of a variadic function are not known here, so the result has only the registers.
        let argc = match argc {
            e_arch::VAR_ARGS if callconv == e_arch::CALL_CONV_FLOAT => {
                if self.is_x64() {
                    3
                } else {
                    0
                }
            }
            e_arch::VAR_ARGS => {
                if self.is_x64() {
                    4
                } else {
                    0
                }
            }
            argc => argc,
        };
        // x86 passes doubles on the stack; x64 passes them in xmm0-xmm3
        if callconv == e_arch::CALL_CONV_FLOAT {
            if self.is_x64() {
                let registers =
                    [e_arch::X86_REG_XMM0, e_arch::X86_REG_XMM1, e_arch::X86_REG_XMM2, e_arch::X86_REG_XMM3];
                return Ok(registers.iter().take(argc).map(|register| self.reg_read(*register)).collect());
            }
            let sp = self.get_stack_ptr() + ptr_size;
            return (0..argc as u64)
                .map(|i| Ok(u64::from_le_bytes(self.mem_read_array(sp.wrapping_add(8 * i))?)))
                .collect();
        }

        let mut sp = self.get_stack_ptr();
        let mut argv = Vec::with_capacity(argc);
        if self.is_x64() {
            sp = sp.wrapping_add(0x20);
            argv.extend(ARGUMENT_REGISTERS.iter().take(argc).map(|register| self.reg_read(*register)));
        } else if callconv == e_arch::CALL_CONV_FASTCALL {
            let registers = [e_arch::X86_REG_ECX, e_arch::X86_REG_EDX];
            argv.extend(registers.iter().take(argc).map(|register| self.reg_read(*register)));
        }
        // Skip the return address
        sp = sp.wrapping_add(ptr_size);
        while argv.len() < argc {
            argv.push(self.read_ptr(sp)?);
            sp = sp.wrapping_add(ptr_size);
        }
        Ok(argv)
    }

    /// Return from a call: set the pc to `ret_addr` and the return register to `ret_value`.
    ///
    /// If `conv` makes the callee remove its stack arguments, also remove them.
    pub fn do_call_return(
        &mut self,
        argc: usize,
        ret_addr: Option<u64>,
        ret_value: Option<u64>,
        conv: Option<u32>,
    ) {
        if let Some(address) = ret_addr.filter(|address| *address != 0) {
            let sp = self.get_stack_ptr();
            self.set_stack_ptr(sp.wrapping_add(self.ptr_size as u64));
            self.set_pc(address);
        }
        if let Some(value) = ret_value {
            match conv {
                Some(e_arch::CALL_CONV_FLOAT) if !self.is_x64() => self.push_fpu_double(value),
                Some(e_arch::CALL_CONV_FLOAT) => self.reg_write(e_arch::X86_REG_XMM0, value),
                _ if self.is_x64() => self.reg_write(e_arch::AMD64_REG_RAX, value),
                _ => self.reg_write(e_arch::X86_REG_EAX, value),
            }
        }
        match conv {
            // The caller removes the arguments.
            Some(e_arch::CALL_CONV_CDECL | e_arch::CALL_CONV_FLOAT) => {}
            Some(e_arch::CALL_CONV_FASTCALL) => self.clean_stack_args(argc.saturating_sub(2)),
            _ => self.clean_stack_args(argc),
        }
    }

    /// Push a double, given as its IEEE 754 bits, onto the x87 register stack.
    pub fn push_fpu_double(&mut self, bits: u64) {
        let status = self.reg_read(e_arch::X86_REG_FPSW);
        let top = ((status >> 11) & 7).wrapping_sub(1) & 7;
        if let Err(error) =
            self.emu_eng.reg_write_wide(e_arch::X86_REG_FP0 + top as u32, double_bits_to_fp80(bits))
        {
            log::error!("{error}");
        }
        self.reg_write(e_arch::X86_REG_FPSW, (status & !0x3800) | (top << 11));
        let tags = self.reg_read(e_arch::X86_REG_FPTAG);
        self.reg_write(e_arch::X86_REG_FPTAG, tags & !(3 << (2 * top)));
    }

    /// Pop the x87 register stack and return the value as the IEEE 754 bits of a double.
    pub fn pop_fpu_double(&mut self) -> u64 {
        let status = self.reg_read(e_arch::X86_REG_FPSW);
        let top = (status >> 11) & 7;
        let value = self.emu_eng.reg_read_wide(e_arch::X86_REG_FP0 + top as u32).unwrap_or_default();
        self.reg_write(e_arch::X86_REG_FPSW, (status & !0x3800) | (((top + 1) & 7) << 11));
        let tags = self.reg_read(e_arch::X86_REG_FPTAG);
        self.reg_write(e_arch::X86_REG_FPTAG, tags | (3 << (2 * top)));
        fp80_to_double_bits(value)
    }

    /// Get the return address from the stack.
    pub fn get_ret_address(&mut self) -> Result<u64> {
        let sp = self.get_stack_ptr();
        self.read_ptr(sp)
    }

    /// Write `address` at the top of the stack.
    pub fn set_ret_address(&mut self, address: u64) -> Result<()> {
        let sp = self.get_stack_ptr();
        self.write_ptr(sp, address)
    }

    /// Put a value on the stack and adjust the stack pointer.
    pub fn push_stack(&mut self, value: u64) -> Result<u64> {
        let sp = self.get_stack_ptr().wrapping_sub(self.ptr_size as u64);
        self.write_ptr(sp, value)?;
        self.set_stack_ptr(sp);
        Ok(value)
    }

    /// Get a value from the stack and adjust the stack pointer.
    pub fn pop_stack(&mut self) -> Result<u64> {
        let sp = self.get_stack_ptr();
        let value = self.read_ptr(sp)?;
        self.set_stack_ptr(sp.wrapping_add(self.ptr_size as u64));
        Ok(value)
    }

    pub fn get_stack_ptr(&mut self) -> u64 {
        self.reg_read(if self.is_x64() { e_arch::AMD64_REG_RSP } else { e_arch::X86_REG_ESP })
    }

    pub fn set_stack_ptr(&mut self, address: u64) {
        self.reg_write(if self.is_x64() { e_arch::AMD64_REG_RSP } else { e_arch::X86_REG_ESP }, address);
    }

    /// Get the current stack state. The first slot that is not mapped ends the list.
    pub fn get_stack_trace(&mut self, num_ptrs: u64) -> Vec<StackEntry> {
        let sp = self.get_stack_ptr();
        let ptr_size = self.ptr_size as u64;
        let mut trace = Vec::new();
        for offset in (0..num_ptrs).map(|i| i * ptr_size) {
            let Ok(value) = self.read_ptr(sp.wrapping_add(offset)) else {
                trace.push(StackEntry { offset, value: None, region: None });
                break;
            };
            let region = self.get_region_base(value);
            trace.push(StackEntry { offset, value: Some(value), region });
        }
        trace
    }

    /// Get the value of the program counter.
    pub fn get_pc(&self) -> u64 {
        self.emu_eng.pc()
    }

    /// Set the value of the program counter.
    pub fn set_pc(&mut self, address: u64) {
        self.emu_eng.set_pc(address);
    }

    /// Get the value in the return register.
    pub fn get_return_val(&mut self) -> u64 {
        self.reg_read(if self.is_x64() { e_arch::AMD64_REG_RAX } else { e_arch::X86_REG_EAX })
    }

    /// Zero the general-purpose registers and reset EFLAGS and the x87 and SSE control state.
    ///
    /// The values are those of a new Windows thread. This method does not change SP, BP or IP. `reset_stack` and the
    /// run setup manage them.
    pub fn reset_cpu_context(&mut self) {
        let registers = if self.is_x64() { &REGISTERS_AMD64[..] } else { &REGISTERS_X86[..] };
        for (name, register) in registers {
            if !matches!(&name[1..], "sp" | "bp" | "ip") {
                self.reg_write(*register, 0);
            }
        }
        self.reg_write(e_arch::X86_REG_EFLAGS, 0x2);
        self.reg_write(e_arch::X86_REG_FPCW, 0x27F);
        self.reg_write(e_arch::X86_REG_FPSW, 0);
        self.reg_write(e_arch::X86_REG_FPTAG, 0xFFFF);
        self.reg_write(e_arch::X86_REG_MXCSR, 0x1F80);
    }

    /// Set the stack pointer and the frame pointer below `base`, with room for stack arguments.
    ///
    /// The result is the stack base and the stack pointer.
    pub fn reset_stack(&mut self, base: u64) -> (u64, u64) {
        // Save room for stack arguments beyond the ones a run supplies. The odd count on x64 makes rsp + 8 16-byte
        // aligned, as at the entry of a function.
        let (count, bp) = if self.is_x64() { (65, e_arch::AMD64_REG_RBP) } else { (64, e_arch::X86_REG_EBP) };
        let ptr = base.wrapping_sub(self.ptr_size as u64 * count);
        self.set_stack_ptr(ptr);
        self.reg_write(bp, ptr);
        (base, ptr)
    }

    /// Allocate memory to use for the program stack.
    pub fn alloc_stack(&mut self, size: u64) -> Result<(u64, u64)> {
        let (address, block_size) = self.get_valid_ranges(size, Some(0x1200000), None)?;
        let options = MapOptions {
            base: Some(address),
            tag: Some("emu.stack"),
            perms: PERM_MEM_RW,
            ..Default::default()
        };
        self.mem_map(block_size, options)?;

        // The stack grows down, so its base is the end of the map.
        let base = address + block_size;
        self.mem_reserve(size, Some(base), None, None, 0, false)?;
        Ok(self.reset_stack(base))
    }

    /// Remove `argc` arguments from the stack on x86. On x64, the caller removes them.
    pub fn clean_stack_args(&mut self, argc: usize) {
        if argc != 0 && !self.is_x64() {
            let sp = self.get_stack_ptr();
            self.set_stack_ptr(sp.wrapping_add(self.ptr_size.wrapping_mul(argc) as u64));
        }
    }

    pub fn get_arch(&self) -> u32 {
        self.arch
    }

    pub fn is_x64(&self) -> bool {
        self.arch == e_arch::ARCH_AMD64
    }

    /// Get the end of the address space that allocations which start below it must fit in.
    pub fn get_address_limit(&self) -> Option<u64> {
        match self.arch {
            e_arch::ARCH_X86 => Some(0x7FFF_0000),
            e_arch::ARCH_AMD64 => Some(0x7FFF_FFFF_0000),
            _ => None,
        }
    }

    /// Read the characters of a string up to and with its null character. `max_chars` of 0 sets no limit.
    pub(crate) fn read_mem_chars(&mut self, address: u64, width: usize, max_chars: usize) -> Result<Vec<u8>> {
        if width != 1 && width != 2 {
            crate::bail!(Value, "Invalid string encoding");
        }
        let mut data = Vec::new();
        let mut address = address;
        let mut remaining = if max_chars == 0 { usize::MAX } else { max_chars };
        while remaining > 0 {
            let in_page = (PAGE_SIZE - address % PAGE_SIZE) as usize / width;
            // A character that crosses a page needs a read of its own.
            let count = in_page.clamp(1, remaining);
            let part = self.mem_read(address, count * width)?;
            if let Some(end) = part.chunks_exact(width).position(|char| char.iter().all(|byte| *byte == 0)) {
                data.extend_from_slice(&part[..(end + 1) * width]);
                break;
            }
            data.extend_from_slice(&part);
            address = address.wrapping_add((count * width) as u64);
            remaining -= count;
        }
        Ok(data)
    }

    /// Read a string from guest memory. `width` is 1 for ANSI and 2 for UTF-16. `max_chars` of 0 sets no limit.
    pub fn read_mem_string(&mut self, address: u64, width: usize, max_chars: usize) -> Result<String> {
        let data = self.read_mem_chars(address, width, max_chars)?;
        let text = if width == 1 { decode_ansi(&data) } else { decode_utf16(&data) };
        Ok(text.replace('\0', ""))
    }

    /// Get the length in characters of a null-terminated string in guest memory.
    pub fn mem_string_len(&mut self, address: u64, width: usize) -> Result<usize> {
        Ok(self.read_mem_chars(address, width, 0)?.len() / width - 1)
    }

    /// Write bytes into guest memory. A write to a watched dynamic code region marks it changed.
    pub fn mem_write(&mut self, address: u64, data: &[u8]) -> Result<()> {
        self.mem_write_engine(address, data)?;
        if !self.dyn_code_watches.hooked.is_empty() {
            self.mark_dyn_code_written(address, data.len() as u64);
        }
        Ok(())
    }

    /// Copy bytes from one guest address to another.
    pub fn mem_copy(&mut self, dst: u64, src: u64, size: usize) -> Result<usize> {
        let data = self.mem_read(src, size)?;
        self.mem_write(dst, &data)?;
        Ok(size)
    }

    /// Write a string to guest memory, with a null character at its end. `width` is 1 for ANSI and 2 for UTF-16.
    pub fn write_mem_string(&mut self, string: &str, address: u64, width: usize) -> Result<()> {
        let end = if string.ends_with('\0') { "" } else { "\0" };
        let string = format!("{string}{end}");
        let data = match width {
            1 => encode_ansi(&string),
            2 => encode_utf16(&string),
            _ => crate::bail!(Value, "Invalid string encoding"),
        };
        self.mem_write(address, &data)
    }

    pub fn read_ptr(&mut self, address: u64) -> Result<u64> {
        let mut data = [0; 8];
        let size = self.ptr_size;
        self.mem_read_into(address, &mut data[..size])?;
        Ok(u64::from_le_bytes(data))
    }

    /// Write a pointer. A value that does not fit is an error.
    pub fn write_ptr(&mut self, address: u64, value: u64) -> Result<()> {
        let data = self.pack_ptr(value)?;
        self.mem_write(address, &data)
    }

    pub fn read_u32(&mut self, address: u64) -> Result<u32> {
        self.mem_read_array(address).map(u32::from_le_bytes)
    }

    pub fn read_u64(&mut self, address: u64) -> Result<u64> {
        self.mem_read_array(address).map(u64::from_le_bytes)
    }

    pub fn write_u32(&mut self, address: u64, value: u32) -> Result<()> {
        self.mem_write(address, &value.to_le_bytes())
    }

    pub fn get_ptr_size(&self) -> usize {
        self.ptr_size
    }

    /// Get the offset and the data of each run of pages in mapped memory that are not all zeros.
    fn get_written_spans(&self, address: u64, size: u64) -> Vec<(usize, Vec<u8>)> {
        let mut spans: Vec<(usize, Vec<u8>)> = Vec::new();
        for (start, page) in self.emu_eng.written_pages(address, size).into_iter().flatten() {
            if is_zero(page) {
                continue;
            }
            let offset = (start - address) as usize;
            match spans.last_mut() {
                Some((start, data)) if *start + data.len() == offset => data.extend(page),
                _ => spans.push((offset, page.to_vec())),
            }
        }
        // The last character of a UTF-16 string can end with the first byte of the zero page after the span.
        for (start, data) in &mut spans {
            if ((*start + data.len()) as u64) < size {
                data.push(0);
            }
        }
        spans
    }

    /// Get the ANSI and UTF-16 strings of the stacks and of the memory that API handlers allocated.
    pub(crate) fn get_mem_strings_of_maps(&mut self) -> Result<MemStrings> {
        let mut ansi_strings = IndexSet::new();
        let mut unicode_strings = IndexSet::new();
        for map in self.get_mem_maps().to_vec() {
            let (base, size) = {
                let map = map.borrow();
                if !map.get_tag().starts_with("emu.stack") && !map.get_tag().starts_with("api") {
                    continue;
                }
                (map.base, map.size)
            };
            for (start, part) in self.get_written_spans(base, size - 1) {
                ansi_strings
                    .extend(get_ansi_strings(&part).into_iter().map(|(offset, text)| (start + offset, text)));
                let strings = get_unicode_strings(&part);
                unicode_strings.extend(strings.into_iter().map(|(offset, text)| (start + offset, text)));
            }
        }
        Ok((ansi_strings.into_iter().collect(), unicode_strings.into_iter().collect()))
    }

    /// Get the module that contains an address.
    pub fn get_module_from_addr(&self, address: u64) -> Option<Shared<RuntimeModule>> {
        let contains = |module: &&Shared<RuntimeModule>| {
            let module = module.borrow();
            address >= module.base && address - module.base < module.image_size
        };
        self.modules.iter().find(contains).cloned()
    }

    // Hooks

    /// Get the hooks of a type, in the order that the caller added them.
    pub fn get_hook_ids(&self, is_type: impl Fn(&HookKind) -> bool) -> Vec<HookId> {
        self.hooks.iter().filter(|hook| is_type(&hook.kind)).map(|hook| hook.id).collect()
    }

    /// Get a hook, if it is still there and enabled.
    pub fn get_enabled_hook(&self, id: HookId) -> Option<Hook> {
        self.hooks.iter().find(|hook| hook.id == id && hook.is_enabled).cloned()
    }

    /// Get the enabled API hooks whose module and API names or wildcard patterns match.
    pub fn get_api_hooks(&self, mod_name: &str, func_name: &str) -> Vec<ApiHook> {
        if !self.hooks.iter().any(|hook| matches!(hook.kind, HookKind::Api(_))) {
            return Vec::new();
        }
        let mod_name = mod_name.to_lowercase();
        let func_name = func_name.to_lowercase();
        // The hooks for exactly this module come first, then the wildcard modules in the order of their first hook. In
        // each module, the hooks for exactly this API come first.
        let mut modules: IndexMap<&str, IndexMap<&str, Vec<(&ApiHook, bool)>>> = IndexMap::new();
        for hook in &self.hooks {
            if let HookKind::Api(api) = &hook.kind {
                let names = modules.entry(&api.module).or_default();
                names.entry(&api.api_name).or_default().push((api, hook.is_enabled));
            }
        }
        fn is_match(name: &str, pattern: &str) -> bool {
            name != pattern && pattern.contains(HAS_WILDCARD) && matches_wildcard(name, pattern)
        }
        let exact = modules.get(mod_name.as_str()).into_iter();
        let matching =
            modules.iter().filter(|(pattern, _)| is_match(&mod_name, pattern)).map(|(_, names)| names);
        let mut hooks = Vec::new();
        for names in exact.chain(matching) {
            let exact = names.get(func_name.as_str()).into_iter();
            let matching =
                names.iter().filter(|(pattern, _)| is_match(&func_name, pattern)).map(|(_, hooks)| hooks);
            for (api, is_enabled) in exact.chain(matching).flatten() {
                if *is_enabled {
                    hooks.push((*api).clone());
                }
            }
        }
        hooks
    }

    /// Add a hook to this emulator.
    ///
    /// The hooks of one type run in the order that the caller added them, and all of them run, with these exceptions:
    ///
    /// - An invalid memory hook that returns `false` stops the hooks after it.
    /// - An invalid instruction hook that returns `true` stops the hooks after it.
    /// - For an IN instruction, only the first IN hook that is enabled and covers the address runs.
    /// - For an API that has no handler, only the API hook that the caller added last runs.
    pub fn add_hook(&mut self, kind: HookKind, begin: u64, end: u64) -> HookId {
        self.next_hook_id += 1;
        let id = HookId(self.next_hook_id);
        self.add_hook_with_id(id, kind, begin, end);
        id
    }

    pub(crate) fn add_hook_with_id(&mut self, id: HookId, kind: HookKind, begin: u64, end: u64) {
        self.hooks.push(Hook { id, kind, begin, end, is_enabled: true });
        self.are_stops_stale = true;
    }

    /// Remove a hook, so that its callback is not called again. An unknown hook is an error.
    pub fn remove_hook(&mut self, id: HookId) -> Result<()> {
        let Some(index) = self.hooks.iter().position(|hook| hook.id == id) else {
            crate::bail!(Value, "The emulator does not have this hook");
        };
        self.hooks.remove(index);
        self.are_stops_stale = true;
        Ok(())
    }

    /// Enable or disable a hook. A disabled hook stays in the emulator, but its callback does not run.
    pub fn enable_hook(&mut self, id: HookId, is_enabled: bool) {
        if let Some(hook) = self.hooks.iter_mut().find(|hook| hook.id == id) {
            hook.is_enabled = is_enabled;
            self.are_stops_stale = true;
        }
    }

    /// Add an API level hook (for example, `kernel32.CreateFile`).
    pub fn add_api_hook(
        &mut self,
        callback: impl FnMut(&mut Self, &str, Option<OriginalApi<'_>>, &mut Vec<u64>) -> Result<ReturnValue>
        + 'static,
        module: &str,
        api_name: &str,
        argc: usize,
        call_conv: Option<u32>,
    ) -> HookId {
        let (module, api_name) = (module.to_lowercase(), api_name.to_lowercase());
        self.add_hook(
            HookKind::Api(ApiHook { module, api_name, argc, call_conv, callback: share(callback) }),
            1,
            0,
        )
    }

    /// Add a hook that fires for each instruction from `begin` to `end`.
    pub fn add_code_hook(
        &mut self,
        callback: impl FnMut(&mut Self, u64, u32) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> HookId {
        self.add_hook(HookKind::Code(share(callback)), begin, end)
    }

    /// Add a hook that fires at the start of each block of instructions from `begin` to `end`.
    pub fn add_block_hook(
        &mut self,
        callback: impl FnMut(&mut Self, u64, u32) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> HookId {
        self.add_hook(HookKind::Block(share(callback)), begin, end)
    }

    /// Add a hook that fires when the guest runs code in memory that `VirtualAlloc` or a similar API allocated.
    pub fn add_dyn_code_hook(
        &mut self,
        callback: impl FnMut(&mut Self, &Shared<MemMap>) -> Result<()> + 'static,
    ) -> HookId {
        self.add_hook(HookKind::DynCode(share(callback)), 1, 0)
    }

    /// Add a hook that fires when the guest reads mapped memory.
    pub fn add_mem_read_hook(
        &mut self,
        callback: impl FnMut(&mut Self, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
        begin: u64,
        end: u64,
    ) -> HookId {
        self.add_hook(HookKind::ReadMem(share(callback)), begin, end)
    }

    /// Add a hook that fires when the guest writes mapped memory.
    pub fn add_mem_write_hook(
        &mut self,
        callback: impl FnMut(&mut Self, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
        begin: u64,
        end: u64,
    ) -> HookId {
        self.add_hook(HookKind::WriteMem(share(callback)), begin, end)
    }

    /// Add a hook that fires when the emulator maps memory.
    pub fn add_mem_map_hook(
        &mut self,
        callback: impl FnMut(&mut Self, u64, u64, Option<&str>, u32, u32) -> Result<()> + 'static,
        begin: u64,
        end: u64,
    ) -> HookId {
        self.add_hook(HookKind::MapMem(share(callback)), begin, end)
    }

    /// Add a hook that fires when the guest accesses unmapped or protected memory.
    pub fn add_mem_invalid_hook(
        &mut self,
        callback: impl FnMut(&mut Self, MemAccessKind, u64, u32, u64) -> Result<bool> + 'static,
    ) -> HookId {
        self.add_hook(HookKind::InvalidMem(share(callback)), 1, 0)
    }

    /// Add a hook that fires for interrupts and CPU exceptions.
    pub fn add_interrupt_hook(
        &mut self,
        callback: impl FnMut(&mut Self, u32) -> Result<bool> + 'static,
    ) -> HookId {
        self.add_hook(HookKind::Interrupt(share(callback)), 1, 0)
    }

    /// Add a hook that fires for an IN, OUT, SYSCALL, or SYSENTER instruction.
    pub fn add_instruction_hook(&mut self, callback: InstructionCallback, begin: u64, end: u64) -> HookId {
        self.add_hook(HookKind::Instruction(callback), begin, end)
    }

    /// Add a hook that fires when the guest runs an invalid instruction.
    pub fn add_invalid_instruction_hook(
        &mut self,
        callback: impl FnMut(&mut Self) -> Result<bool> + 'static,
    ) -> HookId {
        self.add_hook(HookKind::InvalidInstruction(share(callback)), 1, 0)
    }

    // Dynamic code

    /// Record the dynamic code region at `address`, and call the dynamic code hooks.
    ///
    /// `executed` is the number of instructions to add to the tick: 1 before the instruction at `address` runs, because
    /// the tick of the first snapshot counts it.
    pub(crate) fn fire_dyn_code_hooks(&mut self, address: u64, executed: u64) -> Result<()> {
        let Some(map) = self.get_address_map(address) else {
            crate::bail!(Value, "no memory map contains 0x{address:x}");
        };
        let Some(run) = self.get_current_run() else { return Ok(()) };
        let (base, size, tag) = {
            let map = map.borrow();
            (map.base, map.size, map.get_tag_without_address())
        };
        // The hooks fire again when an API returns into the region, so read the region only the first time.
        let is_new = !run.borrow().dynamic_code.contains_key(&base);
        if is_new {
            // After an API returns into the region, the pc is still at the API, so use the address in the region.
            let mut pos = TracePosition { pc: Some(address), ..self.get_trace_position() };
            pos.tick = pos.tick.map(|tick| tick + executed);
            let is_enabled = self.config.memory.dynamic_code_contents.enabled;
            let data = if is_enabled { Some(self.mem_read(base, size as usize)?) } else { None };
            self.profiler.record_dynamic_code(
                &mut run.borrow_mut(),
                &pos,
                tag,
                base,
                size,
                data.as_deref(),
            )?;
            if data.is_some() {
                self.watch_dyn_code(DynCodeWatch { base, size, snapshots: 1 });
            }
        }

        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::DynCode(_))) {
            if let Some(hook) = self.get_enabled_hook(id)
                && let HookKind::DynCode(callback) = &hook.kind
            {
                (callback.borrow_mut())(self, &map)?;
            }
        }
        Ok(())
    }

    /// Stop the engine at the first write to the region, which marks the region changed.
    fn watch_dyn_code(&mut self, watch: DynCodeWatch) {
        self.emu_eng.watch_writes(watch.base, watch.base + (watch.size - 1));
        self.dyn_code_watches.hooked.insert(watch.base, watch);
    }

    /// Mark the watched regions that a write covers as changed, so that the emulator takes a snapshot when code runs in
    /// them again.
    pub(crate) fn mark_dyn_code_written(&mut self, address: u64, size: u64) {
        let end = address.saturating_add(size);
        let is_written = |watch: &&DynCodeWatch| address < watch.base + watch.size && watch.base < end;
        let written: Vec<DynCodeWatch> =
            self.dyn_code_watches.hooked.values().filter(is_written).cloned().collect();
        for watch in written {
            // One write is enough, so the next writes run without a stop.
            self.emu_eng.unwatch_writes(watch.base, watch.base + (watch.size - 1));
            self.dyn_code_watches.hooked.shift_remove(&watch.base);
            if self.dyn_code_watches.changed.is_empty() {
                // For a write by an API handler, the pc is at the API.
                self.emu_eng.previous_address = self.get_pc();
            }
            self.dyn_code_watches.changed.insert(watch.base, watch);
            self.are_stops_stale = true;
        }
    }

    /// Get the address ranges of the changed regions, with inclusive ends.
    pub(crate) fn get_changed_dyn_code_ranges(&self) -> Vec<(u64, u64)> {
        let changed = self.dyn_code_watches.changed.values();
        changed.map(|watch| (watch.base, watch.base + (watch.size - 1))).collect()
    }

    /// Take a snapshot of the changed dynamic code region where control comes in from outside.
    ///
    /// A decoder loop in the region writes the region on each pass, but each of its blocks comes after a block in the
    /// region.
    pub(crate) fn enter_changed_dyn_code(&mut self, address: u64) -> Result<()> {
        let contains = |watch: &&DynCodeWatch| address >= watch.base && address - watch.base < watch.size;
        let Some(watch) = self.dyn_code_watches.changed.values().find(contains).cloned() else {
            return Ok(());
        };
        self.dyn_code_watches.changed.shift_remove(&watch.base);
        self.are_stops_stale = true;
        self.snapshot_changed_dyn_code(watch, address)
    }

    /// Take a snapshot of a changed region where a block at `address` runs, and watch the region again.
    fn snapshot_changed_dyn_code(&mut self, mut watch: DynCodeWatch, address: u64) -> Result<()> {
        // The guest freed the region and allocated a different region at the address.
        let is_same = self.get_address_map(address).is_some_and(|map| {
            let map = map.borrow();
            (map.base, map.size) == (watch.base, watch.size)
        });
        let Some(run) = self.get_current_run().filter(|_| is_same) else { return Ok(()) };
        if watch.snapshots >= self.config.memory.dynamic_code_contents.limit as usize {
            return self.profiler.record_dynamic_code_limit(&mut run.borrow_mut(), watch.base);
        }
        let pos = TracePosition { pc: Some(address), ..self.get_trace_position() };
        let data = self.mem_read(watch.base, watch.size as usize)?;
        if self.profiler.record_dynamic_code_snapshot(&mut run.borrow_mut(), &pos, watch.base, &data)? {
            watch.snapshots += 1;
        }
        self.watch_dyn_code(watch);
        Ok(())
    }

    /// Record the API at `address` as the block before, because the engine does not run the code of an API.
    pub(crate) fn record_dyn_code_api_entry(&mut self, address: u64) {
        self.emu_eng.previous_address = address;
    }

    /// Stop the watch of the dynamic code regions of the run that ends.
    pub(crate) fn end_dyn_code_watches(&mut self) {
        for watch in std::mem::take(&mut self.dyn_code_watches.hooked).into_values() {
            self.emu_eng.unwatch_writes(watch.base, watch.base + (watch.size - 1));
        }
        self.dyn_code_watches.changed.clear();
        self.are_stops_stale = true;
    }

    /// Stop at the start of a new region, to fire the dynamic code hooks one time.
    pub fn set_dyn_code_hook(&mut self, address: u64, size: u64) {
        self.dyn_code_watches.entries.push((address, address.saturating_add(size.min(0x10))));
        self.are_stops_stale = true;
    }

    /// Get the address ranges whose first instruction fires the dynamic code hooks, with inclusive ends.
    pub(crate) fn get_dyn_code_entries(&self) -> &[(u64, u64)] {
        &self.dyn_code_watches.entries
    }

    /// Fire the dynamic code hooks if the instruction at `address` is the first one in the start of a new region.
    pub(crate) fn enter_new_dyn_code(&mut self, address: u64) -> Result<()> {
        let covers = |(begin, end): &(u64, u64)| *begin <= address && address <= *end;
        let count = self.dyn_code_watches.entries.iter().filter(|range| covers(range)).count();
        if count > 0 {
            self.dyn_code_watches.entries.retain(|range| !covers(range));
            self.are_stops_stale = true;
        }
        (0..count).try_for_each(|_| self.fire_dyn_code_hooks(address, 1))
    }

    /// Call the invalid memory hooks. A hook that returns `false` stops the hooks after it.
    pub(crate) fn hook_mem_invalid_dispatch(
        &mut self,
        kind: MemAccessKind,
        address: u64,
        size: u32,
        value: u64,
    ) -> Result<bool> {
        let mut is_handled = true;
        for id in self.get_hook_ids(|kind| matches!(kind, HookKind::InvalidMem(_))) {
            if let Some(hook) = self.get_enabled_hook(id)
                && let HookKind::InvalidMem(callback) = &hook.kind
            {
                is_handled = (callback.borrow_mut())(self, kind, address, size, value)?;
                if !is_handled {
                    break;
                }
            }
        }
        Ok(is_handled)
    }
}

/// Share a hook callback between the hook list and a dispatch that runs.
fn share<F>(callback: F) -> Rc<RefCell<F>> {
    Rc::new(RefCell::new(callback))
}
