//! Thread contexts of both architectures, and the sections of a CONTEXT that ContextFlags selects.
//!
//! GetThreadContext and SetThreadContext copy only the sections that the caller asks for. The engine has no debug
//! registers, so the emulator keeps them on the thread.
use indexmap::IndexMap;

use crate::{
    emu_struct::EmuStruct,
    windows::{objman::Thread, winemu::WindowsEmulator},
    winenv::{
        arch::{self, Register},
        defs::windows::windows::{CONTEXT, CONTEXT64},
    },
};

pub const CONTEXT_AMD64: u32 = 0x100000;
pub const CONTEXT_I386: u32 = 0x10000;
pub const CONTEXT_CONTROL: u32 = 0x1;
pub const CONTEXT_INTEGER: u32 = 0x2;
pub const CONTEXT_SEGMENTS: u32 = 0x4;
pub const CONTEXT_FLOATING_POINT: u32 = 0x8;
pub const CONTEXT_DEBUG_REGISTERS: u32 = 0x10;
/// x86 only.
pub const CONTEXT_EXTENDED_REGISTERS: u32 = 0x20;

// CONTEXT_FULL and CONTEXT_ALL of winnt.h, which differ by architecture
pub const CONTEXT_FULL_AMD64: u32 =
    CONTEXT_AMD64 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT;
pub const CONTEXT_ALL_AMD64: u32 = CONTEXT_FULL_AMD64 | CONTEXT_SEGMENTS | CONTEXT_DEBUG_REGISTERS;
pub const CONTEXT_FULL_I386: u32 = CONTEXT_I386 | CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_SEGMENTS;
pub const CONTEXT_ALL_I386: u32 =
    CONTEXT_FULL_I386 | CONTEXT_FLOATING_POINT | CONTEXT_DEBUG_REGISTERS | CONTEXT_EXTENDED_REGISTERS;

/// The debug registers of a thread.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DebugRegisters {
    /// Dr0 to Dr3.
    pub dr: [u64; 4],
    pub dr6: u64,
    pub dr7: u64,
}

/// A CONTEXT field, with the CPU register that it maps to.
struct Field<T> {
    name: &'static str,
    register: Register,
    get: fn(&T) -> u64,
    set: fn(&mut T, u64),
}

macro_rules! fields {
    ($type:ty: $($field:ident = $register:ident),* $(,)?) => {
        &[$(Field::<$type> {
            name: stringify!($field),
            register: arch::$register,
            get: |context| context.$field as u64,
            set: |context, value| context.$field = value as _,
        }),*]
    };
}

const CPU_REGISTERS_I386: &[Field<CONTEXT>] = fields![CONTEXT:
    Edi = X86_REG_EDI,
    Esi = X86_REG_ESI,
    Eax = X86_REG_EAX,
    Ebp = X86_REG_EBP,
    Edx = X86_REG_EDX,
    Ecx = X86_REG_ECX,
    Ebx = X86_REG_EBX,
    Esp = X86_REG_ESP,
    Eip = X86_REG_EIP,
    EFlags = X86_REG_EFLAGS,
    SegCs = X86_REG_CS,
    SegSs = X86_REG_SS,
    SegDs = X86_REG_DS,
    SegFs = X86_REG_FS,
    SegGs = X86_REG_GS,
    SegEs = X86_REG_ES,
];
const CPU_REGISTERS_AMD64: &[Field<CONTEXT64>] = fields![CONTEXT64:
    Rax = AMD64_REG_RAX,
    Rbx = AMD64_REG_RBX,
    Rcx = AMD64_REG_RCX,
    Rdx = AMD64_REG_RDX,
    Rsi = AMD64_REG_RSI,
    Rdi = AMD64_REG_RDI,
    Rbp = AMD64_REG_RBP,
    Rsp = AMD64_REG_RSP,
    Rip = AMD64_REG_RIP,
    R8 = AMD64_REG_R8,
    R9 = AMD64_REG_R9,
    R10 = AMD64_REG_R10,
    R11 = AMD64_REG_R11,
    R12 = AMD64_REG_R12,
    R13 = AMD64_REG_R13,
    R14 = AMD64_REG_R14,
    R15 = AMD64_REG_R15,
    EFlags = X86_REG_EFLAGS,
    SegCs = X86_REG_CS,
    SegSs = X86_REG_SS,
    SegDs = X86_REG_DS,
    SegFs = X86_REG_FS,
    SegGs = X86_REG_GS,
    SegEs = X86_REG_ES,
];

/// The CONTEXT of one of the architectures.
#[derive(Clone, Debug)]
pub enum Context {
    I386(Box<CONTEXT>),
    Amd64(Box<CONTEXT64>),
}

/// Run the same code on the CONTEXT of both architectures.
macro_rules! with_context {
    ($self:expr, $context:ident => $body:expr) => {
        match $self {
            Context::I386($context) => $body,
            Context::Amd64($context) => $body,
        }
    };
}

macro_rules! copy_fields {
    ($source:ident -> $target:ident: $($field:ident)*) => {
        $($target.$field = $source.$field.clone();)*
    };
}

/// Get whether `flags` select a section.
pub fn has(flags: u32, section: u32) -> bool {
    flags & (CONTEXT_AMD64 | CONTEXT_I386) != 0 && flags & section != 0
}

impl Context {
    pub fn new(is_amd64: bool) -> Self {
        if is_amd64 {
            Self::Amd64(Box::new(CONTEXT64::new(8)))
        } else {
            Self::I386(Box::new(CONTEXT::new(4)))
        }
    }

    pub fn is_amd64(&self) -> bool {
        matches!(self, Self::Amd64(_))
    }

    pub fn sizeof(&self) -> usize {
        with_context!(self, context => context.sizeof())
    }

    pub fn get_bytes(&self) -> Vec<u8> {
        with_context!(self, context => context.get_bytes())
    }

    pub fn cast(&mut self, data: &[u8]) {
        with_context!(self, context => context.cast(data))
    }

    pub fn flags(&self) -> u32 {
        with_context!(self, context => context.ContextFlags)
    }

    pub fn set_flags(&mut self, flags: u32) {
        with_context!(self, context => context.ContextFlags = flags)
    }

    pub fn eflags(&self) -> u32 {
        with_context!(self, context => context.EFlags)
    }

    pub fn set_eflags(&mut self, flags: u32) {
        with_context!(self, context => context.EFlags = flags)
    }

    pub fn instruction_pointer(&self) -> u64 {
        match self {
            Self::I386(context) => context.Eip as u64,
            Self::Amd64(context) => context.Rip,
        }
    }

    pub fn stack_pointer(&self) -> u64 {
        match self {
            Self::I386(context) => context.Esp as u64,
            Self::Amd64(context) => context.Rsp,
        }
    }

    /// Set the start address and the parameter of a thread that has not run, where `RtlUserThreadStart` gets them.
    ///
    /// The instruction pointer is 0 in place of the address of `RtlUserThreadStart`.
    pub fn set_thread_start(&mut self, address: u64, parameter: u64) {
        match self {
            Self::I386(context) => {
                (context.Eip, context.Eax, context.Ebx) = (0, address as u32, parameter as u32)
            }
            Self::Amd64(context) => (context.Rip, context.Rcx, context.Rdx) = (0, address, parameter),
        }
    }

    /// Get the address where a thread that has not run starts: the instruction pointer if the guest set it, else the start
    /// address of the thread.
    pub fn start_address(&self) -> u64 {
        match self {
            Self::I386(context) if context.Eip != 0 => context.Eip.into(),
            Self::I386(context) => context.Eax.into(),
            Self::Amd64(context) if context.Rip != 0 => context.Rip,
            Self::Amd64(context) => context.Rcx,
        }
    }

    /// Get the parameter of a thread that has not run.
    pub fn start_parameter(&self) -> u64 {
        match self {
            Self::I386(context) => context.Ebx.into(),
            Self::Amd64(context) => context.Rdx,
        }
    }

    /// Get the registers that a thread that has not run starts with. The map is empty if the guest did not set the
    /// instruction pointer, because then `RtlUserThreadStart` sets the registers.
    ///
    /// The map has no stack pointer, because the runs of all threads use one stack.
    pub fn start_registers(&self) -> IndexMap<Register, u64> {
        fn read<T>(fields: &[Field<T>], context: &T) -> IndexMap<Register, u64> {
            let general = fields.iter().take_while(|field| field.name != "EFlags");
            let general = general.filter(|field| !["Esp", "Eip", "Rsp", "Rip"].contains(&field.name));
            general.map(|field| (field.register, (field.get)(context))).collect()
        }
        match self {
            _ if self.instruction_pointer() == 0 => IndexMap::new(),
            Self::I386(context) => read(CPU_REGISTERS_I386, context),
            Self::Amd64(context) => read(CPU_REGISTERS_AMD64, context),
        }
    }

    /// Get the value of the return register.
    pub fn return_value(&self) -> u64 {
        match self {
            Self::I386(context) => context.Eax as u64,
            Self::Amd64(context) => context.Rax,
        }
    }

    pub fn set_return_value(&mut self, value: u64) {
        match self {
            Self::I386(context) => context.Eax = value as u32,
            Self::Amd64(context) => context.Rax = value,
        }
    }

    pub fn set_control(&mut self, ip: u64, sp: u64) {
        match self {
            Self::I386(context) => (context.Eip, context.Esp) = (ip as u32, sp as u32),
            Self::Amd64(context) => (context.Rip, context.Rsp) = (ip, sp),
        }
    }

    /// Get a field that maps to a CPU register, for example `Eax`.
    pub fn get(&self, name: &str) -> Option<u64> {
        match self {
            Self::I386(context) => {
                CPU_REGISTERS_I386.iter().find(|field| field.name == name).map(|field| (field.get)(context))
            }
            Self::Amd64(context) => {
                CPU_REGISTERS_AMD64.iter().find(|field| field.name == name).map(|field| (field.get)(context))
            }
        }
    }

    /// Get the general purpose registers, with the names of the register state of the emulator.
    pub fn register_state(&self) -> IndexMap<String, u64> {
        let names: &[&str] = if self.is_amd64() {
            &[
                "Rsp", "Rbp", "Rip", "Rsi", "Rdi", "Rax", "Rbx", "Rcx", "Rdx", "R8", "R9", "R10", "R11",
                "R12", "R13", "R14", "R15",
            ]
        } else {
            &["Esp", "Ebp", "Eip", "Esi", "Edi", "Eax", "Ebx", "Ecx", "Edx"]
        };
        names.iter().map(|name| (name.to_lowercase(), self.get(name).unwrap_or_default())).collect()
    }

    pub fn debug_registers(&self) -> DebugRegisters {
        with_context!(self, context => DebugRegisters {
            #[allow(clippy::useless_conversion)]
            dr: [context.Dr0.into(), context.Dr1.into(), context.Dr2.into(), context.Dr3.into()],
            #[allow(clippy::useless_conversion)]
            dr6: context.Dr6.into(),
            #[allow(clippy::useless_conversion)]
            dr7: context.Dr7.into(),
        })
    }

    pub fn set_debug_registers(&mut self, registers: &DebugRegisters) {
        with_context!(self, context => {
            context.Dr0 = registers.dr[0] as _;
            context.Dr1 = registers.dr[1] as _;
            context.Dr2 = registers.dr[2] as _;
            context.Dr3 = registers.dr[3] as _;
            context.Dr6 = registers.dr6 as _;
            context.Dr7 = registers.dr7 as _;
        })
    }

    /// Copy the CPU registers to the context.
    pub fn read_registers(&mut self, emu: &mut WindowsEmulator) {
        match self {
            Self::I386(context) => {
                CPU_REGISTERS_I386
                    .iter()
                    .for_each(|field| (field.set)(context, emu.reg_read(field.register)));
            }
            Self::Amd64(context) => {
                CPU_REGISTERS_AMD64
                    .iter()
                    .for_each(|field| (field.set)(context, emu.reg_read(field.register)));
            }
        }
    }

    /// Copy the context to the CPU registers.
    pub fn write_registers(&self, emu: &mut WindowsEmulator) {
        match self {
            Self::I386(context) => {
                CPU_REGISTERS_I386
                    .iter()
                    .for_each(|field| emu.reg_write(field.register, (field.get)(context)));
            }
            Self::Amd64(context) => {
                CPU_REGISTERS_AMD64
                    .iter()
                    .for_each(|field| emu.reg_write(field.register, (field.get)(context)));
            }
        }
    }
}

/// Copy the sections of a CONTEXT that `flags` select from `source` to `target`.
pub fn copy_sections(source: &Context, target: &mut Context, flags: u32) {
    match (source, target) {
        (Context::Amd64(source), Context::Amd64(target)) => {
            if has(flags, CONTEXT_CONTROL) {
                copy_fields!(source -> target: SegCs SegSs EFlags Rsp Rip);
            }
            if has(flags, CONTEXT_INTEGER) {
                copy_fields!(source -> target: Rax Rcx Rdx Rbx Rbp Rsi Rdi R8 R9 R10 R11 R12 R13 R14 R15);
            }
            if has(flags, CONTEXT_SEGMENTS) {
                copy_fields!(source -> target: SegDs SegEs SegFs SegGs);
            }
            if has(flags, CONTEXT_FLOATING_POINT) {
                copy_fields!(source -> target: MxCsr Xmm0 Xmm1 Xmm2 Xmm3 Xmm4 Xmm5 Xmm6 Xmm7);
                copy_fields!(source -> target: Xmm8 Xmm9 Xmm10 Xmm11 Xmm12 Xmm13 Xmm14 Xmm15);
            }
            if has(flags, CONTEXT_DEBUG_REGISTERS) {
                copy_fields!(source -> target: Dr0 Dr1 Dr2 Dr3 Dr6 Dr7);
            }
        }
        (Context::I386(source), Context::I386(target)) => {
            if has(flags, CONTEXT_CONTROL) {
                copy_fields!(source -> target: Ebp Eip SegCs EFlags Esp SegSs);
            }
            if has(flags, CONTEXT_INTEGER) {
                copy_fields!(source -> target: Edi Esi Ebx Edx Ecx Eax);
            }
            if has(flags, CONTEXT_SEGMENTS) {
                copy_fields!(source -> target: SegGs SegFs SegEs SegDs);
            }
            if has(flags, CONTEXT_DEBUG_REGISTERS) {
                copy_fields!(source -> target: Dr0 Dr1 Dr2 Dr3 Dr6 Dr7);
            }
        }
        _ => log::error!("cannot copy a context to a context of the other architecture"),
    }
}

pub fn get_debug_registers(thread: &Thread, context: &mut Context) {
    context.set_debug_registers(&thread.debug_registers);
}

pub fn set_debug_registers(thread: &mut Thread, context: &Context) {
    thread.debug_registers = context.debug_registers();
}
