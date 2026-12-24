//! Architecture constants: register identifiers, calling conventions and register names.
pub type Register = u32;

pub const ARCH_X86: u32 = 32;
pub const ARCH_AMD64: u32 = 64;
pub const PAGE_SIZE: u64 = 0x1000;
pub const BITS_32: u32 = 32;
pub const BITS_64: u32 = 64;

pub const LSTAR: u32 = 0xC0000082;

/// The number of bytes to read to disassemble one instruction. It is larger than the longest instruction.
pub const DISASM_SIZE: usize = 0x20;

pub const X86_REG_EAX: Register = 1003;
pub const X86_REG_EBP: Register = 1004;
pub const X86_REG_EBX: Register = 1005;
pub const X86_REG_ECX: Register = 1006;
pub const X86_REG_EDI: Register = 1007;
pub const X86_REG_EDX: Register = 1008;
pub const X86_REG_EFLAGS: Register = 1009;
pub const X86_REG_EIP: Register = 1010;
pub const X86_REG_EIZ: Register = 1011;
pub const X86_REG_ESI: Register = 1012;
pub const X86_REG_ESP: Register = 1013;

// Segment registers
pub const X86_REG_FS: Register = 1014;
pub const X86_REG_GS: Register = 1015;
pub const X86_REG_ES: Register = 1016;
pub const X86_REG_SS: Register = 1017;
pub const X86_REG_CS: Register = 1018;
pub const X86_REG_DS: Register = 1019;

pub const X86_REG_MSR: Register = 1020;

// AMD64
pub const AMD64_REG_RAX: Register = 1021;
pub const AMD64_REG_RBP: Register = 1022;
pub const AMD64_REG_RBX: Register = 1023;
pub const AMD64_REG_RCX: Register = 1024;
pub const AMD64_REG_RDI: Register = 1025;
pub const AMD64_REG_RDX: Register = 1026;
pub const AMD64_REG_RIP: Register = 1027;
pub const AMD64_REG_RIZ: Register = 1028;
pub const AMD64_REG_RSI: Register = 1029;
pub const AMD64_REG_RSP: Register = 1030;
pub const AMD64_REG_SIL: Register = 1031;
pub const AMD64_REG_DIL: Register = 1032;
pub const AMD64_REG_BPL: Register = 1033;
pub const AMD64_REG_SPL: Register = 1034;
pub const AMD64_REG_R8: Register = 1035;
pub const AMD64_REG_R9: Register = 1036;
pub const AMD64_REG_R10: Register = 1037;
pub const AMD64_REG_R11: Register = 1038;
pub const AMD64_REG_R12: Register = 1039;
pub const AMD64_REG_R13: Register = 1040;
pub const AMD64_REG_R14: Register = 1041;
pub const AMD64_REG_R15: Register = 1042;

// Control Registers
pub const X86_REG_CR0: Register = 1043;
pub const X86_REG_CR1: Register = 1044;
pub const X86_REG_CR2: Register = 1045;
pub const X86_REG_CR3: Register = 1046;
pub const X86_REG_CR4: Register = 1047;
pub const X86_REG_CR5: Register = 1048;
pub const X86_REG_CR6: Register = 1049;
pub const X86_REG_CR7: Register = 1050;
pub const X86_REG_CR8: Register = 1051;

// Debug registers
pub const X86_REG_DR0: Register = 1052;
pub const X86_REG_DR1: Register = 1053;
pub const X86_REG_DR2: Register = 1054;
pub const X86_REG_DR3: Register = 1055;
pub const X86_REG_DR4: Register = 1056;
pub const X86_REG_DR5: Register = 1057;
pub const X86_REG_DR6: Register = 1058;
pub const X86_REG_DR7: Register = 1059;
pub const X86_REG_DR8: Register = 1060;

pub const X86_REG_IDTR: Register = 1061;
pub const X86_REG_GDTR: Register = 1062;

pub const X86_REG_XMM0: Register = 1063;
pub const X86_REG_XMM1: Register = 1064;
pub const X86_REG_XMM2: Register = 1065;
pub const X86_REG_XMM3: Register = 1066;
pub const X86_REG_XMM4: Register = 1067;

pub const X86_REG_FPSW: Register = 1068;
pub const X86_REG_FPTAG: Register = 1069;
pub const X86_REG_FP0: Register = 1070;
pub const X86_REG_FPCW: Register = 1078;
pub const X86_REG_MXCSR: Register = 1079;

// Calling conventions
pub const CALL_CONV_CDECL: u32 = 0;
pub const CALL_CONV_STDCALL: u32 = 1;
pub const CALL_CONV_FASTCALL: u32 = 2;
pub const CALL_CONV_FLOAT: u32 = 3;
/// The argument count of a variadic function.
pub const VAR_ARGS: usize = usize::MAX;

/// Register names to register identifiers.
pub fn lookup_register(name: &str) -> Option<Register> {
    Some(match name.to_ascii_lowercase().as_str() {
        "eax" => X86_REG_EAX,
        "ebx" => X86_REG_EBX,
        "ecx" => X86_REG_ECX,
        "edx" => X86_REG_EDX,
        "edi" => X86_REG_EDI,
        "esi" => X86_REG_ESI,
        "ebp" => X86_REG_EBP,
        "esp" => X86_REG_ESP,
        "eip" => X86_REG_EIP,
        "eflags" => X86_REG_EFLAGS,
        "rax" => AMD64_REG_RAX,
        "rbx" => AMD64_REG_RBX,
        "rcx" => AMD64_REG_RCX,
        "rdx" => AMD64_REG_RDX,
        "rdi" => AMD64_REG_RDI,
        "rsi" => AMD64_REG_RSI,
        "rsp" => AMD64_REG_RSP,
        "rbp" => AMD64_REG_RBP,
        "r8" => AMD64_REG_R8,
        "r9" => AMD64_REG_R9,
        "r10" => AMD64_REG_R10,
        "r11" => AMD64_REG_R11,
        "r12" => AMD64_REG_R12,
        "r13" => AMD64_REG_R13,
        "r14" => AMD64_REG_R14,
        "r15" => AMD64_REG_R15,
        "rip" => AMD64_REG_RIP,
        _ => return None,
    })
}
