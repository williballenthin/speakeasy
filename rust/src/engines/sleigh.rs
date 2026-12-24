//! The CPU and the lifter for x86, from the compiled SLEIGH specifications in the binary.
//!
//! icicle builds a VM from a directory of Ghidra processor specifications (`icicle_vm::build_with_path`). The build
//! script compiles the specifications, see `sleigh_compiler`, and this module sets up the CPU the way
//! `build_with_path` does for x86.
use anyhow::{Result, anyhow};
use icicle_cpu::{
    Arch, Cpu, ValueSource,
    arch::{CallCov, DataEncoding},
    exec::helpers::{self, PcodeOpHelper},
    lifter,
};

use super::sleigh_data::{Encoded, Language};

/// Get the compiled specification of 32-bit or 64-bit x86, in the format of `sleigh_data`.
pub fn get_language_data(is_64bit: bool) -> &'static [u8] {
    if is_64bit {
        include_bytes!(concat!(env!("OUT_DIR"), "/x86-64.sleigh"))
    } else {
        include_bytes!(concat!(env!("OUT_DIR"), "/x86.sleigh"))
    }
}

/// Build the CPU and the lifter of x86 or x64, like `icicle_vm::build_with_path` with Ghidra's `x86` processor.
pub fn build(is_64bit: bool) -> Result<(Box<Cpu>, lifter::BlockLifter)> {
    let triple = if is_64bit { "x86_64-none" } else { "i686-none" };
    let triple: target_lexicon::Triple = triple.parse().map_err(|e| anyhow!("{e}"))?;
    let Language { mut sleigh, context, program_counter, stack_pointer } =
        Language::decode(&mut get_language_data(is_64bit));
    let register = |name: &str| sleigh.get_varnode(name).ok_or_else(|| anyhow!("no register {name}"));
    let reg_pc = register(&program_counter)?;
    let reg_sp = register(&stack_pointer)?;
    let temporaries = ["xmmTmp1", "xmmTmp2"]
        .iter()
        .map(|name| Ok(register(name)?.id))
        .collect::<Result<Vec<_>>>()?;
    let reg_next_pc = sleigh
        .add_custom_reg("NEXT_PC", 8)
        .ok_or_else(|| anyhow!("add NEXT_PC"))?;

    // the VM, like icicle's `build_with_path` and `build_vm`.
    let arch = Arch {
        triple: triple.clone(),
        encoding: DataEncoding::from_triple_with_fallback(&triple),
        reg_pc,
        reg_next_pc,
        reg_sp,
        reg_isa_mode: None,
        isa_mode_context: vec![context],
        reg_init: vec![],
        temporaries,
        call_cov: CallCov::default(),
        on_boot,
        sleigh,
    };
    let mut cpu = Cpu::new_boxed(arch);
    // `optimize` has the passes for the p-code.
    let settings = lifter::Settings { optimize: false, optimize_block: false, ..lifter::Settings::default() };
    let mut block_lifter = lifter::BlockLifter::new(settings, lifter::InstructionLifter::new());

    lifter::get_injectors(&mut cpu, &mut block_lifter.op_injectors);
    register_helpers(&mut cpu, helpers::HELPERS);
    register_helpers(&mut cpu, helpers::x86::HELPERS);
    super::x86::install(&mut cpu);

    // instructions that read the instruction pointer see the address of the next instruction.
    let tmp_pc =
        cpu.arch.sleigh.add_custom_reg("tmp_pc", reg_pc.size).ok_or_else(|| anyhow!("add tmp_pc"))?;
    cpu.arch.temporaries.push(tmp_pc.id);
    block_lifter.patchers.push(lifter::read_pc_patcher(reg_pc, tmp_pc, false));

    Ok((cpu, block_lifter))
}

fn on_boot(cpu: &mut Cpu, entry: u64) {
    cpu.reset();
    cpu.regs.write_trunc(cpu.arch.reg_pc, entry);
}

fn register_helpers(cpu: &mut Cpu, helpers: &[(&str, PcodeOpHelper)]) {
    for &(name, helper) in helpers {
        if let Some(id) = cpu.arch.sleigh.get_userop(name) {
            cpu.set_helper(id, helper);
        }
    }
}
