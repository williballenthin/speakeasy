//! The API handlers of hal.dll, the hardware abstraction layer.
use speakeasy_macros::api_handler;

use crate::{
    errors::Result,
    windows::winemu::WindowsEmulator,
    winenv::{
        api::{
            api::{self, ApiContext},
            kernelmode::ntoskrnl::get_current_irql,
            state::{ModuleState, get_state},
        },
        arch,
        defs::windows::windows as windefs,
    },
};

struct HalState {
    perf_counter: u64,
}

impl ModuleState for HalState {
    fn new(_emu: &WindowsEmulator) -> Self {
        Self { perf_counter: 0x5F_D27D_571F }
    }
}

pub struct Hal;

#[api_handler("hal")]
impl Hal {
    // KIRQL KeGetCurrentIrql();
    #[apihook("KeGetCurrentIrql", argc = 0)]
    fn KeGetCurrentIrql(emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<u32> {
        get_current_irql(emu)
    }

    // LARGE_INTEGER KeQueryPerformanceCounter(PLARGE_INTEGER PerformanceFrequency);
    /// The counter runs at 10 MHz and advances by one millisecond on each call.
    #[apihook("KeQueryPerformanceCounter", argc = 1)]
    fn KeQueryPerformanceCounter(emu: &mut WindowsEmulator, argv: &[u64], _ctx: &ApiContext) -> Result<u64> {
        let PerformanceFrequency = argv[0];
        if PerformanceFrequency != 0 {
            api::write_qword(emu, PerformanceFrequency, windefs::PERF_FREQUENCY.into())?;
        }
        let state = get_state::<HalState>(emu);
        state.perf_counter += u64::from(windefs::PERF_FREQUENCY) / 1000;
        let perf_counter = state.perf_counter;
        if emu.ptr_size == 4 {
            emu.reg_write(arch::X86_REG_EDX, perf_counter >> 32);
            return Ok(perf_counter & 0xFFFF_FFFF);
        }
        Ok(perf_counter)
    }

    // VOID ExAcquireFastMutex(PFAST_MUTEX FastMutex);
    #[apihook("ExAcquireFastMutex", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ExAcquireFastMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }

    // VOID ExReleaseFastMutex(PFAST_MUTEX FastMutex);
    #[apihook("ExReleaseFastMutex", argc = 1, conv = arch::CALL_CONV_FASTCALL)]
    fn ExReleaseFastMutex(_emu: &mut WindowsEmulator, _argv: &[u64], _ctx: &ApiContext) -> Result<()> {
        Ok(())
    }
}
