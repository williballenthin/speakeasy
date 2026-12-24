//! Call API handlers with the steps of a scenario. `tests/compare/handler_diff.py` describes the format.
use std::{collections::HashMap, rc::Rc};

use serde_json::{Value, json};
use speakeasy::{
    config::SpeakeasyConfig,
    errors::Result,
    memmgr::{MapOptions, MemMap},
    pe::Pe,
    profiler::{GuestCallbackFrame, Run},
    shared::Shared,
    windows::{
        guest_callbacks::{self, HandlerFunctionCall, HandlerResult},
        loaders::ModuleType,
        objman::Object,
        winemu::{EmulatorOptions, WindowsEmulator},
    },
    winenv::{
        api::api::{ApiContext, HandlerArgs, HandlerFunction},
        arch,
    },
};

const REGISTERS: [(&str, arch::Register); 5] = [
    ("eax", arch::X86_REG_EAX),
    ("ebx", arch::X86_REG_EBX),
    ("ecx", arch::X86_REG_ECX),
    ("edx", arch::X86_REG_EDX),
    ("esp", arch::X86_REG_ESP),
];

struct Session {
    emu: Box<WindowsEmulator>,
    names: HashMap<String, u64>,
    blocks: Vec<(String, u64, usize)>,
    contents: HashMap<String, String>,
    map_count: usize,
    stack_pointer: u64,
}

impl Session {
    /// Start the emulator with the sample file at `path` and the configuration of the scenario.
    fn new(scenario: &Value, path: &str) -> Result<Self> {
        let config = scenario.get("config").cloned().unwrap_or_else(|| json!({}));
        let config = Rc::new(SpeakeasyConfig::from_json(config).expect("valid config"));
        let data = std::fs::read(path).expect("the sample exists");
        let pe = Pe::parse(&data)?;
        let (arch, module_type) = (pe.headers.get_arch(), pe.get_type());
        let is_driver = module_type == ModuleType::Driver;
        let mut emu = WindowsEmulator::new(config, arch, is_driver, EmulatorOptions::default())?;
        if module_type == ModuleType::Dll {
            emu.load_container()?;
        }
        let module = emu.load_module(pe, Some(path), data, None)?;
        if !is_driver {
            emu.prepare_main_process(&module, None)?;
            emu.curr_mod = Some(module.clone());
        }
        let mut names = HashMap::new();
        if is_driver {
            let driver = emu.create_driver_object(Some(module), None)?;
            names.insert("driver".to_owned(), Object::from(driver).address());
        }
        let run = Shared::new(Run::new());
        run.borrow_mut().thread = emu.curr_thread.clone();
        emu.curr_run = Some(run);
        let stack_pointer = emu.get_stack_ptr() - 0x100;
        emu.set_stack_ptr(stack_pointer);
        // Fill the rest of the shared page block, so that later allocations get the same addresses in both versions.
        emu.mem_map(0xFF0, MapOptions { tag: Some("test"), ..Default::default() })?;
        let map_count = emu.get_mem_maps().iter().filter(|map| !is_module(map)).count();
        Ok(Self { emu, names, blocks: Vec::new(), contents: HashMap::new(), map_count, stack_pointer })
    }

    fn get_value(&mut self, value: &Value) -> u64 {
        if let Some(number) = value.as_u64() {
            return number;
        }
        if let Some(number) = value.as_i64() {
            return number as u64 & if self.emu.ptr_size == 4 { 0xFFFF_FFFF } else { u64::MAX };
        }
        let text = value.as_str().expect("a number or a name");
        if let Some(pointer) = text.strip_prefix('*') {
            let address = self.get_value(&json!(pointer));
            return self.emu.read_ptr(address).expect("a pointer in guest memory");
        }
        let (name, offset) = text.split_once('+').unwrap_or((text, "0"));
        self.names[name].wrapping_add(offset.parse::<u64>().expect("an offset"))
    }

    fn call(&mut self, name: &str, argv: &[u64]) -> Result<(Option<u64>, HandlerArgs)> {
        let (dll, function) = name.split_once('!').expect("dll!function");
        let emu = &mut *self.emu;
        let hook = emu.get_api_handler(dll, function).unwrap_or_else(|| panic!("no handler for {name}"));
        let (mut argv, argc) = (argv.to_vec(), hook.argc);
        if argc == arch::VAR_ARGS {
            let sp = emu.stack_base;
            emu.set_func_args(sp, 0, &argv, hook.conv, true)?;
            argv.clear();
        }
        let args = match emu.get_handler_signature(dll, function, argc) {
            Some(signature) => {
                let rendered = emu.render_signature_args(signature, &argv);
                HandlerArgs::from_signature(signature, emu.ptr_size, &rendered, &argv)?
            }
            None => HandlerArgs::from_slots(&argv),
        };
        let ctx = ApiContext::new(&format!("{dll}.{function}"), args.clone());
        let frame = Shared::new(GuestCallbackFrame::new(emu.get_stack_ptr(), 0, None));
        let previous = emu.active_api_frame.replace(frame.clone());
        let result = match hook.function {
            HandlerFunction::Direct(handler) => handler(emu, &argv, &ctx),
            HandlerFunction::Coroutine(handler) => {
                Ok(HandlerResult::Call(HandlerFunctionCall::new(handler, &argv, &ctx)))
            }
        };
        let result = result.and_then(|result| match result {
            HandlerResult::Return(value) => Ok(value),
            HandlerResult::Resume(_) => Ok(None),
            HandlerResult::Call(call) => guest_callbacks::start_api_handler(emu, &frame, |co| call.start(co)),
        });
        emu.active_api_frame = previous;
        Ok((result?, args))
    }

    fn set_return_value(&mut self, value: u64) {
        let register = if self.emu.is_x64() { arch::AMD64_REG_RAX } else { arch::X86_REG_EAX };
        self.emu.reg_write(register, value);
    }

    fn run_step(&mut self, step: &Value) -> Result<Option<Value>> {
        let text = |index: usize| step[index].as_str().expect("a string");
        match text(0) {
            "alloc" => {
                let data: Vec<u8> = (0..text(2).len())
                    .step_by(2)
                    .map(|at| u8::from_str_radix(&text(2)[at..at + 2], 16).expect("hex data"))
                    .collect();
                let address = self.emu.mem_map(
                    data.len() as u64,
                    MapOptions { base: Some(0x2000_0000), tag: Some("test"), ..Default::default() },
                )?;
                self.emu.mem_write(address, &data)?;
                self.names.insert(text(1).to_owned(), address);
                self.contents.insert(text(1).to_owned(), text(2).to_owned());
                self.blocks.push((text(1).to_owned(), address, data.len()));
                Ok(None)
            }
            "write_ptr" => {
                let (address, value) = (self.get_value(&step[1]), self.get_value(&step[2]));
                self.emu.write_ptr(address, value)?;
                Ok(None)
            }
            "write_reg" => {
                let register = REGISTERS.iter().find(|(name, _)| *name == text(1)).expect("a register").1;
                let value = self.get_value(&step[2]);
                self.emu.reg_write(register, value);
                Ok(None)
            }
            "read_regs" => Ok(Some(json!(REGISTERS.map(|(_, register)| self.emu.reg_read(register))))),
            "read" => {
                let address = self.get_value(&step[1]);
                let data = self.emu.mem_read(address, step[2].as_u64().expect("a size") as usize);
                Ok(Some(json!(data.map(|data| to_hex(&data)).unwrap_or("unmapped".to_owned()))))
            }
            "guest_call" => {
                let args = self.emu.get_func_argv(arch::CALL_CONV_STDCALL, 6)?;
                Ok(Some(json!({"function": self.emu.get_pc(), "args": args})))
            }
            "resume" => {
                let value = self.get_value(&step[1]);
                let run = self.emu.get_running_run()?;
                let error = run.borrow_mut().error.take();
                if let Some(error) = error {
                    let frames = std::mem::take(&mut run.borrow_mut().guest_callbacks);
                    guest_callbacks::abandon(&mut self.emu, frames);
                    return Ok(Some(json!({"fault": error})));
                }
                let frame = run.borrow().guest_callbacks.last().cloned();
                let Some(frame) = frame.filter(|frame| frame.borrow().handler.is_some()) else {
                    return Ok(Some(json!("no coroutine handler waits")));
                };
                self.set_return_value(value);
                guest_callbacks::resume(&mut self.emu, &frame)?;
                let result = frame.borrow().result;
                let mask = if self.emu.is_x64() { u64::MAX } else { 0xFFFF_FFFF };
                let is_waiting = run.borrow().guest_callbacks.contains(&frame);
                Ok(Some(json!({
                    "resume": value, "return": result.map(|value| value & mask), "is_waiting": is_waiting,
                })))
            }
            "abandon" => {
                let frames = std::mem::take(&mut self.emu.get_running_run()?.borrow_mut().guest_callbacks);
                guest_callbacks::abandon(&mut self.emu, frames);
                self.emu.set_stack_ptr(self.stack_pointer);
                Ok(None)
            }
            "maps" => {
                let maps = self.emu.get_mem_maps().iter().filter(|map| !is_module(map)).skip(self.map_count);
                let maps: Vec<Value> = maps
                    .map(|map| {
                        let map = map.borrow();
                        json!([map.base, map.size, map.get_tag(), map.free])
                    })
                    .collect();
                Ok(Some(json!(maps)))
            }
            "call" => {
                let mask = if self.emu.ptr_size == 4 { 0xFFFF_FFFF } else { u64::MAX };
                let argv: Vec<u64> = step[3]
                    .as_array()
                    .expect("arguments")
                    .iter()
                    .map(|value| self.get_value(value) & mask)
                    .collect();
                let (value, args) = match self.call(text(2), &argv) {
                    Ok(result) => result,
                    Err(error) => {
                        self.names.insert(text(1).to_owned(), 0);
                        let error = error.to_string();
                        return Ok(Some(json!({"call": text(2), "error": true, "exception": error})));
                    }
                };
                let value = value.map(|value| value & mask);
                if let Some(value) = value {
                    self.set_return_value(value);
                }
                self.names.insert(text(1).to_owned(), value.unwrap_or(0));
                let mut memory = serde_json::Map::new();
                for (name, address, size) in &self.blocks {
                    let data = self.emu.mem_read(*address, *size);
                    let data = data.map(|data| to_hex(&data)).unwrap_or("unmapped".to_owned());
                    if self.contents.get(name) != Some(&data) {
                        self.contents.insert(name.clone(), data.clone());
                        memory.insert(name.clone(), json!(data));
                    }
                }
                let last_error = if self.emu.is_kernel_mode { 0 } else { self.emu.get_last_error()? };
                Ok(Some(json!({
                    "call": text(2), "return": value, "args": args.get_report_args(), "last_error": last_error, "memory": memory,
                })))
            }
            kind => panic!("unknown step {kind}"),
        }
    }
}

fn is_module(map: &Shared<MemMap>) -> bool {
    map.borrow().get_tag().starts_with("emu.module.")
}

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Get the results of the steps that have one, each with the index of its step, and the events of the run.
pub fn run_scenario(scenario: &Value, path: &str) -> (Vec<(usize, Value)>, Value) {
    let mut session = Session::new(scenario, path).expect("the emulator starts");
    let steps = scenario["steps"].as_array().expect("steps").iter().enumerate();
    let results = steps
        .filter_map(|(index, step)| Some((index, session.run_step(step).expect("the step runs")?)))
        .collect();
    let events = session.emu.curr_run.as_ref().map(|run| json!(run.borrow().events));
    (results, json!(events))
}
