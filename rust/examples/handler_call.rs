//! Call API handlers with the steps of a JSON file, and print the results. `tests/compare/handler_diff.py` compares them
//! with the results of the Python version.
use std::{collections::HashMap, rc::Rc};

use serde_json::{Value, json};
use speakeasy::{
    config::SpeakeasyConfig,
    errors::Result,
    memmgr::MapOptions,
    profiler::{GuestCallbackFrame, Run},
    shared::Shared,
    windows::{
        common::PeParser,
        guest_callbacks::{self, HandlerResult},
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
}

impl Session {
    fn new(scenario: &Value) -> Result<Self> {
        let config = scenario.get("config").cloned().unwrap_or_else(|| json!({}));
        let config = Rc::new(SpeakeasyConfig::model_validate(&config.into()).expect("valid config"));
        let path = scenario["sample"].as_str().expect("a sample path");
        let mut pe = PeParser::new(Some(path), None, "")?;
        let is_driver = pe.is_driver()?;
        let mut emu = WindowsEmulator::new(config, pe.arch, is_driver, EmulatorOptions::default())?;
        if !is_driver && !pe.is_exe()? {
            emu.load_container()?;
        }
        let module = emu.load_module(&mut pe, Some(path), None, None)?;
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
        Ok(Self { emu, names, blocks: Vec::new() })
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
            HandlerFunction::Coroutine(handler) => Ok(HandlerResult::Coroutine(handler)),
        };
        let result = result.and_then(|result| match result {
            HandlerResult::Return(value) => Ok(value),
            HandlerResult::Resume(_) => Ok(None),
            HandlerResult::Coroutine(handler) => {
                guest_callbacks::start_api_handler(emu, &frame, |co| handler(co, argv, ctx))
            }
        });
        emu.active_api_frame = previous;
        Ok((result?, args))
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
            "call" => {
                let argv: Vec<u64> = step[3]
                    .as_array()
                    .expect("arguments")
                    .iter()
                    .map(|value| self.get_value(value))
                    .collect();
                let (value, args) = match self.call(text(2), &argv) {
                    Ok(result) => result,
                    Err(error) => {
                        self.names.insert(text(1).to_owned(), 0);
                        let error = error.to_string();
                        return Ok(Some(json!({"call": text(2), "error": true, "exception": error})));
                    }
                };
                let mask = if self.emu.ptr_size == 4 { 0xFFFF_FFFF } else { u64::MAX };
                let value = value.map(|value| value & mask);
                self.names.insert(text(1).to_owned(), value.unwrap_or(0));
                let mut memory = serde_json::Map::new();
                for (name, address, size) in &self.blocks {
                    let data = self.emu.mem_read(*address, *size);
                    memory.insert(
                        name.clone(),
                        json!(data.map(|data| to_hex(&data)).unwrap_or("unmapped".to_owned())),
                    );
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

fn to_hex(data: &[u8]) -> String {
    data.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn main() {
    let path = std::env::args().nth(1).expect("the path of the scenarios");
    let scenarios: Vec<Value> =
        serde_json::from_slice(&std::fs::read(path).expect("a readable file")).expect("JSON");
    for scenario in &scenarios {
        let mut session = Session::new(scenario).expect("the emulator starts");
        let steps = scenario["steps"].as_array().expect("steps");
        let results: Vec<Value> =
            steps.iter().filter_map(|step| session.run_step(step).expect("the step runs")).collect();
        let events = session.emu.curr_run.as_ref().map(|run| json!(run.borrow().events));
        println!("{}", json!({"results": results, "events": events}));
    }
}
