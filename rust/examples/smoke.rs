use speakeasy::{
    config::SpeakeasyConfig,
    windows::{
        common::PeParser,
        winemu::{EmulatorOptions, WindowsEmulator},
    },
};
use std::rc::Rc;
fn main() {
    let path = std::env::args().nth(1).unwrap();
    let config = Rc::new(SpeakeasyConfig::model_validate(&serde_json::json!({"limits": {"instructions": 3000000, "per_run_time": 0}}).into()).unwrap());
    let mut pe = PeParser::new(Some(&path), None, "").unwrap();
    let driver = pe.is_driver().unwrap();
    let mut emu = WindowsEmulator::new(config, pe.arch, driver, EmulatorOptions::default()).unwrap();
    if !driver && !pe.is_exe().unwrap() {
        emu.load_container().unwrap();
    }
    let module = emu.load_module(&mut pe, Some(&path), None, None).unwrap();
    emu.run_module(&module, None).unwrap();
    println!("{}", emu.get_json_report().unwrap());
}
