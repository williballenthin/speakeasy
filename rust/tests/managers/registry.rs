use serde_json::{Value, json};
use speakeasy::errors::Result;
use speakeasy::shared::Shared;
use speakeasy::windows::regman::{RegData, RegKey, RegistryManager, get_program_files_values};
use speakeasy::windows::winemu::WindowsEmulator;

use crate::{Args, parse_hex};

pub fn set_up(emu: &mut WindowsEmulator, is_x64: bool) {
    let values = get_program_files_values(&emu.config.process.env, is_x64);
    emu.regman.add_default_values("HKLM\\SOFTWARE\\Acme\\Env", values).unwrap();
}

fn describe(key: &Shared<RegKey>) -> Value {
    let describe_value = |value: &Shared<_>| {
        let value: std::cell::Ref<speakeasy::windows::regman::RegValue> = value.borrow();
        let data = match &value.data {
            RegData::None => None,
            RegData::Str(text) => Some(text.clone()),
            RegData::Int(number) => Some(number.to_string()),
            RegData::Bytes(data) => Some(data.iter().map(|byte| char::from(*byte)).collect()),
        };
        json!([value.name, value.r#type, value.get_bytes(1), value.get_bytes(2), data])
    };
    let key = key.borrow();
    let values: Vec<_> = key.values.iter().map(describe_value).collect();
    json!([key.path, values])
}

pub fn run(emu: &mut WindowsEmulator, op: &str, args: Args) -> Result<Value> {
    match op {
        "open" => {
            let (disposition, access) = (vec!["d".to_string()], vec!["a".to_string()]);
            return Ok(json!(RegistryManager::open_key(
                emu,
                args.text(0),
                args.flag(1),
                disposition,
                access
            )?));
        }
        "create" => return Ok(describe(&emu.regman.create_key(args.text(0))?)),
        "close" => return Ok(json!(RegistryManager::close_key(emu, args.number(0)))),
        "delete" => return Ok(json!(RegistryManager::delete_key(emu, args.number(0))?)),
        _ => {}
    }
    let handle = args.number(0);
    let Some(key) = RegistryManager::get_key(emu, handle) else { return Ok(Value::Null) };
    Ok(match op {
        "info" => describe(&key),
        "list" => json!(RegistryManager::list_subkeys(emu, &key, handle)?),
        "read" => {
            let value =
                RegistryManager::read_value(emu, &key, args.text(1), args.number(2), handle, 5, Some(6))?;
            json!(value.map(|value| value.borrow().name.clone()))
        }
        "delete_value" => json!(RegistryManager::delete_value(emu, &key, args.text(1), handle)?),
        _ => {
            let value = args.value(3);
            let data = match value[0].as_str() {
                Some("str") => RegData::from(value[1].as_str().unwrap()),
                Some("int") => RegData::Int(value[1].as_i64().unwrap().into()),
                Some(_) => RegData::Bytes(parse_hex(value[1].as_str().unwrap())),
                None => RegData::None,
            };
            let val_type = args.number(2) as u32;
            RegistryManager::write_value(emu, &key, args.text(1), val_type, data, b"raw", handle, 8)?;
            describe(&key)
        }
    })
}
