//! Compare the config, its flags and the volumes with `fixtures.json`, which `generate.py` writes with the Python
//! version.
use std::collections::BTreeSet;

use clap::Command;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use speakeasy::{
    cli_config::{apply_config_args, get_config_args},
    config::SpeakeasyConfig,
    volumes::apply_volumes,
};

#[derive(Deserialize)]
struct Fixtures {
    default: Map<String, Value>,
    /// Config data, and the groups of the config that are not the default.
    valid: Vec<(Value, Map<String, Value>)>,
    /// Config data, and the path of the wrong field.
    invalid: Vec<(Value, String)>,
    flags: BTreeSet<String>,
    valid_flags: Vec<(Value, Vec<String>, Map<String, Value>)>,
    invalid_flags: Vec<Vec<String>>,
    files: Vec<String>,
    /// Volumes, and the paths in the guest and on the host of the file entries, if the volumes are valid.
    volumes: Vec<(Vec<String>, Option<Vec<(String, String)>>)>,
}

fn read_fixtures() -> Fixtures {
    serde_json::from_str(include_str!("fixtures.json")).unwrap()
}

/// Compare JSON data. A number such as 60 is equal to 60.0.
fn is_equal(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| a.0 == b.0 && is_equal(a.1, b.1))
        }
        (Value::Array(a), Value::Array(b)) => {
            a.len() == b.len() && a.iter().zip(b).all(|(a, b)| is_equal(a, b))
        }
        (Value::Number(a), Value::Number(b)) => a == b || a.as_f64() == b.as_f64(),
        _ => a == b,
    }
}

#[track_caller]
fn check_config(config: &SpeakeasyConfig, changes: &Map<String, Value>, case: &Value) {
    let mut expected = read_fixtures().default;
    expected.extend(changes.clone());
    for (name, value) in serde_json::to_value(config).unwrap().as_object().unwrap() {
        assert!(is_equal(value, &expected[name]), "{case}\n{name} is {value}, not {}", expected[name]);
    }
}

fn parse_flags(config: &SpeakeasyConfig, flags: &[String]) -> Result<SpeakeasyConfig, String> {
    let command = Command::new("test").no_binary_name(true).args_override_self(true).args(get_config_args());
    let matches = command.try_get_matches_from(flags).map_err(|error| error.to_string())?;
    apply_config_args(config, &matches).map_err(|error| error.to_string())
}

#[test]
fn the_default_config_is_the_config_of_no_data() {
    let expected = Value::Object(read_fixtures().default);
    let actual = serde_json::to_value(SpeakeasyConfig::default()).unwrap();
    assert!(is_equal(&actual, &expected), "{actual}\n{expected}");
    assert_eq!(SpeakeasyConfig::from_json(json!({})).unwrap(), SpeakeasyConfig::default());
    assert_eq!(SpeakeasyConfig::from_json(expected).unwrap(), SpeakeasyConfig::default());
}

#[test]
fn a_valid_config_gives_the_values_of_the_python_version() {
    for (data, changes) in read_fixtures().valid {
        let config =
            SpeakeasyConfig::from_json(data.clone()).unwrap_or_else(|error| panic!("{data}: {error}"));
        check_config(&config, &changes, &data);
    }
}

#[test]
fn the_error_of_an_invalid_config_has_the_path_of_the_field() {
    for (data, path) in read_fixtures().invalid {
        let Err(error) = SpeakeasyConfig::from_json(data.clone()) else { panic!("{data} is valid") };
        let error = error.to_string();
        assert!(error.starts_with(&format!("Invalid config: {path}")), "{data}: {error}");
    }
}

#[test]
fn a_config_has_objects_and_hex_numbers_in_the_form_of_the_python_version() {
    for (data, path) in [
        (json!({"limits": [5]}), "limits"),
        (json!({"memory": {"dynamic_code_contents": []}}), "memory.dynamic_code_contents"),
        (json!({"registry": {"keys": [["HKEY_CURRENT_USER\\a", []]]}}), "registry.keys[0]"),
        (json!({"runs": {"stack_size": "16"}}), "runs.stack_size"),
        (json!({"runs": {"stack_size": " 0x10"}}), "runs.stack_size"),
    ] {
        let Err(error) = SpeakeasyConfig::from_json(data.clone()) else { panic!("{data} is valid") };
        assert!(error.to_string().starts_with(&format!("Invalid config: {path}: ")), "{data}: {error}");
    }
    let config = SpeakeasyConfig::from_json(json!({"runs": {"stack_size": "0X1_0"}})).unwrap();
    assert_eq!(config.runs.stack_size, 0x10);
}

#[test]
fn a_config_has_only_addresses_and_sids_that_the_guest_can_use() {
    for data in [
        json!({"user": {"sid": "S-1"}}),
        json!({"network": {"dns": {"names": {"a.example": "10.0.0.256"}}}}),
        json!({"network": {"adapters": [{"ip_address": "10.0.0"}]}}),
        json!({"network": {"adapters": [{"mac_address": "00-11"}]}}),
    ] {
        let Err(error) = SpeakeasyConfig::from_json(data.clone()) else { panic!("{data} is valid") };
        assert!(error.to_string().contains("is not a"), "{data}: {error}");
    }
}

#[test]
fn each_config_field_has_the_flags_of_the_python_version() {
    let get_names = |arg: &clap::Arg| {
        let long = arg.get_long().map(|name| format!("--{name}"));
        long.into_iter().chain(arg.get_short().map(|name| format!("-{name}"))).collect::<Vec<_>>()
    };
    let names: BTreeSet<_> = get_config_args().iter().flat_map(get_names).collect();
    assert_eq!(names, read_fixtures().flags);
}

#[test]
fn flags_change_the_config_as_in_the_python_version() {
    for (data, flags, changes) in read_fixtures().valid_flags {
        let case = json!([data, flags]);
        let config = parse_flags(&SpeakeasyConfig::from_json(data).unwrap(), &flags);
        check_config(&config.unwrap_or_else(|error| panic!("{case}: {error}")), &changes, &case);
    }
}

#[test]
fn a_wrong_flag_is_an_error() {
    for flags in read_fixtures().invalid_flags {
        assert!(parse_flags(&SpeakeasyConfig::default(), &flags).is_err(), "{flags:?}");
    }
}

#[test]
fn volumes_give_the_file_entries_of_the_python_version() {
    let fixtures = read_fixtures();
    let directory = std::env::temp_dir().join(format!("speakeasy-volumes-{}", std::process::id()));
    for name in fixtures.files {
        let path = directory.join(name);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"").unwrap();
    }
    let root = directory.canonicalize().unwrap().display().to_string();
    let mut results = Vec::new();
    for (specs, expected) in fixtures.volumes {
        let mut config = SpeakeasyConfig::from_json(json!({"filesystem": {"files": []}})).unwrap();
        let specs: Vec<_> = specs.iter().map(|spec| spec.replace("$DIR", &root)).collect();
        let is_valid = apply_volumes(&mut config, &specs).is_ok();
        let files = serde_json::to_value(&config.filesystem.files).unwrap();
        let get = |file: &Value, name: &str| file[name].as_str().unwrap().replace(&root, "$DIR");
        let files = files.as_array().unwrap().iter().map(|file| (get(file, "emu_path"), get(file, "path")));
        results.push((specs, is_valid.then(|| files.collect::<Vec<_>>()), expected));
    }
    std::fs::remove_dir_all(&directory).unwrap();
    for (specs, actual, expected) in results {
        assert_eq!(actual, expected, "{specs:?}");
    }
}
