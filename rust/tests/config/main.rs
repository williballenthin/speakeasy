//! Compare the config, its flags and the volumes with `fixtures.json`, which `generate.py` writes with the Python
//! version.
use std::fmt::Display;

use serde_json::{Value as Json, json};
use speakeasy::cli_config::{
    ConfigCliArgs, add_cli_value, get_active_config, get_config_cli_arguments, get_config_cli_field_specs,
    get_config_value_items, render_config_value,
};
use speakeasy::config::{
    SpeakeasyConfig, get_default_config, get_default_config_dict, render_default_config,
};
use speakeasy::pyutil::{Value, json::dumps, json::loads};
use speakeasy::volumes::apply_volumes;

fn read_fixtures() -> Json {
    serde_json::from_str(include_str!("fixtures.json")).unwrap()
}

fn get_items(config: &SpeakeasyConfig) -> Vec<Json> {
    let items = get_config_value_items(config);
    items.iter().map(|(path, value)| json!([path, render_config_value(value)])).collect()
}

/// Describe the error, or the values that are not the default.
fn describe<E: Display>(result: Result<SpeakeasyConfig, E>) -> Json {
    let config = match result {
        Err(error) => return json!({"error": error.to_string()}),
        Ok(config) => config,
    };
    let default_items = get_items(&get_default_config());
    let items: Vec<_> = get_items(&config).into_iter().filter(|item| !default_items.contains(item)).collect();
    let (mut changed, defaults) = (config.model_dump_json(), get_default_config().model_dump_json());
    changed.as_dict_mut().unwrap().retain(|key, value| *value != defaults.as_dict().unwrap()[key]);
    json!({"ok": dumps(&changed, None, false), "items": items})
}

fn compare(differences: Vec<String>, count: usize) {
    let first: Vec<_> = differences.iter().take(20).cloned().collect();
    assert!(differences.is_empty(), "{} of {count}:\n{}", differences.len(), first.join("\n\n"));
}

#[test]
fn default_config_has_the_same_text() {
    let fixtures = read_fixtures();
    assert_eq!(render_default_config(), fixtures["default_dump"].as_str().unwrap());
    assert_eq!(get_default_config_dict().to_string(), fixtures["default_dict"].as_str().unwrap());
    let validated = SpeakeasyConfig::model_validate(&get_default_config_dict()).unwrap();
    assert_eq!(validated, get_default_config());
}

#[test]
fn validation_gives_the_same_configs_and_errors() {
    let fixtures = read_fixtures();
    let cases = fixtures["configs"].as_array().unwrap();
    let mut differences = Vec::new();
    for case in cases {
        let input = loads(case[0].as_str().unwrap()).unwrap();
        let actual = describe(SpeakeasyConfig::model_validate(&input));
        let expected = &case[1];
        if actual != *expected {
            differences.push(format!("{}\n  expected {expected}\n  actual   {actual}", case[0]));
        }
    }
    compare(differences, cases.len());
}

#[test]
fn flags_have_the_same_definitions() {
    let arguments: Vec<_> = get_config_cli_arguments(&get_config_cli_field_specs(None))
        .into_iter()
        .map(|argument| json!([argument.option_strings, argument.dest, argument.metavar, argument.help]))
        .collect();
    assert_eq!(json!(arguments), read_fixtures()["arguments"]);
}

#[test]
fn flags_change_the_config_in_the_same_way() {
    let fixtures = read_fixtures();
    let specs = get_config_cli_field_specs(None);
    let cases = fixtures["cli"].as_array().unwrap();
    let mut differences = Vec::new();
    for case in cases {
        let data = loads(case[0].as_str().unwrap()).unwrap();
        let mut args = ConfigCliArgs::new();
        let parsed = case[1].as_array().unwrap().iter().try_for_each(|argument| {
            let spec = specs.iter().find(|spec| argument[0] == spec.dest).unwrap();
            let enable = argument[1].as_bool().unwrap_or_default();
            add_cli_value(&mut args, spec, argument[1].as_str(), enable)
                .map_err(|error| format!("argument {}: {error}", spec.option))
        });
        let actual = match parsed {
            Err(error) => json!({"error": error}),
            Ok(()) => describe(get_active_config(&data, &[], &args, &specs)),
        };
        if actual != case[2] {
            differences.push(format!("{case}\n  actual {actual}"));
        }
    }
    compare(differences, cases.len());
}

#[test]
fn volumes_give_the_same_file_entries() {
    let fixtures = read_fixtures();
    let directory = std::env::temp_dir().join(format!("speakeasy-volumes-{}", std::process::id()));
    for name in fixtures["files"].as_array().unwrap() {
        let path = directory.join(name.as_str().unwrap());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, b"").unwrap();
    }
    let working_directory = std::env::current_dir().unwrap().display().to_string();
    let root = directory.canonicalize().unwrap().display().to_string();
    let mut results = Vec::new();
    for case in fixtures["volumes"].as_array().unwrap() {
        let specs: Vec<_> = case[0]
            .as_array()
            .unwrap()
            .iter()
            .map(|spec| spec.as_str().unwrap().replace("$DIR", &root))
            .collect();
        let mut config = Value::from(json!({"filesystem": {"files": ["last"]}}));
        let result = match apply_volumes(&mut config, &specs) {
            Ok(()) => {
                let config: Json = serde_json::from_str(&dumps(&config, None, false)).unwrap();
                json!({"ok": config["filesystem"]["files"]})
            }
            Err(error) => json!({"error": error.to_string()}),
        };
        results.push((
            case.clone(),
            result.to_string().replace(&root, "$DIR").replace(&working_directory, "$CWD"),
        ));
    }
    std::fs::remove_dir_all(&directory).unwrap();
    for (case, result) in results {
        assert_eq!(serde_json::from_str::<Json>(&result).unwrap(), case[1], "{case}");
    }
}
