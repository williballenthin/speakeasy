//! The command line flags of the config fields.
use indexmap::IndexMap;

use crate::config::schema::{Kind, Model};
use crate::config::{SpeakeasyConfig, ValidationError, get_default_config_dict};
use crate::errors::EmuError;
use crate::pyutil::{Value, json, parse_float, parse_int, repr_str};
use crate::volumes::apply_volumes;

const EXCLUDED_CLI_PATHS: &[&str] = &["config_version", "emu_engine", "system.os_ver.name"];

const EXCLUDED_CLI_PREFIXES: &[&str] = &[
    "system.symlinks",
    "system.drives",
    "filesystem.files",
    "registry.keys",
    "network.dns.txt",
    "network.http.responses",
    "network.winsock.responses",
    "network.adapters",
    "processes",
    "modules.user",
    "modules.system",
];

const CLI_SHORT_OPTIONS: &[(&str, &str)] = &[("runs.children", "-k")];

const CLI_METAVARS: &[(&str, &str)] = &[
    ("limits.per_run_time", "SECONDS"),
    ("limits.total_time", "SECONDS"),
    ("limits.api_calls", "COUNT"),
    ("limits.api_loop_calls", "COUNT"),
    ("limits.instructions", "COUNT"),
    ("runs.stack_size", "SIZE"),
    ("memory.dynamic_code_contents.limit", "COUNT"),
    ("modules.directory_x86", "DIR"),
    ("modules.directory_x64", "DIR"),
    ("system.start_time", "TIME"),
    ("system.random_seed", "SEED"),
    ("process.current_dir", "DIR"),
];

/// The type of the value of a flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CliKind {
    /// A flag without a value, with a `--no-` form.
    Bool,
    Int,
    Float,
    Str,
    /// A flag that can repeat. Each use adds an entry KEY=VALUE.
    DictStrStr,
}

/// The flag of one config field.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfigCliFieldSpec {
    pub path: String,
    pub option: String,
    pub short_option: Option<&'static str>,
    pub dest: String,
    pub kind: CliKind,
    pub description: &'static str,
    pub default: Value,
}

/// The definition of a flag for an argument parser.
#[derive(Clone, Debug, PartialEq)]
pub struct ConfigCliArgument {
    /// The forms of the flag. A Bool flag has the short form, the long form and the `--no-` form.
    pub option_strings: Vec<String>,
    pub dest: String,
    /// The name of the value in the help. None for a flag without a value.
    pub metavar: Option<String>,
    /// The help text, in which `%%` is a percent sign.
    pub help: String,
}

/// The values of the config flags on the command line, by `ConfigCliFieldSpec::dest`.
pub type ConfigCliArgs = IndexMap<String, Value>;

/// The reason why a CLI run has no config.
#[derive(Clone, Debug, thiserror::Error)]
pub enum ActiveConfigError {
    #[error(transparent)]
    Validation(#[from] ValidationError),
    /// The specification of a volume is not valid, or its host path does not exist.
    #[error(transparent)]
    Volume(#[from] EmuError),
}

/// Build the config of a CLI run from the config file data, the volumes and the config flags.
///
/// The file data gets the same validation as a config of the library: a key that the file leaves out gets its
/// default. The volumes and the flags then change this config.
pub fn get_active_config(
    data: &Value,
    volumes: &[String],
    args: &ConfigCliArgs,
    specs: &[ConfigCliFieldSpec],
) -> Result<SpeakeasyConfig, ActiveConfigError> {
    let mut config = SpeakeasyConfig::model_validate(data)?.model_dump();
    apply_volumes(&mut config, volumes)?;
    apply_config_cli_overrides(&mut config, args, specs);
    Ok(SpeakeasyConfig::model_validate(&config)?)
}

/// Get the definitions of the config flags for an argument parser.
pub fn get_config_cli_arguments(specs: &[ConfigCliFieldSpec]) -> Vec<ConfigCliArgument> {
    let make = |spec: &ConfigCliFieldSpec| {
        let mut option_strings: Vec<String> = spec.short_option.iter().map(ToString::to_string).collect();
        option_strings.push(spec.option.clone());
        if spec.kind == CliKind::Bool {
            option_strings.push(format!("--no-{}", &spec.option[2..]));
        }
        let metavar = (spec.kind != CliKind::Bool).then(|| get_cli_metavar(spec));
        ConfigCliArgument { option_strings, dest: spec.dest.clone(), metavar, help: render_cli_help(spec) }
    };
    specs.iter().map(make).collect()
}

/// Add the value of a flag to the values of the command line. For a Bool flag, `raw` is None and `enable` is false
/// for the `--no-` form. The error is the message of the argument parser about the value.
pub fn add_cli_value(
    args: &mut ConfigCliArgs,
    spec: &ConfigCliFieldSpec,
    raw: Option<&str>,
    enable: bool,
) -> Result<(), String> {
    let raw = raw.unwrap_or_default();
    let value = match spec.kind {
        CliKind::Bool => enable.into(),
        CliKind::Int => parse_cli_int(raw)?,
        CliKind::Float => {
            parse_float(raw).map_err(|_| format!("invalid float value: {}", repr_str(raw)))?.into()
        }
        CliKind::Str => raw.into(),
        CliKind::DictStrStr => {
            let (key, value) = parse_cli_mapping_entry(raw)?;
            let entry = vec![key, value].into();
            let mut entries = args.shift_remove(&spec.dest).unwrap_or(Value::List(Vec::new()));
            if let Some(entries) = entries.as_list_mut() {
                entries.push(entry);
            }
            entries
        }
    };
    args.insert(spec.dest.clone(), value);
    Ok(())
}

pub fn apply_config_cli_overrides(config: &mut Value, args: &ConfigCliArgs, specs: &[ConfigCliFieldSpec]) {
    for spec in specs {
        let Some(value) = args.get(&spec.dest) else { continue };
        let path: Vec<&str> = spec.path.split('.').collect();
        if let (CliKind::DictStrStr, Value::List(entries)) = (spec.kind, value) {
            update_config_mapping_keys(config, &path, entries);
        } else {
            set_config_path_value(config, &path, value.clone());
        }
    }
}

/// Get the flags of the config fields, with the defaults of `default_config` or else of the schema.
pub fn get_config_cli_field_specs(default_config: Option<&Value>) -> Vec<ConfigCliFieldSpec> {
    let defaults = default_config
        .filter(|config| config.as_dict().is_some_and(|items| !items.is_empty()))
        .cloned()
        .unwrap_or_else(get_default_config_dict);
    let mut specs = Vec::new();
    for leaf in get_model_leaf_fields(&SpeakeasyConfig::MODEL, "") {
        if EXCLUDED_CLI_PATHS.contains(&leaf.path.as_str())
            || EXCLUDED_CLI_PREFIXES.iter().any(|prefix| leaf.path.starts_with(prefix))
        {
            continue;
        }
        let Some(kind) = get_cli_kind(leaf.kind) else { continue };
        let path: Vec<&str> = leaf.path.split('.').collect();
        specs.push(ConfigCliFieldSpec {
            option: get_option_name_for_path(&leaf.path),
            short_option: CLI_SHORT_OPTIONS
                .iter()
                .find(|(path, _)| *path == leaf.path)
                .map(|(_, option)| *option),
            dest: get_dest_name_for_path(&leaf.path),
            kind,
            description: leaf.description,
            default: get_path_value(&defaults, &path).cloned().unwrap_or(leaf.model_default),
            path: leaf.path,
        });
    }
    specs
}

/// Get the path and the value of each config field that is not a group. An address in a list is a hex string.
pub fn get_config_value_items(config: &SpeakeasyConfig) -> Vec<(String, Value)> {
    let dump = config.model_dump_json();
    let get_value = |leaf: LeafField| {
        let path: Vec<&str> = leaf.path.split('.').collect();
        let value = get_path_value(&dump, &path)?.clone();
        Some((leaf.path, value))
    };
    get_model_leaf_fields(&SpeakeasyConfig::MODEL, "").into_iter().filter_map(get_value).collect()
}

pub fn output_active_config(config: &SpeakeasyConfig) {
    log::info!("* Active Speakeasy configuration");
    for (path, value) in get_config_value_items(config) {
        log::info!("  {path} = {}", render_config_value(&value));
    }
}

/// Get the flag of a config path, such as --code-coverage for code.coverage.
///
/// The enabled key of a group gives the flag of the group, so that memory.dynamic_code_contents.enabled gives
/// --memory-dynamic-code-contents.
pub fn get_option_name_for_path(path: &str) -> String {
    let path = path.strip_suffix(".enabled").unwrap_or(path);
    format!("--{}", path.replace(['.', '_'], "-"))
}

pub fn get_dest_name_for_path(path: &str) -> String {
    format!("cfg_{}", path.replace('.', "__"))
}

pub fn get_cli_metavar(spec: &ConfigCliFieldSpec) -> String {
    if spec.kind == CliKind::DictStrStr {
        return "KEY=VALUE".to_string();
    }
    match CLI_METAVARS.iter().find(|(path, _)| *path == spec.path) {
        Some((_, metavar)) => metavar.to_string(),
        None => spec.path.rsplit('.').next().unwrap_or_default().to_uppercase(),
    }
}

fn get_path_value<'a>(data: &'a Value, path: &[&str]) -> Option<&'a Value> {
    path.iter().try_fold(data, |cursor, part| cursor.as_dict()?.get(*part))
}

/// Get the dictionary at a path. A missing item, or an item that is not a dictionary, becomes an empty dictionary.
fn get_config_dict_mut<'a>(data: &'a mut Value, path: &[&str]) -> &'a mut IndexMap<String, Value> {
    if !matches!(data, Value::Dict(_)) {
        *data = Value::Dict(IndexMap::new());
    }
    let Value::Dict(items) = data else { unreachable!("the value is a dictionary") };
    match path {
        [] => items,
        [part, rest @ ..] => get_config_dict_mut(items.entry(part.to_string()).or_insert(Value::None), rest),
    }
}

fn set_config_path_value(data: &mut Value, path: &[&str], value: Value) {
    if let Some((name, parents)) = path.split_last() {
        get_config_dict_mut(data, parents).insert(name.to_string(), value);
    }
}

fn update_config_mapping_keys(data: &mut Value, path: &[&str], entries: &[Value]) {
    let target = get_config_dict_mut(data, path);
    for entry in entries {
        let Value::List(entry) = entry else { continue };
        let [Value::Str(key), value] = entry.as_slice() else { continue };
        // Move the key to the end, so that it wins over a config file key that differs only in case.
        target.shift_remove(key);
        target.insert(key.clone(), value.clone());
    }
}

/// Parse a decimal integer, or a hex integer that starts with 0x.
fn parse_cli_int(raw: &str) -> Result<Value, String> {
    let base = if raw.to_lowercase().starts_with("0x") { 16 } else { 10 };
    parse_int(raw, base).map(Value::Int).map_err(|_| format!("invalid int value: {}", repr_str(raw)))
}

fn parse_cli_mapping_entry(raw: &str) -> Result<(String, String), String> {
    match raw.split_once('=') {
        None => Err(format!("Invalid mapping {}; expected KEY=VALUE", repr_str(raw))),
        Some(("", _)) => Err(format!("Invalid mapping {}; key is empty", repr_str(raw))),
        Some((key, value)) => Ok((key.to_string(), value.to_string())),
    }
}

pub fn render_cli_help(spec: &ConfigCliFieldSpec) -> String {
    if spec.default == Value::None {
        return spec.description.to_string();
    }
    let default = render_cli_default(&spec.default).replace('%', "%%");
    format!("{} (default: {default})", spec.description)
}

fn render_cli_default(value: &Value) -> String {
    match value {
        Value::Bool(value) => if *value { "on" } else { "off" }.to_string(),
        Value::Dict(items) => format!("{} entries", items.len()),
        Value::List(items) => format!("{} items", items.len()),
        Value::Str(text) => text.clone(),
        _ => value.to_string(),
    }
}

pub fn render_config_value(value: &Value) -> String {
    match value {
        Value::Str(text) => text.clone(),
        _ => json::dumps(value, None, true),
    }
}

/// A config field that is not a group.
struct LeafField {
    path: String,
    kind: &'static Kind,
    description: &'static str,
    model_default: Value,
}

fn get_model_leaf_fields(model: &'static Model, prefix: &str) -> Vec<LeafField> {
    let mut leaves = Vec::new();
    for field in model.fields {
        let path = format!("{prefix}{}", field.name);
        match field.kind.unwrap_optional() {
            Kind::Model(model) => leaves.extend(get_model_leaf_fields(model, &format!("{path}."))),
            kind => leaves.push(LeafField {
                path,
                kind,
                description: field.description,
                model_default: field.get_default().unwrap_or(Value::None),
            }),
        }
    }
    leaves
}

fn get_cli_kind(kind: &Kind) -> Option<CliKind> {
    match kind {
        Kind::Bool => Some(CliKind::Bool),
        Kind::Int { .. } => Some(CliKind::Int),
        Kind::Float => Some(CliKind::Float),
        Kind::Str => Some(CliKind::Str),
        Kind::StrMap => Some(CliKind::DictStrStr),
        _ => None,
    }
}
