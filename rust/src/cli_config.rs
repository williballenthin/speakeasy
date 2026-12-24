//! The command line flags of the config fields.
//!
//! The JSON schema of the config gives the flags, so that a new field gets its flag without more code.
use std::sync::LazyLock;

use clap::{Arg, ArgAction, ArgMatches};
use schemars::generate::SchemaSettings;
use serde_json::{Map, Value};

use crate::{config::SpeakeasyConfig, errors::Result, report_types::WideInt};

/// The type of the value of a flag.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A flag without a value, with a `--no-` form.
    Bool,
    Int,
    Float,
    Str,
    /// A flag that can repeat. Each use adds an entry KEY=VALUE.
    Map,
}

/// A config field that has a flag.
struct Field {
    /// The keys to the field with a dot between them, such as `limits.api_calls`.
    path: String,
    kind: Kind,
    description: String,
}

static FIELDS: LazyLock<Vec<Field>> = LazyLock::new(|| {
    let settings = SchemaSettings::draft2020_12().with(|settings| settings.inline_subschemas = true);
    let schema = settings.into_generator().into_root_schema_for::<SpeakeasyConfig>();
    let mut fields = Vec::new();
    collect_fields(schema.as_value(), "", &mut fields);
    fields
});

fn collect_fields(schema: &Value, path: &str, fields: &mut Vec<Field>) {
    if let Some(properties) = schema["properties"].as_object() {
        for (name, property) in properties {
            let separator = if path.is_empty() { "" } else { "." };
            collect_fields(property, &format!("{path}{separator}{name}"), fields);
        }
        return;
    }
    // The type of an optional field is a list, such as ["string", "null"].
    let kind = match schema["type"].as_str().or(schema["type"][0].as_str()) {
        Some("boolean") => Kind::Bool,
        Some("integer") => Kind::Int,
        Some("number") => Kind::Float,
        Some("string") => Kind::Str,
        Some("object") => Kind::Map,
        _ => panic!("the config field {path} has no type for a flag: {schema}"),
    };
    let description = schema["description"].as_str().unwrap_or_default().replace('\n', " ");
    fields.push(Field { path: path.to_owned(), kind, description });
}

impl Field {
    /// Get the name of the flag. The field `enabled` gives the flag of its group: `memory.dynamic_code_contents.enabled`
    /// has the flag `--memory-dynamic-code-contents`.
    fn get_option(&self) -> String {
        self.path.strip_suffix(".enabled").unwrap_or(&self.path).replace(['.', '_'], "-")
    }

    fn get_pointer(&self) -> String {
        format!("/{}", self.path.replace('.', "/"))
    }

    fn get_help(&self, defaults: &Value) -> String {
        match defaults.pointer(&self.get_pointer()) {
            None | Some(Value::Null | Value::Object(_)) => self.description.clone(),
            Some(default) => format!("{} [default: {}]", self.description, render_value(default)),
        }
    }
}

/// Get the flags of the config fields. The ID of each flag is the path of its field.
pub fn get_config_args() -> Vec<Arg> {
    let defaults = to_json(&SpeakeasyConfig::default());
    let mut args = Vec::new();
    for field in FIELDS.iter() {
        let option = field.get_option();
        let arg = Arg::new(&field.path).long(&option).help(field.get_help(&defaults));
        let arg = if field.path == "runs.children" { arg.short('k') } else { arg };
        let name = field.path.rsplit('.').next().unwrap_or_default().to_uppercase();
        let arg = arg.value_name(name).allow_hyphen_values(field.kind != Kind::Bool);
        args.push(match field.kind {
            Kind::Bool => arg.action(ArgAction::SetTrue).overrides_with(get_negative_id(field)),
            Kind::Int => arg.value_parser(parse_int),
            Kind::Float => arg.value_parser(parse_float),
            Kind::Str => arg.value_parser(|text: &str| Ok::<_, String>(Value::from(text))),
            Kind::Map => {
                arg.action(ArgAction::Append).value_name("KEY=VALUE").value_parser(parse_mapping_entry)
            }
        });
        if field.kind == Kind::Bool {
            let negative = Arg::new(get_negative_id(field)).long(format!("no-{option}"));
            let negative = negative.action(ArgAction::SetTrue).overrides_with(&field.path);
            args.push(negative.help(format!("Turn off --{option}")));
        }
    }
    args
}

fn get_negative_id(field: &Field) -> String {
    format!("no-{}", field.path)
}

/// Parse a decimal integer, or a hex integer that starts with 0x.
fn parse_int(text: &str) -> Result<Value, String> {
    let (sign, digits) = text.strip_prefix('-').map_or((1, text), |digits| (-1, digits));
    let number = WideInt::parse(digits).and_then(|number| number.to_u64()).ok_or("not a 64-bit integer")?;
    serde_json::to_value(sign * i128::from(number)).map_err(|error| error.to_string())
}

fn parse_float(text: &str) -> Result<Value, String> {
    let number: f64 = text.parse().map_err(|_| "not a number")?;
    serde_json::Number::from_f64(number).map(Value::Number).ok_or("not a finite number".to_owned())
}

fn parse_mapping_entry(text: &str) -> Result<Value, String> {
    match text.split_once('=') {
        Some((key, value)) if !key.is_empty() => Ok(Map::from_iter([(key.to_owned(), value.into())]).into()),
        _ => Err("expected KEY=VALUE".to_owned()),
    }
}

/// Change the config fields whose flags are on the command line.
///
/// # Errors
/// `EmuError::Config` if a field does not accept the value of its flag.
pub fn apply_config_args(config: &SpeakeasyConfig, matches: &ArgMatches) -> Result<SpeakeasyConfig> {
    let mut data = to_json(config);
    for field in FIELDS.iter() {
        let target = data.pointer_mut(&field.get_pointer()).expect("the JSON form has each field");
        if field.kind == Kind::Bool {
            if matches.get_flag(&field.path) || matches.get_flag(&get_negative_id(field)) {
                *target = matches.get_flag(&field.path).into();
            }
            continue;
        }
        for value in matches.get_many::<Value>(&field.path).into_iter().flatten() {
            match (&mut *target, value) {
                (Value::Object(items), Value::Object(entry)) => {
                    for (key, value) in entry {
                        // Move the key to the end, so that it wins over a config file key that differs only in case.
                        items.shift_remove(key);
                        items.insert(key.clone(), value.clone());
                    }
                }
                _ => *target = value.clone(),
            }
        }
    }
    SpeakeasyConfig::from_json(data)
}

fn to_json(config: &SpeakeasyConfig) -> Value {
    serde_json::to_value(config).expect("a config has a JSON form")
}

fn render_value(value: &Value) -> String {
    value.as_str().map_or_else(|| value.to_string(), str::to_owned)
}

pub fn log_active_config(config: &SpeakeasyConfig) {
    log::info!("* Active Speakeasy configuration");
    log_values(&to_json(config), "");
}

fn log_values(value: &Value, path: &str) {
    let is_map = || FIELDS.iter().any(|field| field.path == path);
    match value {
        Value::Object(items) if !is_map() => {
            let separator = if path.is_empty() { "" } else { "." };
            items.iter().for_each(|(name, value)| log_values(value, &format!("{path}{separator}{name}")));
        }
        _ => log::info!("  {path} = {}", render_value(value)),
    }
}
