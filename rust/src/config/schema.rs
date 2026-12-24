//! The schema of the config: the fields with their types, defaults and descriptions, and the validation of a value.
use std::fmt;
use std::sync::LazyLock;

use indexmap::IndexMap;
use num_bigint::BigInt;
use num_traits::{FromPrimitive, ToPrimitive};
use regex::Regex;

use crate::pyutil::{Value, repr_str};

const ERROR_URL: &str = "https://errors.pydantic.dev/2.14/v/";
/// An integer in a string with more digits is an error.
const MAX_INT_DIGITS: usize = 4300;

/// The type of a config value.
#[derive(Debug)]
pub enum Kind {
    Str,
    Bool,
    /// An integer from `min` to `max`. With `hex`, a string that starts with 0x is also valid; the JSON form is
    /// such a string with `hex_json`.
    Int {
        min: i128,
        max: i128,
        hex: bool,
        hex_json: bool,
    },
    /// A finite float that is not negative.
    Float,
    /// One of a list of strings.
    Literal(&'static [&'static str]),
    /// None or a value of the type.
    Optional(&'static Kind),
    List(&'static Kind),
    /// A dictionary of strings.
    StrMap,
    Model(&'static Model),
    /// One of several models. The value of the key `discriminator` selects the model.
    Union {
        discriminator: &'static str,
        models: &'static [(&'static str, &'static Model)],
    },
    /// A type with a function that checks a valid value and can change it. The function gives an error message.
    Checked(&'static Kind, fn(Value) -> Result<Value, String>),
}

/// A value of the types that the config fields have.
pub const INT: Kind = Kind::Int { min: i64::MIN as i128, max: i64::MAX as i128, hex: false, hex_json: false };
pub const UINT: Kind = Kind::Int { min: 0, max: u64::MAX as i128, hex: false, hex_json: false };
/// An integer greater than 0.
pub const COUNT: Kind = Kind::Int { min: 1, max: u64::MAX as i128, hex: false, hex_json: false };
pub const BIG_INT: Kind = Kind::Int { min: i128::MIN, max: i128::MAX, hex: false, hex_json: false };
/// A guest address. A config file can give it as a hex string.
pub const ADDRESS: Kind = Kind::Int { min: 0, max: u64::MAX as i128, hex: true, hex_json: true };
/// A size in bytes. A config file can give it as a hex string.
pub const SIZE: Kind = Kind::Int { min: 0, max: u64::MAX as i128, hex: true, hex_json: false };

#[derive(Debug)]
pub struct Field {
    pub name: &'static str,
    pub kind: Kind,
    /// The default before validation. None if a value is required.
    pub default: Option<fn() -> Value>,
    pub description: &'static str,
}

/// Checks the valid fields of a model together. The error is a message.
pub type FieldsCheck = fn(&IndexMap<String, Value>) -> Result<(), String>;

/// A group of config fields.
#[derive(Debug)]
pub struct Model {
    pub name: &'static str,
    pub fields: &'static [Field],
    pub check: Option<FieldsCheck>,
}

/// One item of the path to a value in the config.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LocItem {
    Key(String),
    Index(usize),
}

/// One value that is not valid.
#[derive(Clone, Debug, PartialEq)]
pub struct LineError {
    pub loc: Vec<LocItem>,
    pub r#type: &'static str,
    pub msg: String,
    pub input: Value,
}

/// The values of a config that are not valid.
#[derive(Clone, Debug, PartialEq, thiserror::Error)]
pub struct ValidationError {
    pub title: &'static str,
    pub errors: Vec<LineError>,
}

impl fmt::Display for LocItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(key) if key.contains('.') => write!(f, "`{key}`"),
            Self::Key(key) => f.write_str(key),
            Self::Index(index) => write!(f, "{index}"),
        }
    }
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let count = self.errors.len();
        write!(f, "{count} validation error{} for {}", if count == 1 { "" } else { "s" }, self.title)?;
        for error in &self.errors {
            f.write_str("\n")?;
            if !error.loc.is_empty() {
                let loc: Vec<String> = error.loc.iter().map(LocItem::to_string).collect();
                writeln!(f, "{}", loc.join("."))?;
            }
            write!(
                f,
                "  {} [type={}, input_value={}, input_type={}]\n    For further information visit {ERROR_URL}{}",
                error.msg,
                error.r#type,
                truncate_repr(&error.input.to_string()),
                error.input.get_type_name(),
                error.r#type
            )?;
        }
        Ok(())
    }
}

/// Limit a text to 50 bytes: keep the start and the end.
fn truncate_repr(text: &str) -> String {
    const LIMIT: usize = 50;
    if text.len() <= LIMIT {
        return text.to_string();
    }
    let middle = LIMIT.div_ceil(2);
    let start = text.floor_char_boundary(middle);
    let end = text.ceil_char_boundary(text.len() - (middle - 1));
    format!("{}...{}", &text[..start], &text[end..])
}

/// The path to the current value and the errors so far.
#[derive(Default)]
struct State {
    loc: Vec<LocItem>,
    errors: Vec<LineError>,
}

impl State {
    fn fail<T>(&mut self, r#type: &'static str, msg: impl Into<String>, input: &Value) -> Option<T> {
        self.errors.push(LineError { loc: self.loc.clone(), r#type, msg: msg.into(), input: input.clone() });
        None
    }

    fn validate_at(&mut self, item: LocItem, kind: &Kind, value: &Value) -> Option<Value> {
        self.loc.push(item);
        let result = kind.validate(value, self);
        self.loc.pop();
        result
    }
}

impl Kind {
    /// Convert a value to its valid form, or add the errors to the state and return None.
    fn validate(&self, value: &Value, state: &mut State) -> Option<Value> {
        match self {
            Self::Str => match value {
                Value::Str(_) => Some(value.clone()),
                _ => state.fail("string_type", "Input should be a valid string", value),
            },
            Self::Bool => validate_bool(value, state),
            Self::Int { min, max, hex, .. } => validate_int(value, *min, *max, *hex, state),
            Self::Float => validate_float(value, state),
            Self::Literal(choices) => match value {
                Value::Str(text) if choices.contains(&text.as_str()) => Some(value.clone()),
                _ => {
                    let msg = format!("Input should be {}", join_choices(choices, " or "));
                    state.fail("literal_error", msg, value)
                }
            },
            Self::Optional(kind) => match value {
                Value::None => Some(Value::None),
                _ => kind.validate(value, state),
            },
            Self::List(kind) => {
                let Value::List(items) = value else {
                    return state.fail("list_type", "Input should be a valid list", value);
                };
                let mut result = Some(Vec::new());
                for (index, item) in items.iter().enumerate() {
                    let item = state.validate_at(LocItem::Index(index), kind, item);
                    result = result.zip(item).map(|(mut items, item)| {
                        items.push(item);
                        items
                    });
                }
                result.map(Value::List)
            }
            Self::StrMap => {
                let Value::Dict(items) = value else {
                    return state.fail("dict_type", "Input should be a valid dictionary", value);
                };
                let count = state.errors.len();
                for (key, item) in items {
                    state.validate_at(LocItem::Key(key.clone()), &Self::Str, item);
                }
                (state.errors.len() == count).then(|| value.clone())
            }
            Self::Model(model) => model.validate(value, state),
            Self::Union { discriminator, models } => {
                let Value::Dict(items) = value else {
                    let msg = "Input should be a valid dictionary or object to extract fields from";
                    return state.fail("model_attributes_type", msg, value);
                };
                let Some(tag) = items.get(*discriminator) else {
                    let msg = format!("Unable to extract tag using discriminator '{discriminator}'");
                    return state.fail("union_tag_not_found", msg, value);
                };
                let Some((tag, model)) = models.iter().find(|(name, _)| tag.as_str() == Some(name)) else {
                    let tag = tag.as_str().map_or_else(|| tag.to_string(), str::to_string);
                    let names: Vec<&str> = models.iter().map(|(name, _)| *name).collect();
                    let msg = format!(
                        "Input tag '{tag}' found using '{discriminator}' does not match any of the expected tags: {}",
                        join_choices(&names, ", ")
                    );
                    return state.fail("union_tag_invalid", msg, value);
                };
                state.validate_at(LocItem::Key(tag.to_string()), &Self::Model(model), value)
            }
            Self::Checked(kind, check) => {
                let valid = kind.validate(value, state)?;
                check(valid)
                    .or_else(|msg| state.fail("value_error", format!("Value error, {msg}"), value).ok_or(()))
                    .ok()
            }
        }
    }

    /// Convert a valid value to its JSON form.
    pub fn to_json(&self, value: &Value) -> Value {
        match (self, value) {
            (Self::Int { hex_json: true, .. }, Value::Int(number)) => Value::Str(format!("{number:#x}")),
            (Self::Float, Value::Int(number)) => Value::Float(number.to_f64().unwrap_or_default()),
            (Self::Optional(kind) | Self::Checked(kind, _), _) => match value {
                Value::None => Value::None,
                _ => kind.to_json(value),
            },
            (Self::List(kind), Value::List(items)) => {
                Value::List(items.iter().map(|item| kind.to_json(item)).collect())
            }
            (Self::Model(model), _) => model.to_json(value),
            (Self::Union { discriminator, models }, Value::Dict(items)) => {
                let tag = items.get(*discriminator).and_then(Value::as_str);
                match models.iter().find(|(name, _)| tag == Some(name)) {
                    Some((_, model)) => model.to_json(value),
                    None => value.clone(),
                }
            }
            _ => value.clone(),
        }
    }

    /// The type without `Optional` and `Checked`.
    pub fn unwrap_optional(&self) -> &Kind {
        match self {
            Self::Optional(kind) | Self::Checked(kind, _) => kind.unwrap_optional(),
            _ => self,
        }
    }
}

impl Field {
    /// The valid default of the field. None if a value is required.
    pub fn get_default(&self) -> Option<Value> {
        let value = self.default?();
        match self.kind {
            // The default lists leave out optional fields.
            Kind::List(_) => {
                let mut state = State::default();
                let valid = self.kind.validate(&value, &mut state);
                assert!(
                    state.errors.is_empty(),
                    "the default of {} is not valid: {:?}",
                    self.name,
                    state.errors
                );
                valid
            }
            _ => Some(value),
        }
    }
}

impl Model {
    /// The model with the default of each field, without the required fields.
    pub fn get_default(&self) -> Value {
        let items =
            self.fields.iter().filter_map(|field| Some((field.name.to_string(), field.get_default()?)));
        Value::Dict(items.collect())
    }

    /// Check a value, convert its fields to their types, and add the defaults of the missing fields.
    pub fn model_validate(&self, value: &Value) -> Result<Value, ValidationError> {
        let mut state = State::default();
        let valid = self.validate(value, &mut state);
        valid
            .filter(|_| state.errors.is_empty())
            .ok_or(ValidationError { title: self.name, errors: state.errors })
    }

    /// Convert a valid value to its JSON form, with each address as a hex string.
    pub fn to_json(&self, value: &Value) -> Value {
        let Value::Dict(items) = value else { return value.clone() };
        let to_json = |(name, item): (&String, &Value)| {
            let field = self.fields.iter().find(|field| field.name == name);
            (name.clone(), field.map_or_else(|| item.clone(), |field| field.kind.to_json(item)))
        };
        Value::Dict(items.iter().map(to_json).collect())
    }

    fn validate(&self, value: &Value, state: &mut State) -> Option<Value> {
        let Value::Dict(items) = value else {
            let msg = format!("Input should be a valid dictionary or instance of {}", self.name);
            return state.fail("model_type", msg, value);
        };
        let count = state.errors.len();
        let mut valid = IndexMap::new();
        for field in self.fields {
            let key = LocItem::Key(field.name.to_string());
            let item = match items.get(field.name) {
                Some(item) => state.validate_at(key, &field.kind, item),
                None => field.get_default().or_else(|| {
                    state.loc.push(key);
                    state.fail::<Value>("missing", "Field required", value);
                    state.loc.pop();
                    None
                }),
            };
            if let Some(item) = item {
                valid.insert(field.name.to_string(), item);
            }
        }
        for (key, item) in items {
            if !self.fields.iter().any(|field| field.name == key) {
                state.loc.push(LocItem::Key(key.clone()));
                state.fail::<Value>("extra_forbidden", "Extra inputs are not permitted", item);
                state.loc.pop();
            }
        }
        if state.errors.len() > count {
            return None;
        }
        if let Some(Err(msg)) = self.check.map(|check| check(&valid)) {
            return state.fail("value_error", format!("Value error, {msg}"), value);
        }
        Some(Value::Dict(valid))
    }
}

/// Write a list of strings in quotes, with another separator before the last string.
fn join_choices(choices: &[&str], last_separator: &str) -> String {
    let quoted: Vec<String> = choices.iter().map(|choice| format!("'{choice}'")).collect();
    match quoted.split_last() {
        Some((last, [])) => last.clone(),
        Some((last, first)) => format!("{}{last_separator}{last}", first.join(", ")),
        None => String::new(),
    }
}

fn validate_bool(value: &Value, state: &mut State) -> Option<Value> {
    let parsed = match value {
        Value::Bool(value) => Some(*value),
        Value::Str(text) => match text.to_ascii_lowercase().as_str() {
            "1" | "on" | "t" | "true" | "y" | "yes" => Some(true),
            "0" | "off" | "f" | "false" | "n" | "no" => Some(false),
            _ => None,
        },
        Value::Int(number) if number.to_i64().is_some() => match number.to_u8() {
            Some(0) => Some(false),
            Some(1) => Some(true),
            _ => None,
        },
        Value::Float(1.0) => Some(true),
        Value::Float(0.0) => Some(false),
        Value::Float(number) if number.fract() == 0.0 && is_i64(*number) => None,
        _ => return state.fail("bool_type", "Input should be a valid boolean", value),
    };
    match parsed {
        Some(parsed) => Some(Value::Bool(parsed)),
        None => {
            state.fail("bool_parsing", "Input should be a valid boolean, unable to interpret input", value)
        }
    }
}

fn is_i64(number: f64) -> bool {
    number > i64::MIN as f64 && number < i64::MAX as f64
}

fn validate_int(value: &Value, min: i128, max: i128, hex: bool, state: &mut State) -> Option<Value> {
    const TOO_BIG: &str = "Unable to parse input string as an integer, exceeded maximum size";
    let number = match value {
        Value::Str(text) if hex => match parse_hex(text) {
            Ok(number) => number,
            Err(msg) => return state.fail("value_error", format!("Value error, {msg}"), value),
        },
        Value::Int(number) => number.clone(),
        Value::Bool(value) => BigInt::from(u8::from(*value)),
        Value::Float(number) if !number.is_finite() => {
            return state.fail("finite_number", "Input should be a finite number", value);
        }
        Value::Float(number) if number.fract() != 0.0 => {
            let msg = "Input should be a valid integer, got a number with a fractional part";
            return state.fail("int_from_float", msg, value);
        }
        Value::Float(number) => match BigInt::from_f64(*number).filter(|_| is_i64(*number)) {
            Some(number) => number,
            None => return state.fail("int_parsing_size", TOO_BIG, value),
        },
        Value::Str(text) => match split_int(text) {
            Some((_, digits)) if digits.len() > MAX_INT_DIGITS && !text.contains('_') => {
                return state.fail("int_parsing_size", TOO_BIG, value);
            }
            Some((sign, digits)) if digits.len() <= MAX_INT_DIGITS => {
                let number = digits.parse().unwrap_or_else(|_| BigInt::from(0));
                if sign == "-" { -number } else { number }
            }
            _ => {
                let msg = "Input should be a valid integer, unable to parse string as an integer";
                return state.fail("int_parsing", msg, value);
            }
        },
        _ => return state.fail("int_type", "Input should be a valid integer", value),
    };
    if number < BigInt::from(min) {
        return state.fail(
            "greater_than_equal",
            format!("Input should be greater than or equal to {min}"),
            value,
        );
    }
    if number > BigInt::from(max) {
        return state.fail("less_than_equal", format!("Input should be less than or equal to {max}"), value);
    }
    Some(Value::Int(number))
}

fn validate_float(value: &Value, state: &mut State) -> Option<Value> {
    const TYPE_ERROR: &str = "Input should be a valid number";
    let number = match value {
        Value::Float(number) => *number,
        Value::Bool(value) => f64::from(u8::from(*value)),
        Value::Int(number) => match number.to_f64().filter(|number| number.is_finite()) {
            Some(number) => number,
            None => return state.fail("float_type", TYPE_ERROR, value),
        },
        Value::Str(text) => match parse_float(text) {
            Some(number) => number,
            _ => {
                let msg = "Input should be a valid number, unable to parse string as a number";
                return state.fail("float_parsing", msg, value);
            }
        },
        _ => return state.fail("float_type", TYPE_ERROR, value),
    };
    if !number.is_finite() {
        return state.fail("finite_number", "Input should be a finite number", value);
    }
    if number < 0.0 {
        return state.fail("greater_than_equal", "Input should be greater than or equal to 0", value);
    }
    Some(Value::Float(number))
}

/// Get the sign and the digits of a decimal integer. It can have single underscores between its digits, and zeros after a point.
///
/// Returns None if the string has another form.
fn split_int(text: &str) -> Option<(&str, String)> {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^([+-]?)(?:0[0_]*)?([1-9][0-9]*(?:_[0-9]+)*|0)(?:\.0+)?$").expect("valid pattern")
    });
    let groups = NUMBER.captures(text.trim())?;
    let (sign, digits) = (groups.get(1)?.as_str(), groups.get(2)?.as_str());
    Some((sign, digits.replace('_', "")))
}

fn parse_float(text: &str) -> Option<f64> {
    if let Ok(number) = text.trim().parse() {
        return Some(number);
    }
    let misplaced = text.starts_with('_') || text.ends_with('_') || text.contains("__");
    text.replace('_', "").parse().ok().filter(|_| !misplaced)
}

/// Parse a hex string, such as "0x400000". JSON has no hex numbers, so a config file gives an address as a string.
fn parse_hex(text: &str) -> Result<BigInt, String> {
    if !text.to_lowercase().starts_with("0x") {
        return Err(format!(
            "{} is not a hex number: use a JSON number, or a string that starts with 0x",
            repr_str(text)
        ));
    }
    crate::pyutil::parse_int(text, 16).map_err(|error| error.to_string())
}

/// A type that a valid config value converts to. `from_value` gets only values that the schema accepted.
pub trait ConfigValue {
    fn to_value(&self) -> Value;
    fn from_value(value: &Value) -> Self;
}

/// Stop at a value that the schema should not have accepted.
fn reject(value: &Value) -> ! {
    panic!("the config schema accepted {value} for a field of another type")
}

impl ConfigValue for String {
    fn to_value(&self) -> Value {
        Value::Str(self.clone())
    }

    fn from_value(value: &Value) -> Self {
        value.as_str().unwrap_or_else(|| reject(value)).to_string()
    }
}

impl ConfigValue for bool {
    fn to_value(&self) -> Value {
        Value::Bool(*self)
    }

    fn from_value(value: &Value) -> Self {
        if let Value::Bool(value) = value { *value } else { reject(value) }
    }
}

impl ConfigValue for f64 {
    fn to_value(&self) -> Value {
        Value::Float(*self)
    }

    fn from_value(value: &Value) -> Self {
        match value {
            Value::Float(number) => *number,
            Value::Int(number) => number.to_f64().unwrap_or_else(|| reject(value)),
            _ => reject(value),
        }
    }
}

macro_rules! impl_config_int {
    ($($type:ty => $convert:ident),*) => {$(
        impl ConfigValue for $type {
            fn to_value(&self) -> Value {
                Value::Int(BigInt::from(*self))
            }

            fn from_value(value: &Value) -> Self {
                if let Value::Int(number) = value { number.$convert().unwrap_or_else(|| reject(value)) } else { reject(value) }
            }
        }
    )*};
}

impl_config_int!(i64 => to_i64, u64 => to_u64, i128 => to_i128);

impl<T: ConfigValue> ConfigValue for Option<T> {
    fn to_value(&self) -> Value {
        self.as_ref().map_or(Value::None, T::to_value)
    }

    fn from_value(value: &Value) -> Self {
        (*value != Value::None).then(|| T::from_value(value))
    }
}

impl<T: ConfigValue> ConfigValue for Vec<T> {
    fn to_value(&self) -> Value {
        Value::List(self.iter().map(T::to_value).collect())
    }

    fn from_value(value: &Value) -> Self {
        if let Value::List(items) = value { items.iter().map(T::from_value).collect() } else { reject(value) }
    }
}

impl<T: ConfigValue> ConfigValue for IndexMap<String, T> {
    fn to_value(&self) -> Value {
        Value::Dict(self.iter().map(|(key, item)| (key.clone(), item.to_value())).collect())
    }

    fn from_value(value: &Value) -> Self {
        let items = value.as_dict().unwrap_or_else(|| reject(value));
        items.iter().map(|(key, item)| (key.clone(), T::from_value(item))).collect()
    }
}

/// The field name without the prefix of a raw identifier.
pub const fn strip_raw_prefix(name: &'static str) -> &'static str {
    match name.as_bytes() {
        [b'r', b'#', ..] => name.split_at(2).1,
        _ => name,
    }
}

/// Define a config struct and its schema `MODEL`.
///
/// Each field has the form `name: type = kind, [default], "description";`, with the default `[required]` if the
/// config must give a value. `if check` after the name adds a check of the fields together.
#[macro_export]
macro_rules! config_model {
    ($(#[$meta:meta])* pub struct $name:ident $(if $check:ident)? {
        $($field:ident: $type:ty = $kind:expr, [$($default:tt)+], $description:literal;)+
    }) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq)]
        pub struct $name { $(#[doc = $description] pub $field: $type),+ }

        impl $name {
            pub const MODEL: $crate::config::schema::Model = $crate::config::schema::Model {
                name: stringify!($name),
                fields: &[$($crate::config::schema::Field {
                    name: $crate::config::schema::strip_raw_prefix(stringify!($field)),
                    kind: $kind,
                    default: $crate::config_model!(@default $($default)+),
                    description: $description,
                }),+],
                check: $crate::config_model!(@check $($check)?),
            };
        }

        impl $crate::config::schema::ConfigValue for $name {
            fn to_value(&self) -> $crate::pyutil::Value {
                let items = [$((
                    $crate::config::schema::strip_raw_prefix(stringify!($field)),
                    $crate::config::schema::ConfigValue::to_value(&self.$field),
                )),+];
                $crate::pyutil::Value::from(items)
            }

            fn from_value(value: &$crate::pyutil::Value) -> Self {
                let get = |name| value.as_dict().and_then(|items| items.get(name)).unwrap_or(&$crate::pyutil::Value::None);
                Self { $($field: $crate::config::schema::ConfigValue::from_value(
                    get($crate::config::schema::strip_raw_prefix(stringify!($field))),
                )),+ }
            }
        }
    };
    (@default required) => { None };
    (@default $default:expr) => { Some(|| $crate::pyutil::Value::from($default)) };
    (@check) => { None };
    (@check $check:ident) => { Some($check) };
}
