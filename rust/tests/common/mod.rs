//! Helpers of the integration tests that run code through the `Speakeasy` object.
use speakeasy::{pyutil::json, speakeasy::ConfigSource};

/// Get the configuration of the tests, with `limits` replaced as `limits` says.
pub fn get_config(limits: &[(&str, f64)]) -> ConfigSource {
    let mut config: serde_json::Value =
        serde_json::from_str(include_str!("../../../tests/test.json")).unwrap();
    for (name, value) in limits {
        config["limits"][name] = if value.fract() == 0.0 { (*value as u64).into() } else { (*value).into() };
    }
    ConfigSource::Dict(json::loads(&config.to_string()).unwrap())
}

pub fn decode_hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|index| u8::from_str_radix(&text[index..index + 2], 16).unwrap()).collect()
}
