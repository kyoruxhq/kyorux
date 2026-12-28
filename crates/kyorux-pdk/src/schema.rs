//! Helpers to validate a plugin `config` the way Kong schemas do: defaults,
//! type errors with Kong's messages, and rejection of unknown fields.

pub mod descriptor;

use std::collections::HashSet;

use serde_json::{Map, Value};

use crate::ConfigError;

/// Which defaults hardened by Kyorux apply (`kyorux_plugin_defaults`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DefaultsProfile {
    /// Kyorux secure defaults.
    #[default]
    Kyorux,
    /// Kong 3.9.4 defaults, for migrations.
    Kong,
}

impl DefaultsProfile {
    /// `kong.kyorux.defaults.pick(kyorux_value, kong_value)`.
    pub fn pick<T>(self, kyorux: T, kong: T) -> T {
        match self {
            Self::Kyorux => kyorux,
            Self::Kong => kong,
        }
    }
}

pub const ERR_REQUIRED: &str = "required field missing";
pub const ERR_UNKNOWN: &str = "unknown field";

/// Reads fields of a `config` record, collecting every error.
pub struct ConfigReader<'a> {
    obj: Option<&'a Map<String, Value>>,
    prefix: &'static str,
    seen: HashSet<&'static str>,
    errors: Vec<ConfigError>,
}

impl<'a> ConfigReader<'a> {
    /// `config` may be `null` (all defaults). Error paths start with `config.`.
    pub fn new(config: &'a Value) -> Self {
        let mut reader = Self {
            obj: None,
            prefix: "config",
            seen: HashSet::new(),
            errors: Vec::new(),
        };
        match config {
            Value::Object(m) => reader.obj = Some(m),
            Value::Null => {}
            _ => reader
                .errors
                .push(ConfigError::new("config", "expected a record")),
        }
        reader
    }

    fn path(&self, field: &str) -> String {
        format!("{}.{field}", self.prefix)
    }

    /// Records an error for `field`, or for the whole config if it is empty.
    pub fn error(&mut self, field: &str, msg: impl Into<String>) {
        let path = if field.is_empty() {
            self.prefix.to_owned()
        } else {
            self.path(field)
        };
        self.errors.push(ConfigError::new(path, msg));
    }

    /// Reads a field for custom validation, including an explicit null.
    pub fn value(&mut self, field: &'static str) -> Option<&'a Value> {
        self.seen.insert(field);
        self.obj?.get(field)
    }

    fn get(&mut self, field: &'static str) -> Option<&'a Value> {
        self.value(field).filter(|v| !v.is_null())
    }

    /// Boolean field. With `default = None` the field is optional.
    pub fn bool(&mut self, field: &'static str, default: Option<bool>) -> Option<bool> {
        match self.get(field) {
            None => default,
            Some(Value::Bool(b)) => Some(*b),
            Some(_) => {
                self.error(field, "expected a boolean");
                default
            }
        }
    }

    /// Optional string field.
    pub fn opt_string(&mut self, field: &'static str) -> Option<String> {
        match self.get(field) {
            None => None,
            Some(Value::String(s)) => Some(s.clone()),
            Some(_) => {
                self.error(field, "expected a string");
                None
            }
        }
    }

    /// Only for fields marked referenceable in the Lua schema.
    pub fn referenceable(&mut self, field: &'static str) -> Option<String> {
        let value = self.opt_string(field)?;
        self.resolve_reference(field, value)
    }

    /// Resolve a referenceable map value or array element before validating it.
    pub fn resolve_reference(&mut self, field: &str, value: String) -> Option<String> {
        crate::vault::resolve(value)
            .map_err(|e| self.error(field, e))
            .ok()
    }

    /// Optional number field.
    pub fn opt_number(&mut self, field: &'static str) -> Option<f64> {
        match self.get(field) {
            None => None,
            Some(Value::Number(n)) => n.as_f64(),
            Some(_) => {
                self.error(field, "expected a number");
                None
            }
        }
    }

    /// String field with a default; a missing value uses the default.
    pub fn string(&mut self, field: &'static str, default: &str) -> String {
        self.opt_string(field).unwrap_or_else(|| default.to_owned())
    }

    /// Array of strings, each checked with `validate`. A missing value uses
    /// `default`; with no default the field is required.
    pub fn string_array(
        &mut self,
        field: &'static str,
        default: Option<&[&str]>,
        validate: impl Fn(&str) -> Result<(), String>,
    ) -> Vec<String> {
        let Some(v) = self.get(field) else {
            return match default {
                Some(d) => d.iter().map(|s| (*s).to_owned()).collect(),
                None => {
                    self.error(field, ERR_REQUIRED);
                    Vec::new()
                }
            };
        };
        let Value::Array(items) = v else {
            self.error(field, "expected an array");
            return Vec::new();
        };
        let mut out = Vec::with_capacity(items.len());
        for (i, item) in items.iter().enumerate() {
            let item_path = format!("{field}[{i}]");
            match item {
                Value::String(s) => match validate(s) {
                    Ok(()) => out.push(s.clone()),
                    Err(e) => self.error(&item_path, e),
                },
                _ => self.error(&item_path, "expected a string"),
            }
        }
        out
    }

    /// Ends validation: reports unknown fields and returns all errors.
    pub fn finish(mut self) -> Result<(), Vec<ConfigError>> {
        if let Some(obj) = self.obj {
            let mut unknown: Vec<&String> = obj
                .keys()
                .filter(|k| !self.seen.contains(k.as_str()))
                .collect();
            unknown.sort();
            for k in unknown {
                let path = self.path(k);
                self.errors.push(ConfigError::new(path, ERR_UNKNOWN));
            }
        }
        if self.errors.is_empty() {
            Ok(())
        } else {
            Err(self.errors)
        }
    }
}

/// `typedefs.header_name` validator (`kong/tools/http.lua`).
pub fn validate_header_name(name: &str) -> Result<(), String> {
    if name.is_empty() {
        return Err("no header name provided".into());
    }
    if name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        Ok(())
    } else {
        Err(format!(
            "bad header name '{name}', allowed characters are A-Z, a-z, 0-9, '_', and '-'"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn defaults_types_and_unknown_fields() {
        let cfg = json!({"a": true, "b": "x", "names": ["ok", "bad name", 3], "zzz": 1});
        let mut r = ConfigReader::new(&cfg);
        assert_eq!(r.bool("a", Some(false)), Some(true));
        assert_eq!(r.bool("missing", Some(true)), Some(true));
        assert_eq!(r.bool("b", Some(false)), Some(false));
        let names = r.string_array("names", None, validate_header_name);
        assert_eq!(names, vec!["ok"]);
        let errs = r.finish().unwrap_err();
        let paths: Vec<_> = errs
            .iter()
            .map(|e| (e.path.as_str(), e.message.as_str()))
            .collect();
        assert_eq!(
            paths,
            vec![
                ("config.b", "expected a boolean"),
                (
                    "config.names[1]",
                    "bad header name 'bad name', allowed characters are A-Z, a-z, 0-9, '_', and '-'"
                ),
                ("config.names[2]", "expected a string"),
                ("config.zzz", ERR_UNKNOWN),
            ]
        );
    }

    #[test]
    fn null_config_uses_defaults() {
        let mut r = ConfigReader::new(&Value::Null);
        assert_eq!(
            r.string_array("k", Some(&["apikey"]), validate_header_name),
            vec!["apikey"]
        );
        assert!(r.finish().is_ok());
    }
}
