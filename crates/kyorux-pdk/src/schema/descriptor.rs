//! Shared handling of Kong JSON schema descriptors.

use std::collections::BTreeMap;

use serde_json::{Map, Value, json};
use uuid::Uuid;

pub fn fields(schema: &Value) -> impl Iterator<Item = (&str, &Value)> {
    field_definitions(schema, "fields")
}

pub fn field_definitions<'a>(
    schema: &'a Value,
    category: &str,
) -> impl Iterator<Item = (&'a str, &'a Value)> + use<'a> {
    schema[category]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|field| {
            field
                .as_object()
                .into_iter()
                .flatten()
                .map(|(key, value)| (key.as_str(), value))
        })
}

pub fn field<'a>(schema: &'a Value, name: &str) -> Option<&'a Value> {
    fields(schema).find_map(|(key, value)| (key == name).then_some(value))
}

pub fn populate(value: Option<&Value>, spec: &Value) -> Value {
    populate_field(value, spec, true)
}

fn populate_field(value: Option<&Value>, spec: &Value, snapshot: bool) -> Value {
    let value = value.or_else(|| spec.get("default"));
    match (spec["type"].as_str(), value) {
        (_, Some(Value::Null)) => Value::Null,
        (Some("integer"), Some(Value::Number(number))) if number.is_f64() => {
            let n = number.as_f64().unwrap();
            if n.fract() == 0.0 && n >= i64::MIN as f64 && n < -(i64::MIN as f64) {
                json!(n as i64)
            } else {
                json!(number)
            }
        }
        (Some("record"), Some(Value::Object(map))) => {
            let mut result = map.clone();
            for (name, field) in fields(spec) {
                // Keep native defaults out of shared plugin configuration.
                if snapshot
                    && field["rust_only"] == true
                    && map.get(name).is_none_or(Value::is_null)
                {
                    result.remove(name);
                    continue;
                }
                let value = populate_field(map.get(name), field, snapshot);
                if snapshot
                    || !value.is_null()
                    || map.contains_key(name)
                    || field.get("default").is_some()
                {
                    result.insert(name.to_owned(), value);
                }
            }
            Value::Object(result)
        }
        (Some("record"), None) if spec["required"] == true => {
            populate_field(Some(&json!({})), spec, snapshot)
        }
        (Some("array" | "set"), Some(Value::Array(items))) => {
            let mut items: Vec<_> = items
                .iter()
                .map(|item| populate_field(Some(item), &spec["elements"], snapshot))
                .collect();
            if spec["type"] == "set" {
                let mut seen = std::collections::HashSet::new();
                items.retain(|item| seen.insert(item.clone()));
            }
            Value::Array(items)
        }
        (Some("array" | "set"), Some(Value::Object(map))) if !snapshot && map.is_empty() => {
            Value::Array(Vec::new())
        }
        (Some("map"), Some(Value::Object(map))) if !snapshot => Value::Object(
            map.iter()
                .map(|(key, value)| {
                    (
                        key.clone(),
                        populate_field(Some(value), &spec["values"], false),
                    )
                })
                .collect(),
        ),
        (_, Some(value)) => value.clone(),
        _ => Value::Null,
    }
}

pub fn sensitive(spec: &Value) -> bool {
    spec["encrypted"] == true || spec["referenceable"] == true
}

fn contains_sensitive(spec: &Value) -> bool {
    sensitive(spec)
        || fields(spec).any(|(_, child)| contains_sensitive(child))
        || ["elements", "keys", "values"]
            .iter()
            .any(|key| spec.get(key).is_some_and(contains_sensitive))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Sensitivity {
    Ignore,
    Public,
    Private,
}

impl Sensitivity {
    fn enter(self, spec: &Value) -> Self {
        if self == Self::Public && sensitive(spec) {
            Self::Private
        } else {
            self
        }
    }
}

pub fn record_errors(input: &Value, schema: &Value, stop_on_unknown: bool) -> Map<String, Value> {
    record_errors_with(input, schema, stop_on_unknown, false, Sensitivity::Ignore)
}

pub fn folder_record_errors(input: &Value, schema: &Value) -> Map<String, Value> {
    let errors = record_errors_with(
        input,
        schema,
        false,
        false,
        Sensitivity::Public.enter(schema),
    );
    if sensitive(schema) && errors.keys().any(|name| field(schema, name).is_none()) {
        Map::from_iter([("@entity".to_owned(), json!("invalid record"))])
    } else {
        errors
    }
}

fn record_errors_with(
    input: &Value,
    schema: &Value,
    stop_on_unknown: bool,
    runtime: bool,
    sensitivity: Sensitivity,
) -> Map<String, Value> {
    let Some(input) = input.as_object() else {
        return Map::new();
    };
    let shorthand = (!runtime).then(|| field_definitions(schema, "shorthand_fields"));
    let known: BTreeMap<_, _> = fields(schema)
        .chain(shorthand.into_iter().flatten())
        .collect();
    if known.is_empty() && schema.get("fields").is_none() {
        return Map::new();
    }
    let mut errors: Map<_, _> = input
        .keys()
        .filter(|name| !known.contains_key(name.as_str()))
        .map(|name| (name.clone(), json!("unknown field")))
        .collect();
    if stop_on_unknown && !errors.is_empty() {
        return errors;
    }
    errors.extend(known.into_iter().filter_map(|(name, spec)| {
        let error = match input.get(name) {
            None if spec["required"] == true
                && spec.get("default").is_none()
                && spec["auto"] != true
                && (runtime || spec["type"] != "record") =>
            {
                Some(json!("required field missing"))
            }
            Some(value) => value_error(value, spec, runtime, sensitivity),
            None => None,
        };
        error.map(|error| (name.into(), error))
    }));
    errors
}

fn value_error(
    value: &Value,
    spec: &Value,
    runtime: bool,
    sensitivity: Sensitivity,
) -> Option<Value> {
    let sensitivity = sensitivity.enter(spec);
    let private = sensitivity == Sensitivity::Private;
    let private_constraint =
        || private || (sensitivity == Sensitivity::Public && contains_sensitive(spec));
    if spec.get("eq").is_some_and(|expected| expected != value) {
        return Some(if spec["eq"].is_null() {
            json!("value must be null")
        } else if private_constraint() {
            json!("invalid value")
        } else {
            json!(format!("value must be {}", spec["eq"]))
        });
    }
    if value.is_null() {
        return (spec["required"] == true).then(|| json!("required field missing"));
    }
    let kind = spec["type"].as_str().unwrap_or("");
    let valid_type = match kind {
        "string" => value.is_string(),
        "integer" => value.as_f64().is_some_and(|value| value.fract() == 0.0),
        "number" => value.is_number(),
        "boolean" => value.is_boolean(),
        "array" | "set" => value.is_array() || value.as_object().is_some_and(Map::is_empty),
        "record" | "map" | "foreign" => value.is_object(),
        _ => true,
    };
    if !valid_type {
        return Some(json!(format!(
            "expected {}",
            match kind {
                "integer" | "array" => format!("an {kind}"),
                "foreign" => "a table".to_owned(),
                kind => format!("a {kind}"),
            }
        )));
    }
    if spec["uuid"] == true
        && !value
            .as_str()
            .is_some_and(|id| id.len() == 36 && Uuid::parse_str(id).is_ok())
    {
        return Some(json!("expected a valid UUID"));
    }
    if let Some(choices) = spec["one_of"].as_array()
        && !choices.contains(value)
    {
        if private_constraint() {
            return Some(json!("invalid value"));
        }
        let choices = choices
            .iter()
            .map(|value| {
                value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned)
            })
            .collect::<Vec<_>>()
            .join(", ");
        return Some(json!(format!("expected one of: {choices}")));
    }
    if let (Some(bounds), Some(number)) = (spec["between"].as_array(), value.as_f64())
        && let [min, max] = bounds.as_slice()
        && (min.as_f64().is_some_and(|min| number < min)
            || max.as_f64().is_some_and(|max| number > max))
    {
        return Some(if private {
            json!("value out of range")
        } else {
            json!(format!("value should be between {min} and {max}"))
        });
    }
    if runtime {
        if let (Some(number), Some(limit)) = (value.as_f64(), spec["gt"].as_f64())
            && number <= limit
        {
            return Some(json!(format!("value must be greater than {limit}")));
        }
        if let (Some(text), Some(prefix)) = (value.as_str(), spec["starts_with"].as_str())
            && !text.starts_with(prefix)
        {
            return Some(json!("value does not satisfy starts_with"));
        }
        // Lua counts bytes for strings and entries for maps and sequences.
        let len = match value {
            Value::String(s) => Some(s.len()),
            Value::Array(items) => Some(items.len()),
            Value::Object(map) if matches!(kind, "array" | "set" | "map") => Some(map.len()),
            _ => None,
        };
        if let Some(len) = len.map(|len| len as u64) {
            for rule in ["len_eq", "len_min", "len_max"] {
                let Some(bound) = spec[rule].as_u64() else {
                    continue;
                };
                let valid = match rule {
                    "len_eq" => len == bound,
                    "len_min" => len >= bound,
                    _ => len <= bound,
                };
                if !valid {
                    return Some(json!(format!("length does not satisfy {rule} ({bound})")));
                }
            }
        }
    }
    if let Some(string) = value.as_str()
        && string.is_empty()
        && spec["len_min"] != 0
    {
        return Some(json!("length must be at least 1"));
    }
    match kind {
        "record" => {
            let errors = record_errors_with(value, spec, false, runtime, sensitivity);
            if private && errors.keys().any(|name| field(spec, name).is_none()) {
                Some(json!("invalid record"))
            } else {
                (!errors.is_empty()).then_some(Value::Object(errors))
            }
        }
        "foreign" => match value.get("id") {
            None => Some(json!({"id": "missing primary key"})),
            Some(Value::Null) => Some(json!({"id": "required field missing"})),
            Some(Value::String(id)) if id.len() == 36 && Uuid::parse_str(id).is_ok() => None,
            Some(Value::String(_)) => Some(json!({"id": "expected a valid UUID"})),
            Some(_) => Some(json!({"id": "expected a string"})),
        },
        "array" | "set" => {
            let errors: Vec<_> = value
                .as_array()
                .into_iter()
                .flatten()
                .map(|item| {
                    value_error(item, &spec["elements"], runtime, sensitivity)
                        .unwrap_or(Value::Null)
                })
                .collect();
            let last = errors.iter().rposition(|error| !error.is_null())?;
            Some(Value::Array(errors.into_iter().take(last + 1).collect()))
        }
        "map" if runtime => {
            let errors: Map<_, _> = value
                .as_object()?
                .iter()
                .filter_map(|(key, value)| {
                    value_error(
                        &Value::String(key.clone()),
                        &spec["keys"],
                        runtime,
                        sensitivity,
                    )
                    .or_else(|| value_error(value, &spec["values"], runtime, sensitivity))
                    .map(|error| (key.clone(), error))
                })
                .collect();
            if errors.is_empty() {
                None
            } else if sensitivity.enter(&spec["keys"]) == Sensitivity::Private {
                Some(json!("invalid map entry"))
            } else {
                Some(Value::Object(errors))
            }
        }
        _ => None,
    }
}

/// Fill defaults without resolving vault references or adding absent optional fields.
pub fn populate_plugin_config(value: Option<&Value>, spec: &Value) -> Value {
    let empty = json!({});
    populate_field(
        value
            .filter(|value| !value.is_null())
            .or_else(|| spec.get("default"))
            .or(Some(&empty)),
        spec,
        false,
    )
}

/// Prepare runtime config without materializing absent optional fields as null.
pub fn runtime_config(input: &Value, spec: &Value) -> Result<Value, Vec<crate::ConfigError>> {
    if !input.is_null() && !input.is_object() {
        return Err(vec![crate::ConfigError::new("config", "expected a record")]);
    }
    let mut config = populate_plugin_config(Some(input), spec);

    fn resolve(
        value: &mut Value,
        spec: &Value,
        path: &str,
        errors: &mut Vec<crate::ConfigError>,
        private: bool,
    ) {
        let private = private || sensitive(spec);
        match (value, spec["type"].as_str()) {
            (Value::String(value), _) if spec["referenceable"] == true => {
                match crate::vault::resolve(std::mem::take(value)) {
                    Ok(secret) => *value = secret,
                    Err(error) => errors.push(crate::ConfigError::new(path, error)),
                }
            }
            (Value::Object(record), Some("record")) => {
                for (field, spec) in fields(spec) {
                    if let Some(value) = record.get_mut(field) {
                        resolve(value, spec, &format!("{path}.{field}"), errors, private);
                    }
                }
            }
            (Value::Array(items), Some("array" | "set")) => {
                for (index, item) in items.iter_mut().enumerate() {
                    resolve(
                        item,
                        &spec["elements"],
                        &format!("{path}[{index}]"),
                        errors,
                        private,
                    );
                }
            }
            (Value::Object(map), Some("map")) => {
                for (key, value) in map {
                    if private || sensitive(&spec["keys"]) {
                        resolve(value, &spec["values"], path, errors, private);
                    } else {
                        resolve(
                            value,
                            &spec["values"],
                            &format!("{path}.{key}"),
                            errors,
                            private,
                        );
                    }
                }
            }
            _ => {}
        }
    }

    fn flatten(value: Value, path: &str, output: &mut Vec<crate::ConfigError>) {
        match value {
            Value::String(message) => output.push(crate::ConfigError::new(path, message)),
            Value::Array(items) => {
                for (index, item) in items.into_iter().enumerate() {
                    flatten(item, &format!("{path}[{index}]"), output);
                }
            }
            Value::Object(fields) => {
                for (name, value) in fields {
                    flatten(value, &format!("{path}.{name}"), output);
                }
            }
            _ => {}
        }
    }

    let mut errors = Vec::new();
    resolve(&mut config, spec, "config", &mut errors, false);
    let config_errors = value_error(&config, spec, true, Sensitivity::Public);
    if let Some(config_errors) = config_errors {
        let start = errors.len();
        flatten(config_errors, "config", &mut errors);
        let (vault, schema) = errors.split_at_mut(start);
        for error in schema {
            if vault.iter().any(|other| other.path == error.path) {
                error.message.clear();
            }
        }
        errors.retain(|error| !error.message.is_empty());
    }
    if errors.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_validation_masks_sensitive_schema_values_and_map_keys() {
        let spec = json!({"type":"record", "fields":[
            {"key":{"type":"string","referenceable":true,"one_of":["secret-choice"]}},
            {"map":{"type":"map","keys":{"type":"string","encrypted":true},
                "values":{"type":"boolean"}}}
        ]});
        let config = json!({"key":"unexpected","map":{"secret-map-key":"not-a-boolean"}});
        assert_eq!(folder_record_errors(&config, &spec)["key"], "invalid value");
        let errors = runtime_config(&config, &spec).unwrap_err();
        assert_eq!(errors[0].path, "config.key");
        assert_eq!(errors[0].message, "invalid value");
        assert_eq!(errors[1].path, "config.map");
        assert_eq!(errors[1].message, "invalid map entry");
    }

    #[test]
    fn folder_validation_masks_sensitive_record_choices_and_unknown_keys() {
        let spec = json!({"type":"record", "fields":[
            {"choice":{"type":"record", "fields":[
                {"secret":{"type":"string","encrypted":true}}
            ], "one_of":[{"secret":"secret-choice"}]}},
            {"private":{"type":"record","encrypted":true,"fields":[]}}
        ]});
        let config = json!({"choice":{"secret":"wrong"},"private":{"secret-key":"value"}});
        let errors = folder_record_errors(&config, &spec);
        assert_eq!(errors["choice"], "invalid value");
        assert_eq!(errors["private"], "invalid record");
    }
}

#[test]
fn folder_schema_constraints() {
    for (rule, bad, good) in [
        (json!({"type":"integer","gt":0}), json!(0), json!(1)),
        (json!({"type":"string","len_eq":2}), json!("a"), json!("é")),
        (
            json!({"type":"array","elements":{"type":"integer"},"len_min":1}),
            json!([]),
            json!([1]),
        ),
        (json!({"type":"string","len_max":1}), json!("é"), json!("a")),
        (
            json!({"type":"string","starts_with":"x"}),
            json!("abc"),
            json!("xyz"),
        ),
        (
            json!({"type":"string","one_of":["x"]}),
            json!("a"),
            json!("x"),
        ),
    ] {
        let spec = json!({"type":"record","fields":[{"item":rule}]});
        assert!(
            runtime_config(&json!({"item":bad}), &spec).is_err(),
            "{spec}"
        );
        assert!(
            runtime_config(&json!({"item":good}), &spec).is_ok(),
            "{spec}"
        );
    }
}
