use std::path::Path;
use std::{fmt, fs};

use serde::de::{Deserialize, Deserializer, EnumAccess, MapAccess, SeqAccess, Visitor, value};
use serde_json::Value;
use serde_norway::Value as Yaml;

use crate::{Config, ConfigErrors, RouterFlavor, validate};

pub(super) fn from_file(path: &Path, flavor: RouterFlavor) -> Result<Config, ConfigErrors> {
    let result = fs::read_to_string(path).map_err(|error| {
        let mut errors = ConfigErrors::default();
        errors.push("$", format!("cannot read {}: {error}", path.display()));
        errors
    })?;
    parse(
        &result,
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("json")),
        flavor,
    )
}

pub(super) fn parse(
    input: &str,
    force_json: bool,
    flavor: RouterFlavor,
) -> Result<Config, ConfigErrors> {
    parse_config(input, force_json, flavor, false)
}

pub(super) fn parse_config(
    input: &str,
    force_json: bool,
    flavor: RouterFlavor,
    protected_key_auth: bool,
) -> Result<Config, ConfigErrors> {
    let mut errors = ConfigErrors::default();
    let Some(value) = document(input, force_json, &mut errors) else {
        return Err(errors);
    };
    let config = validate::normalize(value, &mut errors, flavor, protected_key_auth);
    if errors.0.is_empty() {
        Ok(config)
    } else {
        Err(errors)
    }
}

pub(super) fn document(input: &str, force_json: bool, errors: &mut ConfigErrors) -> Option<Value> {
    let input = input.strip_prefix('\u{feff}').unwrap_or(input);
    let json = (force_json || input.trim_start().starts_with(['{', '[']))
        .then(|| serde_json::from_str::<Value>(input));
    match json {
        Some(Ok(value)) => Some(value),
        Some(Err(error)) if force_json => {
            errors.push(
                "$",
                format!(
                    "invalid JSON at line {}, column {}",
                    error.line(),
                    error.column()
                ),
            );
            None
        }
        _ => match serde_norway::from_str::<YamlNode>(input) {
            Ok(YamlNode(value)) => Some(into_json(value, "$", errors)),
            Err(error) => {
                // Parser messages can include values from the config, including secrets.
                let message = error.location().map_or_else(
                    || "invalid YAML".to_owned(),
                    |location| {
                        format!(
                            "invalid YAML at line {}, column {}",
                            location.line(),
                            location.column()
                        )
                    },
                );
                errors.push("$", message);
                None
            }
        },
    }
}

pub(super) fn field_path(parent: &str, field: &str) -> String {
    if !field.is_empty()
        && field
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
    {
        if parent == "$" {
            return field.to_owned();
        }
        return format!("{parent}.{field}");
    }
    let quoted = Value::String(field.to_owned());
    format!("{parent}[{quoted}]")
}

// lyaml assigns mapping entries in input order. Use the same rule at every
// depth while retaining serde_norway's scalar, tag and alias parsing.
struct YamlNode(Yaml);

impl<'de> Deserialize<'de> for YamlNode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(YamlVisitor)
    }
}

struct YamlVisitor;

impl<'de> Visitor<'de> for YamlVisitor {
    type Value = YamlNode;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a YAML value")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut entries: A) -> Result<YamlNode, A::Error> {
        let mut map = serde_norway::Mapping::new();
        let mut merges = Vec::new();
        while let Some((YamlNode(key), YamlNode(value))) = entries.next_entry()? {
            if matches!(&key, Yaml::String(key) if key == "<<") {
                merges.push(value);
            } else {
                map.insert(key, value);
            }
        }
        // lyaml applies every merge in order. An earlier merge supplies a
        // key only when an explicit entry or earlier merge has not set it.
        if merges.len() > 1 {
            let mut mappings = Vec::new();
            for merge in merges {
                match merge {
                    Yaml::Sequence(sequence) => mappings.extend(sequence),
                    mapping => mappings.push(mapping),
                }
            }
            map.insert(Yaml::String("<<".into()), Yaml::Sequence(mappings));
        } else if let Some(merge) = merges.pop() {
            map.insert(Yaml::String("<<".into()), merge);
        }
        Ok(YamlNode(Yaml::Mapping(map)))
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut items: A) -> Result<YamlNode, A::Error> {
        let mut sequence = Vec::new();
        while let Some(YamlNode(item)) = items.next_element()? {
            sequence.push(item);
        }
        Ok(YamlNode(Yaml::Sequence(sequence)))
    }

    fn visit_enum<A: EnumAccess<'de>>(self, tag: A) -> Result<YamlNode, A::Error> {
        Yaml::deserialize(value::EnumAccessDeserializer::new(tag)).map(YamlNode)
    }

    fn visit_str<E>(self, value: &str) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::String(value.to_owned())))
    }

    fn visit_bool<E>(self, value: bool) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::Bool(value)))
    }

    fn visit_i64<E>(self, value: i64) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::Number(value.into())))
    }

    fn visit_u64<E>(self, value: u64) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::Number(value.into())))
    }

    fn visit_f64<E>(self, value: f64) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::Number(value.into())))
    }

    fn visit_unit<E>(self) -> Result<YamlNode, E> {
        Ok(YamlNode(Yaml::Null))
    }
}

fn into_json(node: Yaml, path: &str, errors: &mut ConfigErrors) -> Value {
    match node {
        Yaml::Mapping(mut map) => {
            let merge = map.remove("<<");
            let mut object: serde_json::Map<String, Value> = map
                .into_iter()
                .filter_map(|(key, value)| {
                    let Yaml::String(key) = key else {
                        errors.push(path, "expected string mapping keys");
                        return None;
                    };
                    let value = into_json(value, &field_path(path, &key), errors);
                    Some((key, value))
                })
                .collect();
            if let Some(merge) = merge {
                let path = field_path(path, "<<");
                match merge {
                    Yaml::Sequence(list) => {
                        for (index, item) in list.into_iter().enumerate() {
                            merge_mapping(&mut object, item, &format!("{path}[{index}]"), errors);
                        }
                    }
                    item => merge_mapping(&mut object, item, &path, errors),
                }
            }
            Value::Object(object)
        }
        Yaml::Sequence(list) => Value::Array(
            list.into_iter()
                .enumerate()
                .map(|(index, item)| into_json(item, &format!("{path}[{index}]"), errors))
                .collect(),
        ),
        Yaml::Tagged(_) => {
            errors.push(path, "custom YAML tags are unsupported");
            Value::Null
        }
        Yaml::Number(number) => {
            if let Some(value) = number.as_u64() {
                Value::from(value)
            } else if let Some(value) = number.as_i64() {
                Value::from(value)
            } else if let Some(value) = number.as_f64().filter(|value| value.is_finite()) {
                Value::from(value)
            } else {
                errors.push(path, "expected a finite number");
                Value::Null
            }
        }
        Yaml::Bool(value) => Value::Bool(value),
        Yaml::String(value) => Value::String(value),
        Yaml::Null => Value::Null,
    }
}

fn merge_mapping(
    object: &mut serde_json::Map<String, Value>,
    merge: Yaml,
    path: &str,
    errors: &mut ConfigErrors,
) {
    if let Yaml::Mapping(_) = &merge
        && let Value::Object(entries) = into_json(merge, path, errors)
    {
        for (key, value) in entries {
            object.entry(key).or_insert(value);
        }
    } else {
        errors.push(path, "expected a mapping to merge");
    }
}

#[cfg(test)]
mod tests {
    use super::parse;

    #[test]
    fn json_files_require_json() {
        let error = parse("_format_version: '3.0'", true, Default::default()).unwrap_err();
        assert!(error.to_string().starts_with("$: invalid JSON at line"));
    }

    #[test]
    fn duplicate_mapping_keys_keep_the_last_value_at_every_depth() {
        for (input, force_json) in [
            (
                "_format_version: invalid\n_format_version: '3.0'\nplugins:\n  - name: demo\n    config: {flag: 1, flag: 2}",
                false,
            ),
            (
                r#"{"_format_version":"invalid","_format_version":"3.0","plugins":[{"name":"demo","config":{"flag":1,"flag":2}}]}"#,
                true,
            ),
        ] {
            let config = parse(input, force_json, Default::default()).unwrap();
            assert_eq!(config.plugins()[0].config["flag"], 2);
        }
    }

    #[test]
    fn repeated_yaml_merge_keys_apply_in_order() {
        let input = r#"
_format_version: '3.0'
_ignore:
  - &first {first: 1, shared: first}
  - &second {second: 2, shared: second}
plugins:
  - name: demo
    config:
      <<: *first
      <<: *second
      second: 3
"#;
        let config = parse(input, false, Default::default()).unwrap();
        assert_eq!(
            config.plugins()[0].config,
            serde_json::json!({"first": 1, "second": 3, "shared": "first"})
        );
    }
}
