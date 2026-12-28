//! Shared ordering and JSON table operations of the two transformer plugins.
use serde_json::{Map, Value};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Operation {
    Remove,
    Rename,
    Replace,
    Add,
    Append,
}

pub(crate) const ORDER: [(&str, Operation); 5] = [
    ("remove", Operation::Remove),
    ("rename", Operation::Rename),
    ("replace", Operation::Replace),
    ("add", Operation::Add),
    ("append", Operation::Append),
];

/// In Lua only nil and false are falsy. JSON null is cjson.null.
pub(crate) fn truthy(value: Option<&Value>) -> bool {
    !matches!(value, None | Some(Value::Bool(false)))
}

pub(crate) fn edit_json(
    fields: &mut Map<String, Value>,
    op: Operation,
    key: &str,
    value: Value,
) -> bool {
    match op {
        Operation::Remove => {
            fields.remove(key);
        }
        Operation::Rename => {
            let Some(name) = value.as_str() else {
                return false;
            };
            let Some(old) = fields.remove(key) else {
                return false;
            };
            if name != key {
                fields.insert(name.into(), old);
            }
        }
        Operation::Replace | Operation::Add => {
            if truthy(fields.get(key)) != (op == Operation::Replace) {
                return false;
            }
            fields.insert(key.into(), value);
        }
        Operation::Append => {
            let current = fields.entry(key).or_insert(Value::Null);
            match current {
                Value::String(_) => *current = Value::Array(vec![current.take(), value]),
                Value::Array(items) => items.push(value),
                Value::Object(map) if !map.is_empty() => {
                    // table.insert adds a numeric key to a mixed Lua table.
                    let index = (1..).find(|n| !map.contains_key(&n.to_string())).unwrap();
                    map.insert(index.to_string(), value);
                }
                _ => *current = Value::Array(vec![value]),
            }
        }
    }
    true
}
