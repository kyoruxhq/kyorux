use std::collections::HashMap;
use std::fmt::Write as _;

use kyorux_pdk::{PdkError, PdkResult};

use super::{Change, Operation, template::Inputs};

/// None as a value denotes a bare flag, distinct from an empty string.
pub(crate) type Query = HashMap<Vec<u8>, Vec<Option<Vec<u8>>>>;

pub(crate) fn parse(raw: &[u8]) -> Query {
    parse_with_limit(raw, 100)
}

pub(crate) fn parse_with_limit(raw: &[u8], limit: usize) -> Query {
    let mut query = Query::new();
    for arg in raw
        .split(|&byte| byte == b'&')
        .filter(|arg| !arg.is_empty())
        .take(limit)
    {
        let mut pair = arg.splitn(2, |&byte| byte == b'=');
        let key = pair.next().expect("query key");
        let value = pair.next().map(decode);
        if !key.is_empty() {
            query.entry(decode(key)).or_default().push(value);
        }
    }
    query
}

pub(super) fn transform(changes: &[Change], inputs: &Inputs<'_>) -> PdkResult<String> {
    let mut query = inputs.query().clone();
    apply(&mut query, changes, inputs)?;
    Ok(serialize(&query))
}

pub(super) fn apply(query: &mut Query, changes: &[Change], inputs: &Inputs<'_>) -> PdkResult<bool> {
    let mut changed = false;
    for change in changes {
        let key = change.name.as_bytes();
        let value = change.value(inputs)?;
        match change.operation {
            Operation::Remove => {
                query.remove(key);
                changed = true;
            }
            Operation::Rename => {
                if let Some(new) = value.filter(|new| new != key)
                    && let Some(values) = query.remove(key)
                {
                    query.insert(new, values);
                    changed = true;
                }
            }
            Operation::Replace => {
                if let Some(values) = query.get_mut(key) {
                    *values = vec![value];
                    changed = true;
                }
            }
            Operation::Add => {
                query.entry(key.to_vec()).or_insert_with(|| {
                    changed = true;
                    vec![value]
                });
            }
            Operation::Append => {
                changed = true;
                let values = query.entry(key.to_vec()).or_default();
                if values.as_slice() == [None] {
                    values.clear();
                }
                values.push(Some(
                    value.ok_or_else(|| PdkError::Internal("missing query value".into()))?,
                ));
            }
        }
    }

    Ok(changed)
}

pub(crate) fn serialize(query: &Query) -> String {
    let mut encoded = Vec::with_capacity(query.len());
    for (key, values) in query {
        let mut name = String::new();
        encode(key, &mut name);
        let mut group = String::new();
        for (index, value) in values.iter().enumerate() {
            if index != 0 {
                group.push('&');
            }
            group.push_str(&name);
            if let Some(value) = value {
                group.push('=');
                encode(value, &mut group);
            }
        }
        encoded.push(group);
    }
    // Kong sorts each encoded name/value group after encoding it.
    encoded.sort_unstable();
    encoded.join("&")
}

pub(crate) fn decode(input: &[u8]) -> Vec<u8> {
    let mut bytes = input.iter();
    let mut output = Vec::with_capacity(input.len());
    while let Some(&byte) = bytes.next() {
        if byte == b'%'
            && let [hi, lo, ..] = bytes.as_slice()
            && let (Some(hi), Some(lo)) = ((*hi as char).to_digit(16), (*lo as char).to_digit(16))
        {
            output.push((hi * 16 + lo) as u8);
            bytes.next();
            bytes.next();
        } else {
            output.push(if byte == b'+' { b' ' } else { byte });
        }
    }
    output
}

fn encode(input: &[u8], output: &mut String) {
    for &byte in input {
        if byte.is_ascii_alphanumeric() || b"!'()*-_.~".contains(&byte) {
            output.push(byte as char);
        } else {
            write!(output, "%{byte:02X}").expect("writing to a String");
        }
    }
}
