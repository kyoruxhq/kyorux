use http::Method;
use kyorux_pdk::ConfigError;
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED, ERR_UNKNOWN, validate_header_name};
use serde_json::Value;

use super::{Change, Operation, RequestTransformer, Template};

pub(super) fn read(config: &Value) -> Result<RequestTransformer, Vec<ConfigError>> {
    let mut reader = ConfigReader::new(config);
    let mut result = RequestTransformer::default();
    if let Some(method) = reader.opt_string("http_method") {
        if method.is_empty() {
            reader.error("http_method", "length must be at least 1");
        } else if let Ok(parsed) = Method::from_bytes(method.as_bytes())
            && method.bytes().all(|byte| byte.is_ascii_uppercase())
        {
            result.method = Some(parsed);
        } else {
            reader.error("http_method", format!("invalid value: {method}"));
        }
    }

    for (field, operation) in crate::transform::ORDER {
        match reader.value(field) {
            None | Some(Value::Null) => {}
            Some(Value::Object(record)) => {
                for (key, value) in record {
                    let path = format!("{field}.{key}");
                    match key.as_str() {
                        "body" => array(
                            &mut reader,
                            &path,
                            value,
                            operation,
                            false,
                            &mut result.body,
                        ),
                        "headers" => array(
                            &mut reader,
                            &path,
                            value,
                            operation,
                            true,
                            &mut result.headers,
                        ),
                        "querystring" => array(
                            &mut reader,
                            &path,
                            value,
                            operation,
                            false,
                            &mut result.query,
                        ),
                        "uri" if operation == Operation::Replace => match value {
                            Value::Null => {}
                            Value::String(source) => match compile(source, false) {
                                Ok(uri) => result.uri = Some(uri),
                                Err(err) => reader.error(&path, err),
                            },
                            _ => reader.error(&path, "expected a string"),
                        },
                        _ => reader.error(&path, ERR_UNKNOWN),
                    }
                }
            }
            _ => reader.error(field, "expected a record"),
        }
    }
    reader.finish()?;
    Ok(result)
}

fn array(
    reader: &mut ConfigReader<'_>,
    path: &str,
    value: &Value,
    operation: Operation,
    headers: bool,
    changes: &mut Vec<Change>,
) {
    match value {
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let change = item
                    .as_str()
                    .ok_or_else(|| "expected a string".to_string())
                    .and_then(|entry| parse_entry(entry, operation, headers));
                match change {
                    Ok(change) => changes.push(change),
                    Err(err) => reader.error(&format!("{path}[{index}]"), err),
                }
            }
        }
        Value::Null => reader.error(path, ERR_REQUIRED),
        _ => reader.error(path, "expected an array"),
    }
}

fn parse_entry(entry: &str, operation: Operation, headers: bool) -> Result<Change, String> {
    if entry.is_empty() {
        return Err("length must be at least 1".into());
    }
    let (name, value) = entry.split_once(':').unwrap_or((entry, ""));
    let value = value.trim_start_matches(':');
    if headers {
        if operation != Operation::Remove && (!entry.contains(':') || name.is_empty()) {
            return Err(format!("invalid value: {entry}"));
        }
        check_header(if name.is_empty() { "nil" } else { name }, name)?;
        if operation == Operation::Rename {
            check_header(value, value)?;
        }
    } else if operation != Operation::Remove && value.is_empty() {
        return Err(format!("key '{name}' has no value"));
    } else if name.is_empty() {
        return Err(format!("invalid value: {entry}"));
    }

    Ok(Change {
        name: name.into(),
        value: (!value.is_empty())
            .then(|| compile(value, !headers && operation != Operation::Remove))
            .transpose()?,
        operation,
    })
}

fn check_header(display: &str, value: &str) -> Result<(), String> {
    if validate_header_name(value).is_ok() && http::HeaderName::from_bytes(value.as_bytes()).is_ok()
    {
        Ok(())
    } else {
        Err(format!("'{display}' is not a valid header"))
    }
}

fn compile(source: &str, validate: bool) -> Result<Template, String> {
    if source.is_empty() {
        return Err("length must be at least 1".into());
    }
    Template::parse(source, validate)
}
