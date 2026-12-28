use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use prost::Message;
use prost_reflect::{
    DeserializeOptions, DynamicMessage, FileDescriptor, Kind, MapKey, MessageDescriptor,
    MethodDescriptor, ReflectMessage, SerializeOptions, Syntax, Value as FieldValue,
};
use protox::file::{ChainFileResolver, FileResolver, GoogleFileResolver, IncludeFileResolver};
use serde_json::{Map, Value};

const INCLUDE_PATHS: &[&str] = &[
    ".",
    "/usr/local/kong/include",
    "/usr/local/opt/protobuf/include",
    "/usr/include",
    "kong/include",
    "spec/fixtures/grpc",
];

pub(super) fn compile(path: &str) -> Result<FileDescriptor, String> {
    let path = Path::new(path);
    let absolute = INCLUDE_PATHS
        .iter()
        .map(|dir| Path::new(dir).join(path))
        .find_map(|candidate| candidate.canonicalize().ok())
        .ok_or_else(|| format!("could not open .proto file {}", path.display()))?;
    let dir = absolute.parent().expect("a canonical file has a parent");
    let mut files = ChainFileResolver::new();
    // Resolve the configured file from its own directory, but search the
    // standard include locations before that directory for its imports.
    for include in INCLUDE_PATHS
        .iter()
        .map(PathBuf::from)
        .chain([dir.to_owned()])
    {
        files.add(IncludeFileResolver::new(include));
    }
    files.add(GoogleFileResolver::new());
    let name = files
        .resolve_path(&absolute)
        .ok_or("invalid .proto filename")?;
    let mut compiler = protox::Compiler::with_file_resolver(files);
    compiler
        .open_file(&absolute)
        .map_err(|e| format!("{}: {e}", path.display()))?;
    compiler
        .descriptor_pool()
        .get_file_by_name(&name)
        .ok_or_else(|| format!("missing descriptor for {name}"))
}

pub(super) fn methods(file: &FileDescriptor) -> Vec<MethodDescriptor> {
    fn visit(file: &FileDescriptor, seen: &mut HashSet<String>, out: &mut Vec<MethodDescriptor>) {
        if seen.insert(file.name().to_owned()) {
            for dep in file.public_dependencies() {
                visit(&dep, seen, out);
            }
            out.extend(
                file.services()
                    .flat_map(|service| service.methods().collect::<Vec<_>>()),
            );
        }
    }

    let mut methods = Vec::new();
    visit(file, &mut HashSet::new(), &mut methods);
    methods
}

pub(super) fn rpc_path(method: &MethodDescriptor) -> String {
    format!("/{}/{}", method.parent_service().full_name(), method.name())
}

pub(super) fn frame(flags: u8, message: &[u8]) -> Bytes {
    let mut buffer = BytesMut::with_capacity(5 + message.len());
    buffer.put_u8(flags);
    buffer.put_u32(
        message
            .len()
            .try_into()
            .expect("gRPC message length fits in u32"),
    );
    buffer.extend_from_slice(message);
    buffer.freeze()
}

pub(super) fn unframe(buffer: &mut BytesMut) -> Result<Option<Bytes>, &'static str> {
    if buffer.len() < 5 {
        return Ok(None);
    }
    let size = (&buffer[1..5]).get_u32() as usize;
    if size > kyorux_pdk::body::CLIENT_MAX_BODY_SIZE {
        return Err("gRPC message exceeds the body size limit");
    }
    if buffer.len() < 5 + size {
        return Ok(None);
    }
    if buffer[0] != 0 {
        return Err("unsupported gRPC data frame flags");
    }
    buffer.advance(5);
    Ok(Some(buffer.split_to(size).freeze()))
}

pub(super) fn encode(desc: MessageDescriptor, mut json: Value) -> Result<Bytes, &'static str> {
    normalize_message(&desc, &mut json)?;
    let msg = DynamicMessage::deserialize_with_options(
        desc,
        json,
        &DeserializeOptions::new().deny_unknown_fields(false),
    )
    .map_err(|_| "failed to encode payload")?;
    Ok(frame(0, &msg.encode_to_vec()))
}

fn normalize_message(desc: &MessageDescriptor, value: &mut Value) -> Result<(), &'static str> {
    if desc.full_name() == "google.protobuf.Timestamp" {
        if let Some(text) = value.as_str()
            && !text.ends_with(['Z', 'z'])
            && !text
                .get(10..)
                .is_some_and(|suffix| suffix.contains(['+', '-']))
        {
            *value = Value::String(format!("{text}Z"));
        }
        return Ok(());
    }
    let Some(fields) = value.as_object_mut() else {
        return Ok(());
    };
    fields.retain(|name, _| desc.get_field_by_name(name).is_some());
    for (name, value) in fields {
        let Some(field) = desc.get_field_by_name(name) else {
            continue;
        };
        let kind = field.kind();
        if field.is_map() {
            if let (Kind::Message(entry), Some(map)) = (&kind, value.as_object_mut()) {
                for value in map.values_mut() {
                    normalize_value(&entry.map_entry_value_field().kind(), value)?;
                }
            }
        } else if field.is_list() {
            if let Some(values) = value.as_array_mut() {
                for value in values {
                    normalize_value(&kind, value)?;
                }
            }
        } else {
            normalize_value(&kind, value)?;
        }
    }
    Ok(())
}

fn normalize_value(kind: &Kind, value: &mut Value) -> Result<(), &'static str> {
    if kind == &Kind::Bool {
        // Lua treats values other than false and nil as true, including zero.
        *value = Value::Bool(value != &Value::Bool(false));
        return Ok(());
    }
    if value.is_null() {
        return Err("failed to encode payload");
    }
    match kind {
        Kind::Bytes => {
            let raw = value.as_str().ok_or("failed to encode payload")?;
            *value = Value::String(STANDARD.encode(raw));
        }
        Kind::Message(desc) => normalize_message(desc, value)?,
        _ => {}
    }
    Ok(())
}

pub(super) fn decode(desc: MessageDescriptor, bytes: Bytes) -> Result<Vec<u8>, String> {
    let message = DynamicMessage::decode(desc, bytes).map_err(|e| e.to_string())?;
    let mut json = message
        .serialize_with_options(
            serde_json::value::Serializer,
            &SerializeOptions::new()
                .use_proto_field_name(true)
                .skip_default_fields(false)
                .stringify_64_bit_integers(false),
        )
        .map_err(|e| e.to_string())?;
    lua_json(&message, &mut json);
    serde_json::to_vec(&json).map_err(|e| e.to_string())
}

fn lua_json(message: &DynamicMessage, value: &mut Value) {
    let desc = message.descriptor();
    if desc.full_name() == "google.protobuf.Timestamp" {
        // Kong's Timestamp hook emits UTC whole seconds with no Z suffix.
        if let Some(whole) = value.as_str().and_then(|v| v.get(..19)) {
            *value = Value::String(whole.to_owned());
        }
        return;
    }
    if let Some(fields) = value.as_object_mut() {
        fields.retain(|name, value| {
            let Some(field) = desc.get_field_by_name(name) else {
                return true;
            };
            if desc.parent_file().syntax() == Syntax::Proto2 && !message.has_field(&field) {
                return false;
            }
            lua_field(message.get_field(&field).as_ref(), value);
            true
        });
        for oneof in desc.oneofs() {
            if let Some(active) = oneof.fields().find(|field| message.has_field(field)) {
                fields.insert(
                    oneof.name().to_owned(),
                    Value::String(active.name().to_owned()),
                );
            }
        }
    }
}

fn lua_field(field: &FieldValue, json: &mut Value) {
    match (field, json) {
        (FieldValue::Bytes(bytes), json) => {
            *json = Value::String(String::from_utf8_lossy(bytes).into_owned());
        }
        (FieldValue::Message(message), json) => lua_json(message, json),
        (FieldValue::List(fields), Value::Array(values)) => {
            for (field, json) in fields.iter().zip(values) {
                lua_field(field, json);
            }
        }
        (FieldValue::Map(fields), Value::Object(object)) => {
            for (key, field) in fields {
                let key = match key {
                    MapKey::String(key) => Cow::Borrowed(key.as_str()),
                    MapKey::Bool(key) => Cow::Owned(key.to_string()),
                    MapKey::I32(key) => Cow::Owned(key.to_string()),
                    MapKey::I64(key) => Cow::Owned(key.to_string()),
                    MapKey::U32(key) => Cow::Owned(key.to_string()),
                    MapKey::U64(key) => Cow::Owned(key.to_string()),
                };
                if let Some(json) = object.get_mut(key.as_ref()) {
                    lua_field(field, json);
                }
            }
        }
        _ => {}
    }
}
pub(super) fn query(raw: Option<&str>) -> HashMap<String, Vec<Value>> {
    let mut args = HashMap::<_, Vec<_>>::new();
    for pair in raw.unwrap_or_default().split('&').take(101) {
        if let Some((key, value)) = form_urlencoded::parse(pair.as_bytes()).next() {
            args.entry(key.into_owned())
                .or_default()
                .push(if pair.contains('=') {
                    Value::String(value.into_owned())
                } else {
                    Value::Bool(true)
                });
        }
    }
    if args.values().map(Vec::len).sum::<usize>() > 100 {
        args.clear();
    }
    args
}

pub(super) fn set_path_field(object: &mut Map<String, Value>, path: &str, value: Value) {
    if let Some((head, tail)) = path.split_once('.') {
        let entry = object.entry(head).or_insert(Value::Null);
        if !entry.is_object() {
            *entry = Value::Object(Map::new());
        }
        set_path_field(entry.as_object_mut().expect("object"), tail, value);
    } else {
        object.insert(path.to_owned(), value);
    }
}

pub(super) fn set_query_field(
    desc: &MessageDescriptor,
    object: &mut Map<String, Value>,
    path: &str,
    mut values: Vec<Value>,
) {
    if let Some((head, tail)) = path.split_once('.') {
        if let Some(field) = desc.get_field_by_name(head)
            && !field.is_list()
            && !field.is_map()
            && let Kind::Message(nested) = field.kind()
            && let Some(object) = object
                .entry(head)
                .or_insert_with(|| Value::Object(Map::new()))
                .as_object_mut()
        {
            set_query_field(&nested, object, tail, values);
        }
    } else if let Some(field) = desc.get_field_by_name(path) {
        if field.kind() == Kind::Bool && !field.is_list() {
            object.insert(
                path.to_owned(),
                Value::Bool(
                    !matches!(values.as_slice(), [Value::String(s)] if s == "0" || s == "false"),
                ),
            );
        } else if values.len() == 1 {
            object.insert(path.to_owned(), values.remove(0));
        } else {
            object.insert(path.to_owned(), Value::Array(values));
        }
    }
}

pub(super) fn string_field(message: &DynamicMessage, name: &str) -> Option<String> {
    match message.get_field_by_name(name)?.into_owned() {
        FieldValue::String(value) if !value.is_empty() => Some(value),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compiles_descriptor_and_decodes_split_frames() {
        let file = compile(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../compat/fixtures/grpc/echo.proto"
        ))
        .unwrap();
        let rpc = methods(&file).remove(0);
        assert_eq!(rpc_path(&rpc), "/compat.Echo/Echo");
        let encoded = encode(rpc.input(), json!({"greeting":"hello"})).unwrap();
        let mut buffer = BytesMut::from(&encoded[..6]);
        assert!(unframe(&mut buffer).unwrap().is_none());
        buffer.extend_from_slice(&encoded[6..]);
        let message = unframe(&mut buffer).unwrap().unwrap();
        assert!(buffer.is_empty());
        let decoded: Value =
            serde_json::from_slice(&decode(rpc.output(), message).unwrap()).unwrap();
        assert_eq!(decoded, json!({"greeting":"hello", "enabled":false}));
    }
}
