//! Kong v1 hashes the original export before applying compatibility rewrites.
use std::collections::HashSet;
use std::io::{self, Write};
use std::sync::OnceLock;

use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use serde_json::{Value, json};

use super::{EMPTY_HASH, compat};

pub(crate) struct Export {
    table: Value,
    hashes: Value,
    timestamp: f64,
    pub(super) plugins: HashSet<String>,
    pub(super) mixed_routes: bool,
    compressed: OnceLock<Option<Bytes>>,
}

impl Export {
    pub(crate) fn new(mut table: Value) -> Self {
        let mut disabled = HashSet::new();
        let mut plugins = HashSet::new();
        let mut expression = false;
        let mut traditional = false;
        for entity in ["services", "routes", "plugins"] {
            if let Some(rows) = table.get_mut(entity).and_then(Value::as_array_mut) {
                rows.retain(|row| {
                    let skip = row["enabled"] == false
                        || ["service", "route"]
                            .iter()
                            .any(|key| row[key].as_str().is_some_and(|id| disabled.contains(id)));
                    if skip {
                        if entity != "plugins"
                            && let Some(id) = row["id"].as_str()
                        {
                            disabled.insert(id.to_owned());
                        }
                    } else if entity == "plugins" {
                        if let Some(name) = row["name"].as_str() {
                            plugins.insert(name.to_owned());
                        }
                    } else if entity == "routes" {
                        expression |= row["expression"].is_string();
                        traditional |= !row["expression"].is_string();
                    }
                    !skip
                });
            }
        }
        table
            .as_object_mut()
            .unwrap()
            .retain(|_, v| !v.as_array().is_some_and(Vec::is_empty));
        Self {
            hashes: hashes(&mut table),
            table,
            plugins,
            mixed_routes: expression && traditional,
            timestamp: time::OffsetDateTime::now_utc().unix_timestamp_nanos() as f64 / 1e9,
            compressed: OnceLock::new(),
        }
    }

    pub(super) fn payload(&self, version: compat::Version, limit: usize) -> Option<Bytes> {
        if version < (3, 9, 1) {
            let mut table = self.table.clone();
            compat::downgrade(&mut table, version);
            self.encode(&table, limit)
        } else {
            self.compressed
                .get_or_init(|| self.encode(&self.table, limit))
                .clone()
        }
    }

    fn encode(&self, table: &Value, limit: usize) -> Option<Bytes> {
        #[derive(serde::Serialize)]
        struct Envelope<'a> {
            r#type: &'static str,
            timestamp: f64,
            config_table: &'a Value,
            config_hash: &'a Value,
            hashes: &'a Value,
        }
        let mut gzip = GzEncoder::new(
            Bounded {
                data: vec![],
                limit,
            },
            Compression::default(),
        );
        serde_json::to_writer(
            &mut gzip,
            &Envelope {
                r#type: "reconfigure",
                timestamp: self.timestamp,
                config_table: table,
                config_hash: &self.hashes["config"],
                hashes: &self.hashes,
            },
        )
        .ok()?;
        Some(gzip.finish().ok()?.data.into())
    }
}

struct Bounded {
    data: Vec<u8>,
    limit: usize,
}

impl Write for Bounded {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.len() > self.limit - self.data.len() {
            return Err(io::Error::other("cluster_max_payload exceeded"));
        }
        self.data.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn hashes(table: &mut Value) -> Value {
    let mut result = json!({});
    let mut joined = String::new();
    let mut components = Vec::new();
    for key in ["routes", "services", "plugins", "upstreams", "targets"] {
        let hash = match table.as_object_mut().unwrap().remove(key) {
            Some(rows) => {
                let hash = digest(&rows);
                components.push((key, rows));
                hash
            }
            None => EMPTY_HASH.to_owned(),
        };
        joined.push_str(&hash);
        result[key] = json!(hash);
    }
    joined.push_str(&digest(table));
    for (key, rows) in components {
        table[key] = rows;
    }
    result["config"] = json!(format!("{:x}", md5::compute(joined)));
    result
}

fn digest(value: &Value) -> String {
    let mut buf = Vec::new();
    sorted(value, &mut buf);
    format!("{:x}", md5::compute(buf))
}

fn sorted(value: &Value, buf: &mut Vec<u8>) {
    if buf.len() > 1_000_000 {
        let hash = md5::compute(&buf);
        buf.clear();
        buf.extend_from_slice(&hash.0);
    }
    match value {
        Value::Null => buf.extend_from_slice(b"/null/"),
        Value::String(s) => buf.extend_from_slice(s.as_bytes()),
        Value::Bool(_) => buf.extend_from_slice(value.to_string().as_bytes()),
        Value::Number(n) => buf.extend_from_slice(n.as_f64().unwrap().to_string().as_bytes()),
        Value::Array(a) if !a.is_empty() => {
            for (i, v) in a.iter().enumerate() {
                sorted(v, buf);
                // The Lua fast paths for lengths 1..5 omit the trailing delimiter.
                if i + 1 < a.len() || a.len() > 5 {
                    buf.push(b';');
                }
            }
        }
        Value::Object(o) if !o.is_empty() => {
            let mut keys: Vec<_> = o.keys().collect();
            keys.sort_unstable();
            for key in keys {
                buf.extend_from_slice(key.as_bytes());
                buf.push(b':');
                sorted(&o[key], buf);
                buf.push(b';');
            }
        }
        _ => buf.extend_from_slice(b"{}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hybrid::{MAX_INFLATED, decode};

    #[test]
    fn kong_hash_vectors() {
        assert_eq!(
            hashes(&mut json!({}))["config"],
            "2da3c26e4dbd6dd6ea3ab60a3dd7fb3e"
        );
        assert_eq!(
            hashes(&mut json!({"routes":[],"services":[],"plugins":[]}))["config"],
            "81aac97a81ad03c0cf0b36663806488e"
        );
        let array = ["v1", "v2", "v3", "v4", "v5", "v6"];
        let mut plugins = vec![json!({"name":"0","config":{"param":"value"}})];
        for i in 1..=7 {
            plugins.push(json!({"name":i.to_string(),"config":{"param":&array[..7-i]}}));
        }
        plugins.push(json!({"name":"8","config":{"param":"value","array":array}}));
        plugins.push(json!({"name":"9","config":{"bool1":true,"bool2":false,"number":1,"double":1.1,"empty":{},"null":null,"string":"test","hash":{"k":"v"},"array":array}}));
        let consumers: Vec<_> = (1..=1000)
            .map(|i| json!({"username":format!("user-{i}")}))
            .collect();
        assert_eq!(
            hashes(&mut json!({"plugins":plugins,"consumers":consumers}))["config"],
            "675ff4b6b1c8cefa5198284110786ad0"
        );
    }

    #[test]
    fn filtered_and_versioned_snapshots_share_the_original_hash() {
        let export = Export::new(json!({
            "services":[{"id":"s","enabled":false}],
            "routes":[{"id":"r","service":"s"},{"id":"a"},{"id":"b","expression":"x"}],
            "plugins":[{"name":"disabled","enabled":false},{"name":"blocked","route":"r"},
                       {"name":"key-auth","config":{"realm":"test"}}]
        }));
        assert!(export.mixed_routes);
        assert_eq!(export.plugins, HashSet::from(["key-auth".into()]));
        assert!(export.encode(&export.table, 10).is_none());
        let message = |v| decode(&export.payload(v, 4096).unwrap(), MAX_INFLATED).unwrap();
        let old = message((3, 6, 0));
        let new = message((3, 9, 4));
        assert_eq!(old.config_hash, new.config_hash);
        assert_eq!(old.hashes["services"], EMPTY_HASH);
        assert_eq!(old.config_table["plugins"][0]["config"], json!({}));
        assert_eq!(new.config_table["plugins"][0]["config"]["realm"], "test");
    }
}
