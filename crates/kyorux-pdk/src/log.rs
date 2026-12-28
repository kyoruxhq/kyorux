//! Kong HTTP log serializer (kong/pdk/log.lua).
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

static WASM_LOG_SKIPPED: AtomicU64 = AtomicU64::new(0);

/// Count a log invocation skipped because every plugin instance was in use.
pub fn record_skipped_wasm_log() {
    WASM_LOG_SKIPPED.fetch_add(1, Relaxed);
}

pub fn skipped_wasm_logs() -> u64 {
    WASM_LOG_SKIPPED.load(Relaxed)
}

use std::sync::Arc;

use crate::{
    HttpCtx, LogContext, ResponseSource,
    body::{append, arguments},
};
use http::{HeaderMap, HeaderName};
use serde::ser::{Serialize, SerializeMap, Serializer};
use serde_json::{Map, Value, json};

/// Additional transport metadata collected for plugins requesting serialization.
#[derive(Clone, Debug, Default)]
pub struct LogDetails {
    pub id: String,
    pub port: u16,
    pub started_at: u64,
    pub upstream_uri: String,
    pub upstream_status: String,
    pub tries: Vec<Value>,
    pub tls: Option<Value>,
    pub receive_ms: u64,
}

/// Request-local extensions to the Kong log serializer.
#[derive(Clone, Default)]
pub struct LogFields {
    pub fields: Map<String, Value>,
    pub private_headers: Vec<HeaderName>,
    pub private_query: Vec<String>,
    pub private_values: Vec<String>,
}

impl LogFields {
    /// Redact configured credential values from arbitrary text.
    pub fn redact(&self, text: &mut String) -> bool {
        let mut changed = false;
        for secret in self
            .private_values
            .iter()
            .filter(|secret| !secret.is_empty())
        {
            if text.contains(secret) {
                *text = text.replace(secret, "REDACTED");
                changed = true;
            }
        }
        changed
    }

    /// Redact credentials while preserving the structure of JSON payloads.
    pub fn redact_value(&self, value: &mut Value) -> bool {
        match value {
            Value::String(text) => {
                if text.trim_start().starts_with(['{', '['])
                    && let Ok(mut json) = serde_json::from_str::<Value>(text)
                    && self.redact_value(&mut json)
                {
                    *text = json.to_string();
                    true
                } else {
                    self.redact(text)
                }
            }
            Value::Object(object) => {
                let mut values_changed = false;
                for value in object.values_mut() {
                    values_changed |= self.redact_value(value);
                }
                let keys_changed = object.keys().any(|key| self.contains_private_value(key));
                if keys_changed {
                    for (mut key, value) in std::mem::take(object) {
                        self.redact(&mut key);
                        object.insert(key, value);
                    }
                }
                keys_changed || values_changed
            }
            Value::Array(values) => {
                let mut changed = false;
                for value in values {
                    changed |= self.redact_value(value);
                }
                changed
            }
            Value::Number(number) => {
                let text = number.to_string();
                if self.private_values.contains(&text) {
                    *value = Value::from("REDACTED");
                    return true;
                }
                false
            }
            _ => false,
        }
    }

    fn contains_private_value(&self, text: &str) -> bool {
        self.private_values
            .iter()
            .any(|secret| !secret.is_empty() && text.contains(secret))
    }

    /// Return a redacted URL or request target if it contains a private argument.
    pub fn redact_query(&self, url: &str) -> Option<String> {
        if self.private_query.is_empty() {
            return None;
        }
        let (path, raw) = url.split_once('?')?;
        let mut output = String::new();
        let mut changed = false;
        output.push_str(path);
        for (index, part) in raw.split('&').enumerate() {
            output.push(if index == 0 { '?' } else { '&' });
            let name = part.split_once('=').map_or(part, |(name, _)| name);
            if form_urlencoded::parse(name.as_bytes())
                .next()
                .is_some_and(|(key, _)| self.private_query.iter().any(|name| name == key.as_ref()))
            {
                output.push_str(name);
                output.push_str("=REDACTED");
                changed = true;
            } else {
                output.push_str(part);
            }
        }
        changed.then_some(output)
    }
}

fn headers(map: &HeaderMap, redact: bool) -> Value {
    let mut out = Map::new();
    for (name, value) in map.iter().take(100) {
        let name = name.as_str();
        if redact && matches!(name, "authorization" | "proxy-authorization") {
            out.insert(name.into(), Value::from("REDACTED"));
        } else {
            append(
                &mut out,
                name.into(),
                Value::from(String::from_utf8_lossy(value.as_bytes()).into_owned()),
            );
        }
    }
    Value::Object(out)
}

/// Borrows the matched entities from the active revision instead of copying
/// them. `root` holds null in their place.
struct Record {
    root: Value,
    entities: Vec<(&'static str, Arc<Value>)>,
}

impl Record {
    fn into_value(mut self) -> Value {
        for (key, entity) in self.entities.drain(..) {
            self.root[key] = (*entity).clone();
        }
        self.root
    }
}

impl Serialize for Record {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut map = serializer.serialize_map(None)?;
        for (key, value) in self.root.as_object().into_iter().flatten() {
            let entity = self.entities.iter().find(|(name, _)| name == key);
            map.serialize_entry(key, entity.map_or(value, |(_, entity)| entity))?;
        }
        map.end()
    }
}

impl LogContext<'_> {
    pub fn serialize(&self, ctx: &HttpCtx) -> Value {
        self.record(ctx).into_value()
    }

    /// Append the JSON text of [`Self::serialize`] without building the whole value.
    pub fn write_json(&self, ctx: &HttpCtx, out: &mut Vec<u8>) {
        serde_json::to_writer(out, &self.record(ctx)).expect("JSON log");
    }

    fn record(&self, ctx: &HttpCtx) -> Record {
        let fallback = LogDetails::default();
        let data = ctx.shared.get::<LogDetails>().unwrap_or(&fallback);
        let req = &ctx.request;
        let mut uri = req.path.clone();
        if let Some(q) = &req.raw_query {
            uri.push('?');
            uri.push_str(q);
        }
        let up = &ctx.upstream;
        let mut root = json!({
            "request": {
                "id": data.id,
                "url": format!("{}://{}:{}{uri}",req.scheme,req.host,data.port),
                "uri": uri,
                "method": up.method.as_str(),
                "size": self.ingress_bytes,
            },
            "upstream_uri": data.upstream_uri,
            "upstream_status": data.upstream_status,
            "response": {
                "status": self.status.map(|code| code.as_u16()).unwrap_or(0),
                "size": self.egress_bytes,
            },
            "latencies": {
                "kong": self.gateway_time.as_millis() as u64,
                "request": self.request_time.as_millis() as u64,
                "proxy": self.upstream_time.map_or(-1, |d| d.as_millis() as i64),
                "receive": data.receive_ms,
            },
            "source": if self.source == ResponseSource::Service { "upstream" } else { "kong" },
            "client_ip": req.client_ip.to_string(),
            "started_at": data.started_at,
            "workspace": "0dc6f45b-8f8d-40d2-a504-473544ee190b",
            "workspace_name": "default",
        });
        // `json!` would copy these maps instead of moving them.
        root["request"]["querystring"] =
            arguments(up.raw_query.as_deref().unwrap_or_default().as_bytes(), 100);
        root["request"]["headers"] = headers(&up.headers, true);
        root["response"]["headers"] = headers(&ctx.response.headers, false);
        let mut entities = Vec::with_capacity(3);
        if let Some(trace) = &ctx.trace
            && !trace.formats.is_empty()
        {
            root["trace_id"] = Value::Object(trace.formats.clone());
        }
        if let Some(tls) = &data.tls {
            root["request"]["tls"] = tls.clone();
        }
        // Kong initializes the attempts array during routing, before access exits.
        if ctx.route.is_some() || !data.tries.is_empty() {
            root["tries"] = Value::Array(data.tries.clone());
        }
        if let Some(route) = &ctx.route {
            for (key, table, id) in [
                ("route", "routes", Some(&route.route_id)),
                ("service", "services", route.service_id.as_ref()),
            ] {
                if let Some(id) = id {
                    root[key] = match ctx.entities().select(table, id) {
                        Some(entity) => {
                            entities.push((key, entity));
                            Value::Null
                        }
                        None => json!({"id":id}),
                    };
                }
            }
        }
        if let Some(c) = ctx.client.consumer() {
            root["consumer"] = match ctx.entities().select("consumers", &c.id) {
                Some(entity) => {
                    entities.push(("consumer", entity));
                    Value::Null
                }
                None => json!({"id":c.id, "username": c.username, "custom_id":c.custom_id}),
            };
        }
        if let Some(credential) = ctx.client.credential() {
            root["authenticated_entity"] = json!({"id": credential.id});
            if let Some(id) = credential
                .consumer_id
                .as_ref()
                .or_else(|| ctx.client.consumer().map(|c| &c.id))
            {
                root["authenticated_entity"]["consumer_id"] = Value::from(id.clone());
            }
        }
        if let Some(extra) = ctx.shared.get::<LogFields>() {
            for (field, value) in &extra.fields {
                entities.retain(|(key, _)| key != field);
                root[field] = value.clone();
            }
            for name in &extra.private_headers {
                if let Some(value) = root["request"]["headers"].get_mut(name.as_str()) {
                    *value = Value::from("REDACTED");
                }
            }
            for name in &extra.private_query {
                if let Some(value) = root["request"]["querystring"].get_mut(name) {
                    *value = Value::from("REDACTED");
                }
            }
            for pointer in ["/request/uri", "/request/url", "/upstream_uri"] {
                if let Some(value) = root.pointer_mut(pointer)
                    && let Some(redacted) = value.as_str().and_then(|url| extra.redact_query(url))
                {
                    *value = redacted.into();
                }
            }
            if !extra.private_values.is_empty() {
                // Secrets can appear in the entities too, so redact owned copies.
                root = Record { root, entities }.into_value();
                entities = Vec::new();
                extra.redact_value(&mut root);
            }
        }
        Record { root, entities }
    }
}
