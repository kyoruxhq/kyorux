//! Request and worker diagnostics for the OpenTelemetry log phase.
use std::{
    cell::RefCell,
    sync::{
        Mutex,
        atomic::{AtomicU8, AtomicUsize, Ordering::Relaxed},
    },
    time::{SystemTime, UNIX_EPOCH},
};

use kyorux_pdk::{HttpCtx, LogFields, queue::BatchQueue};
use opentelemetry_proto::tonic::{
    common::v1::{AnyValue, any_value},
    logs::v1::LogRecord,
};
use prost::Message;
use serde_json::{Map, Value};

static ENABLED: AtomicUsize = AtomicUsize::new(0);
static LEVEL: AtomicU8 = AtomicU8::new(6);
static WORKER: Mutex<Buffer> = Mutex::new(Buffer {
    records: Vec::new(),
    bytes: 0,
});
tokio::task_local! {
    static REQUEST: RefCell<Buffer>;
}

#[derive(Default)]
struct Buffer {
    records: Vec<LogRecord>,
    bytes: usize,
}

impl Buffer {
    fn push(&mut self, record: LogRecord) {
        let size = record.encoded_len();
        if self.records.len() < 1000 && self.bytes + size <= crate::lua_function::MAX_COPY {
            self.bytes += size;
            self.records.push(record);
        }
    }
}

pub(super) fn enable() {
    ENABLED.fetch_add(1, Relaxed);
}

pub(super) fn disable() {
    if ENABLED.fetch_sub(1, Relaxed) == 1 {
        *WORKER.lock().unwrap() = Buffer::default();
    }
}

pub fn set_level(level: &str) {
    let levels = [
        "", "emerg", "alert", "crit", "error", "warn", "notice", "info", "debug",
    ];
    LEVEL.store(
        levels.iter().position(|v| *v == level).unwrap_or(6) as u8,
        Relaxed,
    );
}

pub fn enabled() -> bool {
    ENABLED.load(Relaxed) != 0
}

pub async fn scope<T>(request: impl Future<Output = T>) -> T {
    if enabled() {
        REQUEST.scope(RefCell::default(), request).await
    } else {
        request.await
    }
}

pub(crate) fn lua(lua: &mlua::Lua, ctx: Option<&HttpCtx>, level: &str, message: &str) {
    let level = match level {
        "emerg" | "1" => 1,
        "alert" | "2" => 2,
        "crit" | "3" => 3,
        "err" | "4" => 4,
        "warn" | "5" => 5,
        "notice" | "6" => 6,
        "info" | "7" => 7,
        "debug" | "8" => 8,
        _ => return,
    };
    if !enabled() || level > LEVEL.load(Relaxed) {
        return;
    }
    let mut attrs = Map::new();
    for depth in 0..8 {
        if lua
            .inspect_stack(depth, |frame| {
                let source = frame.source();
                if source.what == "C" {
                    return false;
                }
                let names = frame.names();
                if let Some(name) = names.name {
                    attrs.insert("introspection.name".into(), name.as_ref().into());
                }
                attrs.insert(
                    "introspection.namewhat".into(),
                    names.name_what.unwrap_or("").into(),
                );
                attrs.insert(
                    "introspection.current.line".into(),
                    frame.current_line().into(),
                );
                attrs.insert(
                    "introspection.source".into(),
                    source.source.as_deref().unwrap_or("").into(),
                );
                attrs.insert("introspection.what".into(), source.what.into());
                true
            })
            .unwrap_or(true)
        {
            break;
        }
    }
    let span = ctx.and_then(|ctx| ctx.trace.as_ref()?.active_span_id());
    push(level, message, attrs, span);
}

pub fn diagnostic(meta: &tracing::Metadata<'_>, message: &str) {
    let level = match *meta.level() {
        tracing::Level::ERROR => 4,
        tracing::Level::WARN => 5,
        tracing::Level::INFO => 7,
        _ => 8,
    };
    if level > LEVEL.load(Relaxed) {
        return;
    }
    let attrs = Map::from_iter([
        ("introspection.source".into(), meta.file().into()),
        ("introspection.current.line".into(), meta.line().into()),
        ("introspection.what".into(), "Rust".into()),
    ]);
    push(level, message, attrs, None);
}

fn push(level: u8, message: &str, attrs: Map<String, Value>, span: Option<u64>) {
    let (number, name) = [
        (0, ""),
        (23, "EMERG"),
        (21, "ALERT"),
        (19, "CRIT"),
        (17, "ERR"),
        (13, "WARN"),
        (11, "NOTICE"),
        (9, "INFO"),
        (5, "DEBUG"),
    ][level as usize];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos() as u64;
    let mut record = Some(LogRecord {
        time_unix_nano: now,
        observed_time_unix_nano: now,
        severity_number: number,
        severity_text: name.into(),
        body: Some(AnyValue {
            value: Some(any_value::Value::StringValue(message.to_owned())),
        }),
        attributes: super::otlp::attributes(&attrs),
        span_id: span.map(|id| id.to_be_bytes().to_vec()).unwrap_or_default(),
        ..Default::default()
    });
    let _ = REQUEST.try_with(|logs| logs.borrow_mut().push(record.take().unwrap()));
    if let Some(record) = record {
        WORKER.lock().unwrap().push(record);
    }
}

pub(super) fn export(ctx: &HttpCtx, queue: &BatchQueue) {
    let worker = std::mem::take(&mut *WORKER.lock().unwrap());
    for record in worker.records {
        queue.enqueue_if_space(record.encode_to_vec().into());
    }
    let _ = REQUEST.try_with(|logs| {
        let logs = logs.take();
        if logs.records.is_empty() {
            return;
        }
        let request = super::otlp::attributes(&Map::from_iter([(
            "request.id".into(),
            ctx.request_id.simple().to_string().into(),
        )]));
        for mut record in logs.records {
            record.attributes.extend_from_slice(&request);
            if let Some(trace) = &ctx.trace
                && (!trace.spans.is_empty() || !trace.formats.is_empty())
            {
                record.trace_id = trace.trace_id.to_be_bytes().to_vec();
                record.flags = trace.flags.into();
            }
            if let Some(fields) = ctx.shared.get::<LogFields>() {
                for value in record.body.iter_mut().chain(
                    record
                        .attributes
                        .iter_mut()
                        .filter_map(|attr| attr.value.as_mut()),
                ) {
                    if let Some(any_value::Value::StringValue(text)) = &mut value.value {
                        fields.redact(text);
                    }
                }
            }
            queue.enqueue_if_space(record.encode_to_vec().into());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_request_logs_keep_their_own_records_and_drop_newest() {
        let request = |message: &'static str| {
            REQUEST.scope(RefCell::default(), async move {
                push(5, message, Map::new(), Some(42));
                tokio::task::yield_now().await;
                let mut buffer = REQUEST.with(RefCell::take);
                for _ in 0..1000 {
                    buffer.push(LogRecord::default());
                }
                assert_eq!(buffer.records.len(), 1000);
                let record = &buffer.records[0];
                assert_eq!(record.severity_number, 13);
                assert_eq!(record.severity_text, "WARN");
                assert_eq!(record.span_id, 42_u64.to_be_bytes());
                assert_eq!(record.time_unix_nano, record.observed_time_unix_nano);
                assert!(record.time_unix_nano > 0);
                assert_eq!(
                    record.body.as_ref().unwrap().value,
                    Some(any_value::Value::StringValue(message.to_owned()))
                );
            })
        };
        tokio::join!(request("one"), request("two"));
    }
}
