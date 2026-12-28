use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, Mutex};

use http::{Method, StatusCode};
use serde_json::json;
use time::OffsetDateTime;
use uuid::Uuid;

use super::auth::Token;

// Use the oracle's endpoint inventory. Only static patterns may reach either log.
// Prefer literal routes such as /plugins/enabled over /plugins/:plugins.
static ROUTES: LazyLock<Vec<String>> = LazyLock::new(|| {
    let endpoints: std::collections::BTreeMap<String, Vec<String>> =
        serde_json::from_str(include_str!("../../admin-fixtures/endpoints.json"))
            .expect("valid endpoints");
    let mut routes: Vec<_> = endpoints["data"]
        .iter()
        .map(|s| s.replace('{', ":").replace('}', ""))
        .collect();
    routes.sort_by_key(|s| s.matches(':').count());
    routes
});

pub(super) fn route(path: &str) -> &'static str {
    let path = path.trim_end_matches('/');
    if path.is_empty() {
        return "/";
    }
    ROUTES
        .iter()
        .find(|pattern| {
            let mut segments = path.split('/');
            pattern.split('/').all(|part| {
                segments
                    .next()
                    .is_some_and(|s| s == part || part.starts_with(':') && !s.is_empty())
            }) && segments.next().is_none()
        })
        .map_or("default_route", String::as_str)
}

pub(super) struct Record<'a> {
    pub token: Option<&'a Token>,
    pub actor: Option<&'a str>,
    pub method: &'a Method,
    pub route: &'static str,
    pub status: StatusCode,
    pub client_ip: &'a str,
    pub node: &'a str,
}

pub(super) struct Log {
    pub reads: bool,
    path: PathBuf,
    file: Mutex<Option<File>>,
}

fn append(path: &Path) -> io::Result<File> {
    OpenOptions::new().create(true).append(true).open(path)
}

impl Log {
    pub fn open(prefix: &Path, destination: &str, reads: bool) -> Result<Self, String> {
        let path = prefix.join(destination);
        let error = |e| {
            format!(
                "cannot open kyorux_admin_audit_log '{}': {e}",
                path.display()
            )
        };
        if path.parent() == Some(prefix.join("logs").as_path()) {
            std::fs::create_dir_all(prefix.join("logs")).map_err(error)?;
        }
        let file = append(&path).map_err(error)?;
        Ok(Self {
            reads,
            path,
            file: Mutex::new(Some(file)),
        })
    }

    pub fn write(&self, record: Record<'_>) {
        let now = OffsetDateTime::now_utc();
        let mut event = json!({
            "event": "kyorux.admin_audit",
            "ts": format!("{}T{:02}:{:02}:{:02}.{:03}Z", now.date(), now.hour(), now.minute(), now.second(), now.millisecond()),
            "token": record.token.map_or("-", |t| &t.name),
            "role": record.token.map_or("-", |t| t.role),
            "method": record.method.as_str(),
            "route": record.route,
            "status": record.status.as_u16(),
            "client_ip": record.client_ip,
            "request_id": Uuid::new_v4().simple().to_string(),
            "node": record.node,
        });
        if let Some(actor) = record.actor {
            event["actor"] = actor.into();
        }
        let line = format!("{event}\n");
        let mut file = self.file.lock().unwrap();
        let writer = match file.as_mut() {
            Some(writer) => writer,
            None => match append(&self.path) {
                Ok(writer) => file.insert(writer),
                Err(e) => {
                    tracing::error!(target: "kyorux::node_log::admin", "[kyorux] cannot open Admin API audit log: {e}");
                    return;
                }
            },
        };
        if let Err(e) = writer.write_all(line.as_bytes()) {
            *file = None;
            tracing::error!(target: "kyorux::node_log::admin", "[kyorux] cannot write Admin API audit log: {e}");
        }
    }
}
