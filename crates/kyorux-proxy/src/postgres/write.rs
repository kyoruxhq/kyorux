//! The database actor serializes requests from all Admin listeners. PostgreSQL
//! enforces uniqueness and referential actions across processes and languages.
use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use http::{Method, Response, StatusCode};
use serde_json::{Value, json};
use tokio::sync::oneshot;
use tokio::time::timeout;
use tokio_postgres::Transaction;
use uuid::Uuid;

use super::{Endpoint, Entities, entities::relation, oauth2::admin_tokens, token_cache_key};
use crate::control::{
    Snapshot,
    arguments::Arguments,
    entities::{
        OAUTH2_TOKENS, token_key, token_path,
        write::{self, Change, internal},
    },
};
use crate::reload::Reload;

type Reply = Response<Vec<u8>>;

pub(crate) struct Write {
    operation: Operation,
    reply: oneshot::Sender<Reply>,
}

enum Operation {
    Entity {
        method: Method,
        path: String,
        body: Arguments,
    },
    Broadcast(Vec<(String, String)>),
}

impl Write {
    pub(crate) async fn submit(
        reload: &Reload,
        method: Method,
        path: &str,
        body: Arguments,
    ) -> Reply {
        Self::enqueue(
            reload,
            Operation::Entity {
                method,
                path: path.into(),
                body,
            },
        )
        .await
    }

    pub(crate) async fn broadcast(reload: &Reload, packets: Vec<(String, String)>) -> Reply {
        Self::enqueue(reload, Operation::Broadcast(packets)).await
    }

    async fn enqueue(reload: &Reload, operation: Operation) -> Reply {
        let (reply, rx) = oneshot::channel();
        let Some(queue) = reload.writes.get() else {
            return internal();
        };
        if queue.send(Self { operation, reply }).await.is_err() {
            return internal();
        }
        rx.await.unwrap_or_else(|_| internal())
    }
}

pub(super) async fn execute(
    primary: &mut Endpoint,
    reload: &Arc<Reload>,
    propagation: Duration,
    request: Write,
) -> Option<Entities> {
    let _writer = reload.writer.lock().await;
    let limit = primary.timeout;
    let Write { operation, reply } = request;
    let mut retries = 0;
    let result = loop {
        let result =
            transaction(primary, reload, propagation, limit, &operation, retries > 0).await;
        if retries < 3 && result.as_ref().is_err_and(retryable) {
            retries += 1;
            continue;
        }
        break result;
    };
    primary.finish(result.is_ok());
    match result {
        Ok((response, loaded)) => {
            let _ = reply.send(response);
            loaded
        }
        Err(_) => {
            // PostgreSQL diagnostics can contain the complete failed row.
            tracing::error!("PostgreSQL Admin transaction failed");
            let _ = reply.send(internal());
            None
        }
    }
}

pub(super) fn retryable(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<tokio_postgres::Error>()
        .and_then(tokio_postgres::Error::code)
        .is_some_and(|code| matches!(code.code(), "40001" | "40P01" | "23505"))
}

async fn transaction(
    primary: &mut Endpoint,
    reload: &Arc<Reload>,
    propagation: Duration,
    limit: Duration,
    operation: &Operation,
    retried: bool,
) -> Result<(Reply, Option<Entities>)> {
    let client = primary.client().await?;
    let tx = timeout(
        limit,
        client
            .build_transaction()
            .isolation_level(tokio_postgres::IsolationLevel::Serializable)
            .start(),
    )
    .await??;
    let node = reload.metrics.node_id();
    let Operation::Entity { method, path, body } = operation else {
        let Operation::Broadcast(packets) = operation else {
            unreachable!()
        };
        broadcast(&tx, node, propagation, packets.iter().cloned(), limit).await?;
        timeout(limit, tx.commit()).await??;
        return Ok((crate::control::empty(StatusCode::NO_CONTENT), None));
    };
    let before = Entities::load(&tx, limit, reload).await?;
    let ws = before.workspace;
    let (_, mut snapshot) = before.project(reload, false);
    let parts: Vec<_> = path.trim_start_matches('/').split('/').collect();
    if reload.plugin_loaded("oauth2")
        && token_path(&parts)
        && let Some(key) = token_key(&parts)
    {
        for row in timeout(limit, admin_tokens(&tx, Some(ws), Some(&key))).await?? {
            snapshot.insert_oauth2_token(row);
        }
    }
    let cache = *method == Method::DELETE
        && (path == "/cache" || path.starts_with("/cache/") && path.matches('/').count() == 2);
    let changes = if cache {
        vec![]
    } else {
        match write::plan(
            reload,
            &snapshot,
            method,
            path,
            body.clone(),
            before.db_time,
        ) {
            Ok(changes) => changes,
            Err(response) => return Ok((*response, None)),
        }
    };
    let cascaded_tokens = if reload.plugin_loaded("oauth2") {
        cascade_token_keys(&tx, &changes, limit, ws).await?
    } else {
        Vec::new()
    };
    for change in &changes {
        if let Err(error) = store(&tx, change, ws, limit).await? {
            if let Some(db) = error.as_db_error()
                && matches!(db.code().code(), "23503" | "23505")
            {
                // A concurrent upsert can win after we read the endpoint key.
                // Replan once before reporting a conflict on an insert.
                if *method == Method::PUT
                    && !retried
                    && change.old.is_none()
                    && db.code().code() == "23505"
                {
                    return Err(error.into());
                }
                return Ok((
                    write::constraint(
                        change,
                        db.code().code(),
                        db.constraint().unwrap_or_default(),
                        db.table().unwrap_or_default(),
                    ),
                    None,
                ));
            }
            return Err(error.into());
        }
    }
    if !changes.is_empty() && changes.iter().all(|change| change.name == OAUTH2_TOKENS) {
        let mut view = Snapshot::default();
        if let Some(id) = changes[0].new.as_ref().and_then(|row| row["id"].as_str()) {
            for row in timeout(limit, admin_tokens(&tx, Some(ws), Some(id))).await?? {
                view.insert_oauth2_token(row);
            }
        }
        let events = invalidations(&changes, &snapshot, &snapshot, ws, reload);
        broadcast(&tx, node, propagation, events, limit).await?;
        timeout(limit, tx.commit()).await??;
        return Ok((changes[0].response(&view, method), None));
    }
    let after = if cache {
        before
    } else {
        Entities::load(&tx, limit, reload).await?
    };
    let loader = reload.clone();
    let (after, candidate) = tokio::task::spawn_blocking(move || {
        let candidate = after.prepare(&loader);
        (after, candidate)
    })
    .await?;
    let revision = match candidate {
        Ok(revision) => revision,
        Err(errors) => {
            return Ok((
                crate::control::schema_violation(
                    errors
                        .into_iter()
                        .map(|e| (e.path, json!(e.message)))
                        .collect(),
                ),
                None,
            ));
        }
    };
    let active = reload.active.load_full();
    let Some(view) = revision.as_ref().or(active.as_deref()).map(|r| &r.admin) else {
        return Ok((internal(), None));
    };
    let response = if let Some(first) = changes.first() {
        let mut events = invalidations(&changes, &snapshot, view, ws, reload);
        events.extend(cascaded_tokens);
        // Insert last, with the statement clock. COMMIT exposes the data and
        // notifications together, including cascades, or neither on failure.
        broadcast(&tx, node, propagation, events, limit).await?;
        first.response(view, method)
    } else {
        crate::control::empty(StatusCode::NO_CONTENT)
    };
    timeout(limit, tx.commit()).await??;
    if let Some(revision) = revision {
        reload.publish(revision);
    }
    Ok((response, Some(after)))
}

pub(super) async fn store(
    tx: &Transaction<'_>,
    change: &Change,
    ws: Uuid,
    limit: Duration,
) -> Result<Result<u64, tokio_postgres::Error>> {
    let name = change.name;
    let table = relation(name);
    let id = Uuid::parse_str(change.row()["id"].as_str().expect("validated UUID"))?;
    let workspace = name != "ca_certificates";
    let filter = if workspace { " AND t.ws_id = $2" } else { "" };
    let Some(mut data) = change.new.clone() else {
        let sql = format!("DELETE FROM \"{table}\" t WHERE t.id=$1{filter}");
        let mut args: Vec<&(dyn tokio_postgres::types::ToSql + Sync)> = vec![&id];
        if workspace {
            args.push(&ws);
        }
        return Ok(timeout(limit, tx.execute(&sql, &args)).await?);
    };
    let mut columns = Vec::new();
    for (field, foreign) in change.columns() {
        if foreign {
            let fk = format!("{field}_id");
            data[&fk] = data[field]["id"].clone();
            columns.push(fk);
        } else {
            columns.push(field.to_owned());
        }
    }
    if name == "routes" {
        columns.extend(["expression".into(), "priority".into()]);
    }
    if matches!(name, "keyauth_credentials" | OAUTH2_TOKENS) {
        columns.push("ttl".into());
    }
    if matches!(name, "acls" | "keys" | "plugins" | "targets") {
        data["cache_key"] = json!(cache_key(name, &data, ws));
        columns.push("cache_key".into());
    }
    if workspace {
        data["ws_id"] = json!(ws);
        columns.push("ws_id".into());
    }
    // Relation and columns come exclusively from compiled DAO metadata.
    // jsonb_populate_record uses the migrated table's actual PostgreSQL
    // types (including uuid[], jsonb[], and text[]) for all bound values.
    let mut timestamps = Vec::new();
    for field in ["created_at", "updated_at", "ttl"] {
        if columns.iter().any(|c| c == field) {
            timestamps.push(format!("'{field}', to_timestamp(($1->>'{field}')::float8)"));
        }
    }
    let record = format!(
        "jsonb_populate_record(NULL::\"{table}\", $1::jsonb || jsonb_build_object({}))",
        timestamps.join(",")
    );
    let sql = if change.old.is_none() {
        let columns = columns
            .iter()
            .map(|name| format!("\"{name}\""))
            .collect::<Vec<_>>()
            .join(",");
        format!("INSERT INTO \"{table}\" ({columns}) SELECT {columns} FROM {record}")
    } else {
        let assignments = columns
            .iter()
            .filter(|c| !matches!(c.as_str(), "id" | "ws_id"))
            .map(|c| format!("\"{c}\"=r.\"{c}\""))
            .collect::<Vec<_>>()
            .join(",");
        let scope = if workspace {
            " AND t.ws_id=r.ws_id"
        } else {
            ""
        };
        format!("UPDATE \"{table}\" t SET {assignments} FROM {record} r WHERE t.id=r.id{scope}")
    };
    Ok(timeout(limit, tx.execute(&sql, &[&data])).await?)
}

fn cache_key(name: &str, row: &Value, ws: Uuid) -> String {
    if name == OAUTH2_TOKENS {
        return token_cache_key(
            row["access_token"]
                .as_str()
                .or_else(|| row["id"].as_str())
                .unwrap_or_default(),
            ws,
        );
    }
    let text = |key: &str| {
        row[key]
            .as_str()
            .or_else(|| row[key]["id"].as_str())
            .unwrap_or_default()
    };
    let fields: &[&str] = match name {
        "plugins" => &["name", "route", "service", "consumer"],
        "targets" => &["upstream", "target"],
        "acls" => &["consumer", "group"],
        "keys" => return format!("keys:{}:{}", text("kid"), text("set")),
        "keyauth_credentials" | "jwt_secrets" => &["key"],
        "basicauth_credentials" | "hmacauth_credentials" => &["username"],
        "oauth2_credentials" => &["client_id"],
        "vaults" => &["prefix"],
        _ => &["id"],
    };
    let mut parts = fields.iter().map(|f| text(f)).collect::<Vec<_>>();
    parts.resize(5, "");
    let ws = if matches!(name, "ca_certificates" | "vaults") {
        String::new()
    } else {
        ws.to_string()
    };
    format!("{name}:{}:{ws}", parts.join(":"))
}

pub(super) type Events = BTreeSet<(String, String)>;
const CORE: &str = "invalidations_kong_core_db_cache";

fn invalidate(
    events: &mut Events,
    name: &str,
    row: &Value,
    operation: &str,
    ws: Uuid,
    reload: &Reload,
) {
    let channel = if matches!(
        name,
        "consumers"
            | "acls"
            | "jwt_secrets"
            | "basicauth_credentials"
            | "hmacauth_credentials"
            | "keyauth_credentials"
            | "oauth2_credentials"
            | OAUTH2_TOKENS
            | "vaults"
    ) {
        "invalidations"
    } else {
        CORE
    };
    let key = if name == "keyauth_credentials"
        && let Some(key) = row["key"].as_str()
        && let Ok(std::borrow::Cow::Owned(cleartext)) = kyorux_pdk::KeyAuthEncryption::read_value(
            reload.settings.key_auth_encryption.as_deref(),
            key,
        ) {
        format!("keyauth_credentials:{cleartext}:::::{ws}")
    } else {
        cache_key(name, row, ws)
    };
    events.insert((channel.into(), key));
    let id = row["id"].as_str().unwrap_or_default();
    let label = row["name"].as_str().unwrap_or_default();
    match name {
        "routes" | "services" => {
            events.insert((CORE.into(), "router:version".into()));
        }
        "plugins" => {
            events.insert((CORE.into(), "plugins_iterator:version".into()));
        }
        "oauth2_credentials" => {
            events.insert((channel.into(), format!("{name}:{id}:::::{ws}")));
        }
        "consumers" | "acls" => {
            let key = if name == "consumers" {
                &row["username"]
            } else {
                &row["consumer"]["id"]
            };
            if let Some(key) = key.as_str() {
                events.insert((channel.into(), format!("{name}:{key}:::::{ws}")));
            }
        }
        "upstreams" => {
            events.insert((
                "balancer:upstreams".into(),
                format!("{operation}:{ws}:{id}:{label}"),
            ));
        }
        "targets" => {
            events.insert((
                "balancer:targets".into(),
                format!("{operation}:{}", row["upstream"]["id"].as_str().unwrap()),
            ));
        }
        "snis" => {
            events.insert((CORE.into(), format!("snis:{label}")));
            if !label.contains('*') {
                if let Some((_, suffix)) = label.split_once('.')
                    && suffix.contains('.')
                {
                    events.insert((CORE.into(), format!("snis:*.{suffix}")));
                }
                if let Some((prefix, _)) = label.rsplit_once('.') {
                    events.insert((CORE.into(), format!("snis:{prefix}.*")));
                }
            }
        }
        _ => {}
    }
}

pub(super) fn invalidations(
    changes: &[Change],
    before: &Snapshot,
    after: &Snapshot,
    ws: Uuid,
    reload: &Reload,
) -> Events {
    let mut events = Events::new();
    for change in changes {
        let op = if change.new.is_none() {
            "delete"
        } else if change.old.is_none() {
            "create"
        } else {
            "update"
        };
        if reload.data_planes.get().is_some() && change.name != OAUTH2_TOKENS {
            events.insert((
                "clustering:push_config".into(),
                format!("{}:{op}", change.name),
            ));
        }
        if let Some(old) = &change.old {
            invalidate(&mut events, change.name, old, op, ws, reload);
        }
        if let Some(new) = &change.new {
            invalidate(&mut events, change.name, new, op, ws, reload);
        }
        if change.name == "certificates" {
            for sni in after
                .rows("snis")
                .iter()
                .filter(|s| s["certificate"]["id"] == change.row()["id"])
            {
                invalidate(&mut events, "snis", sni, "update", ws, reload);
            }
        }
        if change.name == "ca_certificates" {
            for (entity, row) in write::ca_references(after, &change.row()["id"]) {
                let mut ids = write::ca_ids(entity, row)
                    .unwrap()
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>();
                ids.sort_unstable();
                let channel = if entity == "plugins" {
                    "invalidations"
                } else {
                    CORE
                };
                events.insert((
                    channel.into(),
                    format!("ca_stores:{:x}", md5::compute(ids.join(":"))),
                ));
            }
        }
    }
    if changes.iter().any(|c| c.new.is_none()) {
        let remaining = after
            .tagged_rows()
            .map(|(name, row)| (name, row["id"].as_str()))
            .collect::<BTreeSet<_>>();
        for (name, row) in before.tagged_rows() {
            if !remaining.contains(&(name, row["id"].as_str())) {
                invalidate(&mut events, name, row, "delete", ws, reload);
            }
        }
    }
    events
}

async fn cascade_token_keys(
    tx: &Transaction<'_>,
    changes: &[Change],
    limit: Duration,
    ws: Uuid,
) -> Result<Vec<(String, String)>> {
    let mut services = Vec::new();
    let mut credentials = Vec::new();
    let mut consumers = Vec::new();
    for change in changes.iter().filter(|change| change.new.is_none()) {
        let ids = match change.name {
            "services" => &mut services,
            "oauth2_credentials" => &mut credentials,
            "consumers" => &mut consumers,
            _ => continue,
        };
        ids.push(Uuid::parse_str(
            change.row()["id"].as_str().expect("validated UUID"),
        )?);
    }
    if services.is_empty() && credentials.is_empty() && consumers.is_empty() {
        return Ok(Vec::new());
    }
    let rows = timeout(limit, tx.query(
        "SELECT t.access_token FROM oauth2_tokens t JOIN oauth2_credentials c ON c.id = t.credential_id
         WHERE t.ws_id = $1 AND (t.service_id = ANY($2) OR t.credential_id = ANY($3) OR c.consumer_id = ANY($4))
           AND t.access_token IS NOT NULL AND (t.ttl IS NULL OR t.ttl >= statement_timestamp())",
        &[&ws, &services, &credentials, &consumers],
    )).await??;
    rows.into_iter()
        .map(|row| {
            let access: &str = row.try_get(0)?;
            Ok(("invalidations".into(), token_cache_key(access, ws)))
        })
        .collect()
}

pub(super) async fn broadcast(
    tx: &Transaction<'_>,
    node: Uuid,
    propagation: Duration,
    events: impl IntoIterator<Item = (String, String)>,
    limit: Duration,
) -> Result<()> {
    let (channels, data): (Vec<_>, Vec<_>) = events.into_iter().unzip();
    timeout(limit,tx.execute("INSERT INTO cluster_events(id,node_id,at,nbf,expire_at,channel,data)
        SELECT gen_random_uuid(), $1, statement_timestamp(),
            CASE WHEN channel LIKE 'invalidations%' THEN statement_timestamp()+$2::float8*interval '1 second' END,
            statement_timestamp()+greatest(3600,10*$2)*interval '1 second',channel,data
        FROM unnest($3::text[],$4::text[]) AS event(channel,data)",
        &[&node,&propagation.as_secs_f64(),&channels,&data])).await??;
    Ok(())
}
