//! `kong config db_export`, `kong config db_import` and vault aliases for
//! `kong vault get`, all on the primary database.

use std::collections::HashMap;
use std::fmt::Write;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail, ensure};
use kyorux_config::{Config, ConfigError};
use serde_json::{Map, Value, json};
use tokio::time::timeout;
use tokio_postgres::IsolationLevel;
use uuid::Uuid;

use super::connection::Endpoint;
use super::counters::CounterStore;
use super::entities::{Entities, KEY_AUTH, names};
use super::oauth2::admin_tokens;
use super::write::{broadcast, invalidations, retryable, store};
use crate::control::Snapshot;
use crate::control::entities::{
    OAUTH2_TOKENS,
    write::{Change, constraint},
};
use crate::reload::{Reload, Source};
use crate::{ConfigSource, ServeOptions};

struct Session {
    primary: Endpoint,
    reload: Arc<Reload>,
    propagation: Duration,
}

impl Session {
    // Builds and validates like a serving node, without listeners or tasks.
    fn new(options: ServeOptions) -> Result<Self> {
        let postgres = options
            .postgres
            .context("this command only works with a database")?;
        let mut reload = Reload::new(
            Source::Postgres,
            None,
            options.defaults,
            options.lua_sidecar.is_some(),
            options.router_flavor,
        );
        reload.configure_dicts(options.shared_dict_sizes);
        reload.settings = options.revision;
        let folder = std::mem::take(&mut Arc::make_mut(&mut reload.settings).folder_plugins);
        reload.initialize_folder_plugins(folder);
        reload.admin_enabled = true;
        let primary = Endpoint::new(postgres.primary, reload.settings.pdk.tls.as_deref(), "pg")?;
        // The store only marks where the `cluster` policy is available. No command counts.
        if options.cluster.is_none() {
            let _ = reload
                .counters
                .set(Arc::new(CounterStore::new(&primary, &primary)));
        }
        Ok(Self {
            primary,
            reload: Arc::new(reload),
            propagation: postgres.propagation,
        })
    }
}

fn block_on<T>(future: impl Future<Output = Result<T>>) -> Result<T> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(future)
        .map_err(super::migrations::describe)
}

/// The database as a declarative document. Like Kong, it holds credentials in
/// the form the Admin API returns them, so encrypted keys are in cleartext.
pub fn export(options: ServeOptions) -> Result<String> {
    block_on(async {
        let Session {
            mut primary,
            reload,
            ..
        } = Session::new(options)?;
        let limit = primary.timeout;
        let client = primary.client().await?;
        let tx = timeout(
            limit,
            client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start(),
        )
        .await??;
        let entities = Entities::load(&tx, limit, &reload).await?;
        let (document, mut rows) = entities.project(&reload, true);
        if reload.plugin_loaded("oauth2") {
            for row in timeout(limit, admin_tokens(&tx, Some(entities.workspace), None)).await?? {
                rows.insert_oauth2_token(row);
            }
        }
        timeout(limit, tx.rollback()).await??;
        Ok(render(&document["parameters"], &rows))
    })
}

fn render(parameters: &Value, rows: &Snapshot) -> String {
    let mut document = String::from("_format_version: \"3.0\"\n_transform: false");
    let entities = names().map(|(name, _)| {
        let rows = rows
            .rows(name)
            .iter()
            // The runtime skips credentials without a key, and no engine can import them.
            .filter(|row| name != KEY_AUTH || !row["key"].is_null())
            .map(|row| {
                let mut row = Snapshot::export_row(name, row);
                let fields = row.as_object_mut().expect("entity record");
                if let Some(ttl) = fields.remove("ttl").and_then(|ttl| ttl.as_f64()) {
                    fields.insert("ttl".into(), json!(ttl.floor() as i64));
                }
                row
            })
            .collect();
        (name, Value::Array(rows))
    });
    for (name, rows) in [("parameters", parameters.clone())]
        .into_iter()
        .chain(entities)
    {
        if rows.as_array().is_some_and(|rows| !rows.is_empty()) {
            write!(document, "\n{name}:").expect("writing to a string");
            write_yaml(&mut document, &rows, 0);
        }
    }
    document.push('\n');
    document
}

// Strings are always quoted. Lua's YAML 1.1 parser reads plain scalars such as
// `on`, `yes` or `1_000` as other types, which serde_norway leaves unquoted.
fn write_yaml(out: &mut String, value: &Value, indent: usize) {
    match value {
        Value::Object(fields) if !fields.is_empty() => {
            for (key, value) in fields {
                let plain = key.len() > 1
                    && key.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
                    && !matches!(
                        key.as_str(),
                        "yes" | "no" | "on" | "off" | "true" | "false" | "null"
                    );
                write!(out, "\n{:indent$}", "").expect("writing to a string");
                if plain {
                    out.push_str(key);
                } else {
                    out.push_str(&json!(key).to_string());
                }
                out.push(':');
                write_yaml(out, value, indent + 2);
            }
        }
        Value::Array(items) if !items.is_empty() => {
            for item in items {
                let mut text = String::new();
                write_yaml(&mut text, item, indent + 2);
                write!(out, "\n{:indent$}- {}", "", text.trim_start())
                    .expect("writing to a string");
            }
        }
        scalar => write!(out, " {scalar}").expect("writing to a string"),
    }
}

/// Upserts a declarative file by primary key in one transaction. Entities that
/// the file does not mention stay in the database.
pub fn import(options: ServeOptions, source: &ConfigSource) -> Result<()> {
    block_on(async {
        let mut session = Session::new(options)?;
        session.primary.client().await?;
        let mut document = source
            .read()
            .map_err(|error| anyhow!("{}: {error}", source.label().display()))
            .and_then(|text| Ok(Config::declarative_document(&text)?))
            .map_err(|error| anyhow!("Failed parsing:\n{error}"))?;
        if let Some(fields) = document.as_object_mut() {
            normalize(fields);
        }
        let rows = parse(&session.reload, document.to_string())
            .await
            .map_err(|error| anyhow!("Failed parsing:\n{error}"))?;
        println!("parse successful, beginning import");

        let cluster_id = document["parameters"][0]["value"].as_str();
        let mut retries = 0;
        loop {
            match transaction(&mut session, &rows, cluster_id).await {
                Err(error) if retries < 3 && retryable(&error) => retries += 1,
                Err(error) => {
                    let error = super::migrations::describe(error);
                    return Err(anyhow!("Failed importing:\n{error:#}"));
                }
                Ok(()) => break,
            }
        }
        println!("import successful");
        Ok(())
    })
}

async fn parse(reload: &Arc<Reload>, document: String) -> Result<Snapshot> {
    ensure!(
        !document.contains("\"oauth2_authorization_codes\":"),
        "oauth2_authorization_codes: authorization codes expire in minutes and Kong never exports them; remove them from the file"
    );
    let flavor = reload.router_flavor();
    let config = if reload.settings.key_auth_encryption.is_some() {
        Config::parse_with_protected_key_auth(&document, flavor)?
    } else {
        Config::parse_with_flavor(&document, flavor)?
    };
    let rows = Snapshot::build(&config, reload.defaults(), &reload.loaded_folder_plugins());
    let loader = reload.clone();
    tokio::task::spawn_blocking(move || {
        loader
            .build_revision(&document, "", None)
            .map(|_| ())
            .or_else(|errors| without_secrets(lines(errors), true))
    })
    .await??;
    for (name, plugin) in names() {
        if let Some(plugin) = plugin
            && !reload.plugin_loaded(plugin)
            && !rows.rows(name).is_empty()
        {
            return Err(anyhow!("{name}: plugin '{plugin}' is not enabled"));
        }
    }
    Ok(rows)
}

/// Like Kong, accept references to secrets that only the gateways can read, for
/// example in a job without their environment. Any other error remains.
pub fn without_secrets(errors: Vec<String>, warn: bool) -> Result<()> {
    let mut fields = Vec::new();
    let mut others = Vec::new();
    for error in errors {
        let field = [
            kyorux_pdk::vault::MISSING,
            "could not get value from external vault (no value found",
        ]
        .into_iter()
        .find_map(|message| {
            Some(
                error
                    .split_once(message)?
                    .0
                    .trim_end_matches(": ")
                    .to_owned(),
            )
        });
        match field {
            Some(field) => fields.push(field),
            None => others.push(error),
        }
    }
    ensure!(others.is_empty(), others.join("\n"));
    if warn && !fields.is_empty() {
        eprintln!(
            "Warning: this command cannot read the secrets of these fields. A gateway that cannot read them either rejects the configuration: {}",
            fields.join(", ")
        );
    }
    Ok(())
}

fn lines(errors: Vec<ConfigError>) -> Vec<String> {
    errors
        .into_iter()
        .map(|error| format!("{}: {}", error.path, error.message))
        .collect()
}

/// Stores deprecated `redis_*` fields as `config.redis`, like the Lua DAO. The
/// plugin reports a field that conflicts with its replacement.
fn fold_redis(plugin: &mut Map<String, Value>) {
    const FIELDS: [&str; 9] = [
        "host",
        "port",
        "timeout",
        "username",
        "password",
        "database",
        "ssl",
        "ssl_verify",
        "server_name",
    ];
    if !matches!(
        plugin.get("name").and_then(Value::as_str),
        Some("rate-limiting" | "response-ratelimiting")
    ) {
        return;
    }
    let Some(config) = plugin.get_mut("config").and_then(Value::as_object_mut) else {
        return;
    };
    for field in FIELDS {
        let shorthand = format!("redis_{field}");
        let Some(value) = config.remove(&shorthand).filter(|value| !value.is_null()) else {
            continue;
        };
        let redis = config.entry("redis").or_insert(Value::Null);
        if redis.is_null() {
            *redis = json!({});
        }
        let current = redis.get(field).unwrap_or(&Value::Null);
        if current.is_null() && redis.is_object() {
            redis[field] = value;
        } else if *current != value && *current != json!(false) {
            config.insert(shorthand, value);
        }
    }
}

/// The parser derives the ID of an entity without an ID or an endpoint key
/// from its position in the file. Kong uses a random one: a positional ID
/// would overwrite the row that another file left at the same position.
fn normalize(fields: &mut Map<String, Value>) {
    const SEEDS: [(&str, Option<&str>); 9] = [
        ("services", Some("name")),
        ("routes", Some("name")),
        ("consumers", Some("username")),
        ("key_sets", Some("name")),
        ("keys", Some("name")),
        (KEY_AUTH, Some("key")),
        ("ca_certificates", None),
        ("oauth2_credentials", None),
        (OAUTH2_TOKENS, None),
    ];
    if let Some(plugins) = fields.get_mut("plugins").and_then(Value::as_array_mut) {
        plugins
            .iter_mut()
            .filter_map(Value::as_object_mut)
            .for_each(fold_redis);
    }
    for (name, seed) in SEEDS {
        let Some(items) = fields.get_mut(name).and_then(Value::as_array_mut) else {
            continue;
        };
        for item in items.iter_mut().filter_map(Value::as_object_mut) {
            let seeded = seed
                .and_then(|seed| item.get(seed))
                .is_some_and(|value| !value.is_null());
            if !seeded {
                item.entry("id").or_insert_with(|| json!(Uuid::new_v4()));
            }
            normalize(item);
        }
    }
}

async fn transaction(
    session: &mut Session,
    rows: &Snapshot,
    cluster_id: Option<&str>,
) -> Result<()> {
    let limit = session.primary.timeout;
    let reload = &session.reload;
    let tx = timeout(
        limit,
        session
            .primary
            .client()
            .await?
            .build_transaction()
            .isolation_level(IsolationLevel::Serializable)
            .start(),
    )
    .await??;
    let before = Entities::load(&tx, limit, reload).await?;
    let ws = before.workspace;
    let (_, mut current) = before.project(reload, false);
    if reload.plugin_loaded("oauth2") {
        for row in timeout(limit, admin_tokens(&tx, Some(ws), None)).await?? {
            current.insert_oauth2_token(row);
        }
    }

    let mut changes = Vec::new();
    for (name, _) in names() {
        let existing: HashMap<_, _> = current
            .rows(name)
            .iter()
            .map(|row| (row["id"].as_str(), row))
            .collect();
        for row in rows.rows(name) {
            let mut new = row.clone();
            if new.get("updated_at").is_some() {
                new["updated_at"] = json!(if name == "targets" {
                    before.db_time
                } else {
                    before.db_time.floor()
                });
            }
            if name == "routes" {
                // Lua stores both fields of an address, null or not.
                for field in ["sources", "destinations"] {
                    for address in new[field].as_array_mut().into_iter().flatten() {
                        for key in ["ip", "port"] {
                            address[key] = address[key].take();
                        }
                    }
                }
            }
            // Lua stores the exported cleartext as is with `_transform: false`.
            // Encrypt it here: both engines can read the result.
            if name == KEY_AUTH
                && let Some(encryption) = &reload.settings.key_auth_encryption
                && let Some(key) = new["key"].as_str()
            {
                new["key"] = json!(encryption.storage_value(key)?);
            }
            changes.push(Change {
                name,
                old: existing.get(&row["id"].as_str()).map(|row| (*row).clone()),
                new: Some(new),
            });
        }
    }
    for change in &changes {
        let Err(error) = store(&tx, change, ws, limit).await? else {
            continue;
        };
        let Some(db) = error.as_db_error() else {
            return Err(error.into());
        };
        match db.code().code() {
            "40001" | "40P01" => return Err(error.into()),
            code @ ("23503" | "23505") => bail!(violation(
                change,
                code,
                db.constraint().unwrap_or_default(),
                db.table().unwrap_or_default()
            )),
            // PostgreSQL diagnostics can contain the complete failed row.
            code => bail!("{}: PostgreSQL error {code}", change.name),
        }
    }
    if let Some(id) = cluster_id {
        timeout(
            limit,
            tx.execute(
                "INSERT INTO parameters (key, value, created_at)
                 VALUES ('cluster_id', $1, statement_timestamp())
                 ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                &[&id],
            ),
        )
        .await??;
    }

    // The rows of the file must also work together with the rest of the database.
    let after = Entities::load(&tx, limit, reload).await?;
    let loader = reload.clone();
    tokio::task::spawn_blocking(move || {
        after
            .prepare(&loader)
            .map(|_| ())
            .or_else(|errors| without_secrets(lines(errors), false))
    })
    .await??;

    let mut events = invalidations(&changes, &current, rows, ws, reload);
    // Running control planes, of either engine, push the change to data planes.
    events.extend(changes.iter().map(|change| {
        let operation = if change.old.is_some() {
            "update"
        } else {
            "create"
        };
        (
            "clustering:push_config".to_owned(),
            format!("{}:{operation}", change.name),
        )
    }));
    broadcast(
        &tx,
        reload.metrics.node_id(),
        session.propagation,
        events,
        limit,
    )
    .await?;
    timeout(limit, tx.commit()).await??;
    Ok(())
}

fn violation(change: &Change, code: &str, name: &str, table: &str) -> String {
    let mut new = change.row().clone();
    if change.name == KEY_AUTH {
        new["key"] = json!("[redacted]");
    }
    let change = Change {
        name: change.name,
        old: None,
        new: Some(new),
    };
    let reply = constraint(&change, code, name, table).into_body();
    let reply: Value = serde_json::from_slice(&reply).unwrap_or_default();
    format!(
        "{}: {}",
        change.name,
        reply["message"].as_str().unwrap_or("constraint violation")
    )
}

/// The variable prefix of a named env vault, or `None` for an unknown name.
pub fn env_vault(options: ServeOptions, name: &str) -> Result<Option<Option<String>>> {
    block_on(async {
        let mut primary = Session::new(options)?.primary;
        let limit = primary.timeout;
        let row = timeout(
            limit,
            primary.client().await?.query_opt(
                "SELECT config->>'prefix' FROM sm_vaults
                 WHERE name = 'env' AND prefix = $1
                   AND ws_id = (SELECT id FROM workspaces WHERE name = 'default')",
                &[&name],
            ),
        )
        .await??;
        Ok(row.map(|row| row.try_get(0)).transpose()?)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_are_quoted_for_yaml_1_1_and_round_trip() {
        let mut rows = Snapshot::default();
        rows.insert(
            "services",
            json!({"id": "5a5b7f1e-3c0f-4d0e-9d0c-1f2e3d4c5b6a", "name": "on", "host": "a.test",
                "tags": ["1_000", "yes", "12:30", "caf\u{e9}"], "path": null, "retries": 0,
                "client_certificate": null}),
        );
        rows.insert(
            "routes",
            json!({"id": "7c5b7f1e-3c0f-4d0e-9d0c-1f2e3d4c5b6a", "name": "r", "paths": ["/a"],
                "headers": {"on": ["x"], "x-Id": ["line\nbreak"]}, "snis": [],
                "service": {"id": "5a5b7f1e-3c0f-4d0e-9d0c-1f2e3d4c5b6a"}}),
        );
        rows.insert(
            KEY_AUTH,
            json!({"id": "1", "key": "0x1F", "ttl": 1700000000.75}),
        );
        rows.insert(KEY_AUTH, json!({"id": "2", "key": null, "ttl": null}));
        let text = render(&json!([{"key": "cluster_id", "value": "c"}]), &rows);
        assert!(
            text.starts_with(
                "_format_version: \"3.0\"\n_transform: false\nparameters:\n- key: \"cluster_id\"\n  value: \"c\"\n"
            ),
            "{text}"
        );
        assert!(text.contains("\n  name: \"on\"\n"), "{text}");
        assert!(text.contains("\n    \"on\":\n      - "), "{text}");
        assert!(!text.contains("certificates:\n"), "{text}");
        let document: Value = serde_norway::from_str(&text).unwrap();
        let service = &document["services"][0];
        assert_eq!(service["tags"], rows.rows("services")[0]["tags"]);
        assert!(service["path"].is_null());
        let route = &document["routes"][0];
        assert_eq!(route["service"], service["id"]);
        assert_eq!(route["headers"], rows.rows("routes")[0]["headers"]);
        assert_eq!(route["snis"], json!([]));
        assert_eq!(
            document[KEY_AUTH],
            json!([{"id": "1", "key": "0x1F", "ttl": 1700000000}])
        );
    }

    #[test]
    fn only_entities_without_a_seed_get_a_random_id() {
        let mut document = json!({
            "services": [
                {"name": "named", "routes": [{"paths": ["/a"]}, {"name": "route"}]},
                {"id": "kept", "host": "a.test"},
            ],
            "consumers": [{"custom_id": "c", "keyauth_credentials": [{"key": "k"}, {}]}],
            "plugins": [{"name": "header-auth", "config": {"keys": [{"kid": "x"}]}}],
        });
        normalize(document.as_object_mut().unwrap());
        let services = &document["services"];
        assert!(services[0].get("id").is_none());
        assert!(services[0]["routes"][0]["id"].is_string());
        assert!(services[0]["routes"][1].get("id").is_none());
        assert_eq!(services[1]["id"], "kept");
        let consumer = &document["consumers"][0];
        assert!(consumer["id"].is_string());
        assert!(consumer["keyauth_credentials"][0].get("id").is_none());
        assert!(consumer["keyauth_credentials"][1]["id"].is_string());
        assert!(
            document["plugins"][0]["config"]["keys"][0]
                .get("id")
                .is_none()
        );
    }

    #[test]
    fn deprecated_redis_fields_become_the_redis_record() {
        let mut document = json!({"services": [{"name": "s", "plugins": [
            {"name": "rate-limiting", "config": {"redis_host": "a", "redis_port": 1, "redis_ssl": null}},
            {"name": "rate-limiting", "config": {"redis_host": "a", "redis_port": 2,
                "redis_ssl": true, "redis": {"host": "a", "port": 1, "ssl": false}}},
            {"name": "other", "config": {"redis_host": "a"}},
        ]}]});
        normalize(document.as_object_mut().unwrap());
        let plugins = &document["services"][0]["plugins"];
        assert_eq!(
            plugins[0]["config"],
            json!({"redis": {"host": "a", "port": 1}})
        );
        assert_eq!(
            plugins[1]["config"],
            json!({"redis_port": 2, "redis": {"host": "a", "port": 1, "ssl": false}})
        );
        assert_eq!(plugins[2]["config"], json!({"redis_host": "a"}));
    }

    #[test]
    fn conflicts_never_show_an_api_key() {
        let change = Change {
            name: KEY_AUTH,
            old: None,
            new: Some(json!({"id": "1", "key": "secret-key"})),
        };
        let message = violation(&change, "23505", "keyauth_credentials_ws_id_key_unique", "");
        assert!(message.contains("UNIQUE violation"), "{message}");
        assert!(!message.contains("secret-key"), "{message}");
    }
}
