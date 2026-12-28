use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, Result};
use kyorux_config::RouterFlavor;
use serde_json::{Map, Value, json};
use tokio::time::{Instant, timeout};
use tokio_postgres::{Client, IsolationLevel, Transaction};
use uuid::Uuid;

use crate::control::Snapshot;
use crate::reload::Reload;

const PAGE_SIZE: usize = 1000;
pub(super) const KEY_AUTH: &str = "keyauth_credentials";

// Logical DAO names, storage relations and the foreign keys in the migrated
// Kyorux schema. An absent plugin DAO is normal when the plugin is disabled.
// Imports insert in this order, so an entity follows the ones it references.
struct Entity {
    name: &'static str,
    foreign: &'static [&'static str],
    plugin: Option<&'static str>,
}

impl Entity {
    const fn core(name: &'static str, foreign: &'static [&'static str]) -> Self {
        Self {
            name,
            foreign,
            plugin: None,
        }
    }

    const fn credential(name: &'static str, plugin: &'static str) -> Self {
        Self {
            name,
            foreign: &["consumer"],
            plugin: Some(plugin),
        }
    }
}

const ENTITIES: &[Entity] = &[
    Entity::core("certificates", &[]),
    Entity::core("ca_certificates", &[]),
    Entity::core("services", &["client_certificate"]),
    Entity::core("routes", &["service"]),
    Entity::core("consumers", &[]),
    Entity::core("plugins", &["service", "route", "consumer"]),
    Entity::core("upstreams", &["client_certificate"]),
    Entity::core("targets", &["upstream"]),
    Entity::core("snis", &["certificate"]),
    Entity::core("vaults", &[]),
    Entity::core("key_sets", &[]),
    Entity::core("keys", &["set"]),
    Entity::credential(KEY_AUTH, "key-auth"),
    Entity::credential("basicauth_credentials", "basic-auth"),
    Entity::credential("hmacauth_credentials", "hmac-auth"),
    Entity::credential("jwt_secrets", "jwt"),
    Entity::credential("acls", "acl"),
    Entity::credential("oauth2_credentials", "oauth2"),
];

pub(super) struct Entities {
    pub(super) workspace: Uuid,
    pub(super) db_time: f64,
    rows: BTreeMap<&'static str, Vec<Value>>,
    expires: BTreeMap<String, Instant>,
    decrypted_keys: BTreeMap<Uuid, String>,
    parameters: Vec<Value>,
    workspace_row: Value,
}

impl Entities {
    pub(super) async fn read(
        client: &mut Client,
        limit: Duration,
        reload: &Reload,
    ) -> Result<Self> {
        let tx = timeout(
            limit,
            client
                .build_transaction()
                .isolation_level(IsolationLevel::RepeatableRead)
                .read_only(true)
                .start(),
        )
        .await??;
        let loaded = Self::load(&tx, limit, reload).await?;
        timeout(limit, tx.rollback()).await??;
        Ok(loaded)
    }

    pub(super) async fn load(
        tx: &Transaction<'_>,
        limit: Duration,
        reload: &Reload,
    ) -> Result<Self> {
        let row = timeout(
            limit,
            tx.query_opt(
                "SELECT id, extract(epoch FROM transaction_timestamp())::float8,
                 to_jsonb(w) || jsonb_build_object(
                    'meta', coalesce(meta, '{}'::jsonb), 'config', coalesce(config, '{}'::jsonb),
                    'created_at', floor(extract(epoch FROM created_at))::bigint,
                    'updated_at', floor(extract(epoch FROM updated_at))::bigint)
             FROM workspaces w WHERE name = 'default'",
                &[],
            ),
        )
        .await?
        .context("reading workspaces")?
        .context("workspaces: missing default workspace (run kong migrations bootstrap)")?;
        let db_time = row.try_get::<_, f64>(1)?;
        let sampled = Instant::now();
        let workspace: Uuid = row.try_get(0)?;
        let unsupported = timeout(
            limit,
            tx.query_one(
                "SELECT EXISTS(SELECT 1 FROM filter_chains WHERE ws_id = $1 AND enabled)",
                &[&workspace],
            ),
        )
        .await?
        .context("checking filter_chains")?;
        anyhow::ensure!(
            !unsupported.try_get::<_, bool>(0)?,
            "filter_chains: unsupported entity"
        );
        let parameters = timeout(
            limit,
            tx.query(
                "SELECT jsonb_build_object('key', key, 'value', value, \
                'created_at', floor(extract(epoch FROM created_at))::bigint) \
             FROM parameters WHERE key = 'cluster_id'",
                &[],
            ),
        )
        .await?
        .context("reading parameters")?
        .iter()
        .map(|row| row.try_get(0))
        .collect::<Result<Vec<_>, _>>()?;
        let mut loaded = Self {
            workspace,
            db_time,
            rows: BTreeMap::new(),
            expires: BTreeMap::new(),
            decrypted_keys: BTreeMap::new(),
            parameters,
            workspace_row: row.try_get(2)?,
        };
        for entity in ENTITIES {
            if entity.plugin.is_none_or(|name| reload.plugin_loaded(name)) {
                loaded
                    .read_entity(tx, entity, limit, reload, sampled)
                    .await
                    .with_context(|| format!("reading {}", entity.name))?;
            }
        }
        Ok(loaded)
    }

    async fn read_entity(
        &mut self,
        tx: &Transaction<'_>,
        entity: &Entity,
        limit: Duration,
        reload: &Reload,
        sampled: Instant,
    ) -> Result<()> {
        let relation = relation(entity.name);
        let ttl = entity.name == KEY_AUTH;
        let expires = if ttl {
            "extract(epoch FROM e.ttl)::float8"
        } else {
            "NULL::float8"
        };
        let ttl_filter = if ttl {
            "AND (ttl IS NULL OR ttl >= transaction_timestamp())"
        } else {
            ""
        };
        let workspace = if entity.name == "ca_certificates" {
            ""
        } else {
            "AND e.ws_id = $2"
        };
        let updated_at = if entity.plugin.is_none() {
            ", 'updated_at', extract(epoch FROM e.updated_at)"
        } else {
            ""
        };
        // Using to_jsonb preserves arrays (including JSONB arrays), JSON plugin
        // config and nullable columns without enumerating each field in SQL.
        let statement = timeout(limit, tx.prepare(&format!(
            "SELECT e.id, to_jsonb(e) - 'ws_id' - 'cache_key' - 'ttl' \
                 || jsonb_build_object('created_at', extract(epoch FROM e.created_at){updated_at}), {expires} \
             FROM \"{relation}\" e WHERE ($1::uuid IS NULL OR e.id > $1) \
             {workspace} {ttl_filter} ORDER BY e.id LIMIT {PAGE_SIZE}"
        ))).await??;
        let mut last: Option<Uuid> = None;
        let mut rows = Vec::new();
        loop {
            let args: &[&(dyn tokio_postgres::types::ToSql + Sync)] = if workspace.is_empty() {
                &[&last]
            } else {
                &[&last, &self.workspace]
            };
            let page = timeout(limit, tx.query(&statement, args)).await??;
            let count = page.len();
            for record in page {
                let id: Uuid = record.try_get(0)?;
                let mut row: Map<String, Value> = match record.try_get(1)? {
                    Value::Object(row) => row,
                    _ => anyhow::bail!("expected an entity record"),
                };
                if ttl
                    && let Some(key) = row["key"].as_str()
                    && let std::borrow::Cow::Owned(key) = kyorux_pdk::KeyAuthEncryption::read_value(
                        reload.settings.key_auth_encryption.as_deref(),
                        key,
                    )
                    .map_err(anyhow::Error::msg)?
                {
                    self.decrypted_keys.insert(id, key);
                }
                if let Some(value) = record.try_get::<_, Option<f64>>(2)? {
                    let expires = super::deadline(sampled, value - self.db_time)
                        .context("ttl: timestamp outside the supported range")?;
                    self.expires.insert(id.to_string(), expires);
                    row.insert("ttl".into(), json!(value));
                }
                for field in entity.foreign {
                    let value = row.remove(&format!("{field}_id")).unwrap_or(Value::Null);
                    row.insert((*field).into(), value);
                }
                rows.push(Value::Object(row));
                last = Some(id);
            }
            if count < PAGE_SIZE {
                break;
            }
        }
        self.rows.insert(entity.name, rows);
        Ok(())
    }

    pub(super) fn next_expiration(&self) -> Option<Instant> {
        self.expires.values().copied().min()
    }

    pub(super) fn expire(&mut self, now: Instant) {
        if let Some(rows) = self.rows.get_mut(KEY_AUTH) {
            rows.retain(|row| {
                let id = row["id"].as_str().expect("credential with UUID");
                if self.expires.get(id).is_some_and(|at| *at <= now) {
                    self.expires.remove(id);
                    if let Ok(id) = Uuid::parse_str(id) {
                        self.decrypted_keys.remove(&id);
                    }
                    false
                } else {
                    true
                }
            });
        }
    }

    pub(super) fn project(&self, reload: &Reload, decrypt: bool) -> (Value, Snapshot) {
        let mut document = Map::new();
        let mut admin = Snapshot::default();
        if reload.admin_enabled {
            admin.set_expirations(self.expires.clone());
        }
        let expressions = reload.router_flavor() == RouterFlavor::Expressions;
        document.insert("_format_version".into(), json!("3.0"));
        document.insert("_transform".into(), json!(false));
        document.insert("parameters".into(), json!(self.parameters));
        for entity in ENTITIES {
            let Some(rows) = self.rows.get(entity.name) else {
                continue;
            };
            let mut declarative = Vec::with_capacity(rows.len());
            for row in rows {
                let mut row = row.as_object().expect("entity is an object").clone();
                if entity.name == "routes" && !expressions && row["expression"].is_null() {
                    row.remove("expression");
                    row.remove("priority");
                }
                if entity.name == "routes" && expressions && row["priority"].is_null() {
                    row.insert("priority".into(), json!(0));
                }
                if entity.name != "targets" {
                    for field in ["created_at", "updated_at"] {
                        if let Some(value) = row.get_mut(field)
                            && let Some(number) = value.as_f64()
                        {
                            *value = json!(number.floor() as i64);
                        }
                    }
                }
                if reload.admin_enabled {
                    let mut api = row.clone();
                    if entity.name == KEY_AUTH {
                        api.entry("ttl").or_insert(Value::Null);
                        if decrypt
                            && !self.decrypted_keys.is_empty()
                            && let Some(key) = row["id"]
                                .as_str()
                                .and_then(|id| Uuid::parse_str(id).ok())
                                .and_then(|id| self.decrypted_keys.get(&id))
                        {
                            api.insert("key".into(), json!(key));
                        }
                    }
                    for &key in entity.foreign {
                        if let Some(value) = api.get_mut(key).filter(|value| !value.is_null()) {
                            *value = json!({"id": value});
                        }
                    }
                    admin.insert(entity.name, Value::Object(api));
                }
                row.remove("ttl");
                if entity.name == KEY_AUTH && row["key"].is_null() {
                    continue;
                }
                declarative.push(Value::Object(row));
            }
            document.insert(entity.name.into(), Value::Array(declarative));
        }
        (Value::Object(document), admin)
    }

    pub(super) fn prepare(
        &self,
        reload: &Reload,
    ) -> Result<Option<crate::Revision>, Vec<kyorux_config::ConfigError>> {
        let hash = format!(
            "{:x}",
            md5::compute(
                if reload.data_planes.get().is_some() {
                    serde_json::to_vec(&(&self.rows, &self.parameters, &self.workspace_row))
                } else {
                    serde_json::to_vec(&(&self.rows, &self.parameters, self.workspace))
                }
                .expect("serializable database rows")
            )
        );
        if reload
            .active
            .load()
            .as_ref()
            .is_some_and(|active| active.hash == hash)
        {
            return Ok(None);
        }
        let (mut document, admin) = self.project(reload, true);
        let mut revision = reload.build_revision(&document.to_string(), &hash, Some(admin))?;
        if reload.data_planes.get().is_some() {
            document["workspaces"] = json!([self.workspace_row]);
            // The on-read transformation returns reversible Key Auth keys.
            // Export absolute expiration, never the Admin countdown.
            if let Some(keys) = document.get_mut(KEY_AUTH).and_then(Value::as_array_mut) {
                let stored = revision
                    .admin
                    .rows(KEY_AUTH)
                    .iter()
                    .filter(|row| !row["key"].is_null());
                for (key, row) in keys.iter_mut().zip(stored) {
                    debug_assert_eq!(key["id"], row["id"]);
                    key["key"] = row["key"].clone();
                    key["ttl"] = json!(row["ttl"].as_f64().map(|t| t.floor() as i64));
                }
            }
            revision.export = Some(std::sync::Arc::new(crate::hybrid::Export::new(document)));
        }
        Ok(Some(revision))
    }
}

pub(super) fn relation(name: &'static str) -> &'static str {
    if name == "vaults" { "sm_vaults" } else { name }
}

pub(crate) fn supported(name: &str) -> bool {
    names().any(|(entity, _)| entity == name)
}

/// Entities in dependency order, with the plugin that owns each table.
pub(super) fn names() -> impl Iterator<Item = (&'static str, Option<&'static str>)> {
    ENTITIES
        .iter()
        .map(|entity| (entity.name, entity.plugin))
        .chain([(crate::control::entities::OAUTH2_TOKENS, Some("oauth2"))])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entities_follow_the_ones_they_reference() {
        let mut seen = Vec::new();
        for entity in ENTITIES {
            for field in entity.foreign {
                let reference = match *field {
                    "client_certificate" => "certificates".to_owned(),
                    "set" => "key_sets".to_owned(),
                    field => format!("{field}s"),
                };
                assert!(seen.contains(&reference), "{}.{field}", entity.name);
            }
            seen.push(entity.name.to_owned());
        }
    }
}
