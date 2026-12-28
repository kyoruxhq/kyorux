use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Arc;

use serde_json::Value;

use crate::{KeyAuthEncryption, SharedDict, SharedDicts};

/// Read access to configuration entities of the active revision.
///
/// Mirrors the Kong DAO lookups plugins use (`kong.db.<entity>:select(pk)`,
/// `kong.db.<entity>:select_by_<field>(value)`), which in DB-less mode are
/// served from memory. Entities are returned as JSON with Kong field names.
pub trait EntityStore: Send + Sync {
    /// `kong.db.<entity>:select({ id = id })`.
    fn select(&self, entity: &str, id: &str) -> Option<Arc<Value>>;
    /// `kong.db.<entity>:select_by_<field>(value)` for unique fields.
    fn select_by(&self, entity: &str, field: &str, value: &str) -> Option<Arc<Value>>;
    /// Group names from `kong.db.acls:each_for_consumer({ id = consumer_id })`.
    fn acl_groups(&self, consumer_id: &str) -> &[String];
}

// Only digest equality is constant time. Hash table probes and successful
// consumer resolution still do different work from an unknown credential.
#[derive(Eq)]
struct ApiKeyDigest([u8; 32]);

impl ApiKeyDigest {
    fn new(key: &str) -> Self {
        // OpenSSL 3's one-shot function fetches the algorithm on every call.
        let mut hash = openssl::sha::Sha256::new();
        hash.update(key.as_bytes());
        Self(hash.finish())
    }
}

impl PartialEq for ApiKeyDigest {
    fn eq(&self, other: &Self) -> bool {
        openssl::memcmp::eq(&self.0, &other.0)
    }
}

impl Hash for ApiKeyDigest {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}

/// In-memory store indexed by id, declared unique fields, and ACL consumer ID.
#[derive(Default)]
pub struct MemoryStore {
    by_id: HashMap<String, HashMap<String, Arc<Value>>>,
    api_keys: HashMap<ApiKeyDigest, Arc<Value>>,
    key_auth_encryption: Option<Arc<KeyAuthEncryption>>,
    cache: Option<EntityCache>,
    by_field: HashMap<(String, String, String), Arc<Value>>,
    acl_groups: HashMap<String, Vec<String>>,
}

impl MemoryStore {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_key_auth_encryption(encryption: Option<Arc<KeyAuthEncryption>>) -> Self {
        Self {
            key_auth_encryption: encryption,
            ..Self::default()
        }
    }

    pub fn with_cache(mut self, dicts: &SharedDicts) -> Self {
        self.cache = Some(EntityCache::new(dicts));
        self
    }

    /// Inserts an entity, indexing it by `id` and by each of `unique_fields`
    /// whose value is a string.
    pub fn insert(&mut self, entity: &str, value: Value, unique_fields: &[&str]) {
        if let Some(cache) = &self.cache {
            for dictionary in [
                &cache.core,
                &cache.core_miss,
                &cache.plugin,
                &cache.plugin_miss,
            ] {
                dictionary.clear();
            }
        }
        let value = Arc::new(value);
        if let Some(id) = value.get("id").and_then(Value::as_str) {
            self.by_id
                .entry(entity.into())
                .or_default()
                .insert(id.into(), value.clone());
        }
        for field in unique_fields {
            if let Some(v) = value.get(*field).and_then(Value::as_str) {
                if entity == "keyauth_credentials" && *field == "key" {
                    self.api_keys.insert(ApiKeyDigest::new(v), value.clone());
                    continue;
                }
                self.by_field
                    .insert((entity.into(), (*field).into(), v.into()), value.clone());
            }
        }
    }

    /// Appends a group to the consumer's ACL index in DAO iteration order.
    pub fn insert_acl_group(&mut self, consumer_id: String, group: String) {
        self.acl_groups.entry(consumer_id).or_default().push(group);
    }
}

struct EntityCache {
    core: SharedDict,
    core_miss: SharedDict,
    plugin: SharedDict,
    plugin_miss: SharedDict,
}

impl EntityCache {
    fn new(dicts: &SharedDicts) -> Self {
        Self {
            core: SharedDict::with_capacity(dicts.capacity("kong_core_db_cache")),
            core_miss: SharedDict::with_capacity(dicts.capacity("kong_core_db_cache_miss")),
            plugin: SharedDict::with_capacity(dicts.capacity("kong_db_cache")),
            plugin_miss: SharedDict::with_capacity(dicts.capacity("kong_db_cache_miss")),
        }
    }

    fn lookup(
        &self,
        entity: &str,
        key: &[u8],
        find: impl FnOnce() -> Option<Arc<Value>>,
    ) -> Option<Arc<Value>> {
        let (hits, misses) = if matches!(
            entity,
            "services"
                | "routes"
                | "consumers"
                | "plugins"
                | "certificates"
                | "snis"
                | "upstreams"
                | "targets"
                | "workspaces"
                | "vaults"
        ) {
            (&self.core, &self.core_miss)
        } else {
            (&self.plugin, &self.plugin_miss)
        };
        if let Some(hit) = hits.cached_entity(key) {
            return hit;
        }
        if misses.cached_entity(key).is_some() {
            return None;
        }
        let result = find();
        if let Some(entity) = &result {
            hits.cache_entity(key, Some(entity.clone()), entity_bytes(entity));
        } else {
            misses.cache_entity(key, None, 0);
        }
        result
    }
}

fn entity_bytes(entity: &Value) -> usize {
    std::mem::size_of::<Value>()
        + match entity {
            Value::String(value) => value.capacity(),
            Value::Array(values) => values.iter().map(entity_bytes).sum(),
            Value::Object(fields) => fields
                .iter()
                .map(|(key, value)| 64 + key.capacity() + entity_bytes(value))
                .sum(),
            _ => 0,
        }
}

impl MemoryStore {
    fn cached(
        &self,
        entity: &str,
        field: &str,
        value: &str,
        find: impl FnOnce() -> Option<Arc<Value>>,
    ) -> Option<Arc<Value>> {
        let Some(cache) = &self.cache else {
            return find();
        };
        // Request-controlled identifiers and credentials do not enter the cache as raw strings.
        let mut hash = openssl::sha::Sha256::new();
        hash.update(&entity.len().to_le_bytes());
        hash.update(entity.as_bytes());
        hash.update(&field.len().to_le_bytes());
        hash.update(field.as_bytes());
        hash.update(value.as_bytes());
        cache.lookup(entity, &hash.finish(), find)
    }

    fn find_by(&self, entity: &str, field: &str, value: &str) -> Option<Arc<Value>> {
        if entity == "keyauth_credentials" && field == "key" {
            if KeyAuthEncryption::is_protected(value) {
                return None;
            }
            let lookup = |key| self.api_keys.get(&ApiKeyDigest::new(key)).cloned();
            return match &self.key_auth_encryption {
                Some(encryption) => {
                    let encoded = encryption.lookup_value(value).ok()?;
                    lookup(&encoded)
                        .or_else(|| encryption.legacy_lookup().then(|| lookup(value)).flatten())
                }
                None => lookup(value),
            };
        }
        self.by_field
            .get(&(entity.into(), field.into(), value.into()))
            .cloned()
    }
}

fn live_key_auth(entity: &str, record: &Value) -> bool {
    if entity != "keyauth_credentials" {
        return true;
    }
    record["ttl"].as_f64().is_none_or(|expires| {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .is_ok_and(|now| expires > now.as_secs() as f64)
    })
}

impl EntityStore for MemoryStore {
    fn select(&self, entity: &str, id: &str) -> Option<Arc<Value>> {
        self.by_id
            .get(entity)?
            .get(id)
            .filter(|record| live_key_auth(entity, record))
            .cloned()
    }

    fn select_by(&self, entity: &str, field: &str, value: &str) -> Option<Arc<Value>> {
        // The API key index already compares digests, so the cache only pays
        // for itself when the lookup also has to encrypt the key.
        if entity == "keyauth_credentials" && field == "key" && self.key_auth_encryption.is_none() {
            return self
                .find_by(entity, field, value)
                .filter(|record| live_key_auth(entity, record));
        }
        self.cached(entity, field, value, || self.find_by(entity, field, value))
            .filter(|record| live_key_auth(entity, record))
    }

    fn acl_groups(&self, consumer_id: &str) -> &[String] {
        self.acl_groups.get(consumer_id).map_or(&[], Vec::as_slice)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn expired_key_auth_record_is_unavailable_by_id_and_key() {
        let mut store = MemoryStore::new().with_cache(&SharedDicts::new());
        store.insert(
            "keyauth_credentials",
            json!({"id": "expired", "key": "expired-fixture", "ttl": 1.5}),
            &["key"],
        );
        assert!(store.select("keyauth_credentials", "expired").is_none());
        assert!(
            store
                .select_by("keyauth_credentials", "key", "expired-fixture")
                .is_none()
        );
    }

    #[test]
    fn select_by_id_and_unique_field() {
        let mut store = MemoryStore::new();
        store.insert(
            "keyauth_credentials",
            json!({"id": "c1", "key": "secret", "consumer": {"id": "u1"}}),
            &["key"],
        );
        assert_eq!(
            store.select("keyauth_credentials", "c1").unwrap()["key"],
            "secret"
        );
        assert_eq!(
            store
                .select_by("keyauth_credentials", "key", "secret")
                .unwrap()["id"],
            "c1"
        );
        assert!(
            store
                .select_by("keyauth_credentials", "key", "nope")
                .is_none()
        );
        assert!(store.select("consumers", "c1").is_none());
        assert!(
            store.by_field.is_empty(),
            "raw API keys must not be generic string index keys"
        );
        assert!(
            store
                .select_by("keyauth_credentials", "key", "SECRET")
                .is_none()
        );
    }
}
