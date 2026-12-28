use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use lru::LruCache;

// Charge a conservative allowance for each node and its hash table slot.
const MIB: usize = 1024 * 1024;
const MAX_BYTES: usize = 12 * MIB;
const ENTRY_BYTES: usize = 160;

struct Entries {
    lru: LruCache<Vec<u8>, Entry>,
    bytes: usize,
    capacity: usize,
}

impl Entries {
    fn new(capacity: usize) -> Self {
        Self {
            lru: LruCache::unbounded(),
            bytes: 0,
            capacity,
        }
    }

    fn remove(&mut self, key: &[u8]) {
        if let Some(entry) = self.lru.pop(key) {
            self.bytes -= entry.cost(key);
        }
    }

    fn insert(&mut self, key: &[u8], entry: Entry) {
        let cost = entry.cost(key);
        if cost > self.capacity {
            return;
        }
        self.remove(key);
        while self.bytes > self.capacity - cost {
            let Some((old, entry)) = self.lru.pop_lru() else {
                break;
            };
            self.bytes -= entry.cost(&old);
        }
        self.lru.put(key.to_vec(), entry);
        self.bytes += cost;
    }
}

fn deadline(now: Instant, ttl: Option<Duration>) -> Option<Instant> {
    ttl.map(|duration| now.checked_add(duration).unwrap_or(now))
}

/// Dictionary shared by all threads, with byte string keys and per key expiry.
///
/// Supports numeric counters and byte strings. Evicts least recently used
/// keys under pressure. Expired keys are also removed by `flush_expired`.
// shortcut: one global mutex, upgrade to a sharded map if it shows in profiles.
pub struct SharedDict {
    entries: Mutex<Entries>,
}

#[derive(Clone, Copy)]
enum Number {
    Integer(i64),
    Float(f64),
}

impl Number {
    fn integer(self) -> i64 {
        match self {
            Self::Integer(value) => value,
            Self::Float(value) => value as i64,
        }
    }

    fn float(self) -> f64 {
        match self {
            Self::Integer(value) => value as f64,
            Self::Float(value) => value,
        }
    }
}

enum Value {
    Number(Number),
    Bytes(bytes::Bytes),
    Entity(Option<Arc<serde_json::Value>>, usize),
}

struct Entry {
    value: Value,
    expires_at: Option<Instant>,
}

impl Entry {
    fn number(&self) -> Option<Number> {
        match self.value {
            Value::Number(number) => Some(number),
            _ => None,
        }
    }

    fn cost(&self, key: &[u8]) -> usize {
        ENTRY_BYTES
            + key.len()
            + match &self.value {
                Value::Number(_) => 0,
                Value::Bytes(bytes) => bytes.len(),
                Value::Entity(_, bytes) => *bytes,
            }
    }

    fn live(&self, now: Instant) -> bool {
        self.expires_at.is_none_or(|t| t > now)
    }
}

impl Default for SharedDict {
    fn default() -> Self {
        Self::with_capacity(MAX_BYTES)
    }
}

impl SharedDict {
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            entries: Mutex::new(Entries::new(capacity)),
        }
    }

    pub fn capacity(&self) -> usize {
        self.lock().capacity
    }

    pub(crate) fn clear(&self) {
        let mut entries = self.lock();
        entries.lru.clear();
        entries.bytes = 0;
    }

    pub(crate) fn cached_entity(&self, key: &[u8]) -> Option<Option<Arc<serde_json::Value>>> {
        match &self.lock().lru.get(key)?.value {
            Value::Entity(value, _) => Some(value.clone()),
            _ => None,
        }
    }

    pub(crate) fn cache_entity(
        &self,
        key: &[u8],
        value: Option<Arc<serde_json::Value>>,
        bytes: usize,
    ) {
        self.lock().insert(
            key,
            Entry {
                value: Value::Entity(value, bytes),
                expires_at: None,
            },
        );
    }

    /// `dict:get(key)`.
    pub fn get(&self, key: impl AsRef<[u8]>) -> Option<i64> {
        self.get_at(key, Instant::now())
    }

    /// Reads a counter that can hold fractional increments.
    pub fn get_float(&self, key: impl AsRef<[u8]>) -> Option<f64> {
        self.get_number_at(key.as_ref(), Instant::now())
            .map(Number::float)
    }

    /// Atomically increments a fractional counter, creating it from zero.
    pub fn incr_float(&self, key: impl AsRef<[u8]>, by: f64, ttl: Option<Duration>) -> f64 {
        self.update(key.as_ref(), ttl, Instant::now(), |previous| {
            Number::Float(previous.map_or(0.0, Number::float) + by)
        })
        .float()
    }

    /// `dict:set(key, value, exptime)`. `ttl = None` never expires.
    pub fn set(&self, key: impl AsRef<[u8]>, value: i64, ttl: Option<Duration>) {
        self.set_at(key, value, ttl, Instant::now());
    }

    /// `dict:incr(key, by, init, init_ttl)`: if the key is missing or expired,
    /// it is created as `init + by` with `init_ttl`. Existing keys keep their
    /// expiry. Returns the new value.
    pub fn incr(
        &self,
        key: impl AsRef<[u8]>,
        by: i64,
        init: i64,
        init_ttl: Option<Duration>,
    ) -> i64 {
        self.incr_at(key, by, init, init_ttl, Instant::now())
    }

    pub fn get_bytes(&self, key: &[u8]) -> Option<bytes::Bytes> {
        let mut map = self.lock();
        match &map.lru.get(key).filter(|e| e.live(Instant::now()))?.value {
            Value::Bytes(value) => Some(value.clone()),
            _ => None,
        }
    }

    /// Store a logout marker without evicting any unexpired revocations.
    pub fn safe_marker(&self, key: &[u8], ttl: Duration) -> bool {
        let mut map = self.lock();
        let now = Instant::now();
        if map.lru.peek(key).is_some_and(|entry| entry.live(now)) {
            return true;
        }
        let entry = Entry {
            value: Value::Number(Number::Integer(1)),
            expires_at: deadline(now, Some(ttl)),
        };
        let cost = entry.cost(key);
        if map.capacity - map.bytes < cost {
            drop(map);
            self.flush_expired();
            map = self.lock();
            if map.capacity - map.bytes < cost {
                return false;
            }
        }
        map.insert(key, entry);
        true
    }

    pub fn store_bytes(
        &self,
        key: &[u8],
        value: bytes::Bytes,
        ttl: Option<Duration>,
        only_if_missing: bool,
    ) -> bool {
        let mut map = self.lock();
        let now = Instant::now();
        if only_if_missing && map.lru.peek(key).is_some_and(|entry| entry.live(now)) {
            return false;
        }
        let entry = Entry {
            value: Value::Bytes(value),
            expires_at: deadline(now, ttl),
        };
        if entry.cost(key) > map.capacity {
            return false;
        }
        map.insert(key, entry);
        true
    }

    pub fn delete_bytes_if(&self, key: &[u8], value: &[u8]) {
        let mut map = self.lock();
        if let Some(entry) = map.lru.peek(key)
            && matches!(&entry.value, Value::Bytes(previous) if previous.as_ref() == value)
        {
            map.remove(key);
        }
    }

    pub fn keys_with_prefix(&self, prefix: &[u8]) -> Vec<Vec<u8>> {
        let now = Instant::now();
        self.lock()
            .lru
            .iter()
            .filter(|(key, entry)| key.starts_with(prefix) && entry.live(now))
            .map(|(key, _)| key.clone())
            .collect()
    }

    /// `dict:delete(key)`.
    pub fn delete(&self, key: impl AsRef<[u8]>) {
        self.lock().remove(key.as_ref());
    }

    /// `dict:flush_expired()`. Returns the number of removed keys.
    pub fn flush_expired(&self) -> usize {
        let now = Instant::now();
        let mut map = self.lock();
        let Entries { lru, bytes, .. } = &mut *map;
        let before = lru.len();
        lru.retain(|key, entry| {
            if entry.live(now) {
                return true;
            }
            *bytes -= entry.cost(key);
            false
        });
        before - lru.len()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // A panic while holding the lock cannot leave an entry half written.
        self.entries.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn get_at(&self, key: impl AsRef<[u8]>, now: Instant) -> Option<i64> {
        self.get_number_at(key.as_ref(), now).map(Number::integer)
    }

    fn get_number_at(&self, key: &[u8], now: Instant) -> Option<Number> {
        self.lock()
            .lru
            .get(key)
            .filter(|e| e.live(now))
            .and_then(Entry::number)
    }

    fn set_at(&self, key: impl AsRef<[u8]>, value: i64, ttl: Option<Duration>, now: Instant) {
        let expires_at = deadline(now, ttl);
        self.lock().insert(
            key.as_ref(),
            Entry {
                value: Value::Number(Number::Integer(value)),
                expires_at,
            },
        );
    }

    fn incr_at(
        &self,
        key: impl AsRef<[u8]>,
        by: i64,
        init: i64,
        init_ttl: Option<Duration>,
        now: Instant,
    ) -> i64 {
        self.update(key.as_ref(), init_ttl, now, |previous| {
            Number::Integer(previous.map_or(init, Number::integer).saturating_add(by))
        })
        .integer()
    }

    fn update(
        &self,
        key: &[u8],
        ttl: Option<Duration>,
        now: Instant,
        increment: impl FnOnce(Option<Number>) -> Number,
    ) -> Number {
        let mut map = self.lock();
        if let Some(entry) = map.lru.get_mut(key).filter(|entry| entry.live(now)) {
            let value = increment(entry.number());
            if entry.number().is_some() {
                entry.value = Value::Number(value);
                return value;
            }
            let expires_at = entry.expires_at;
            map.insert(
                key,
                Entry {
                    value: Value::Number(value),
                    expires_at,
                },
            );
            value
        } else {
            let value = increment(None);
            let expires_at = deadline(now, ttl);
            map.insert(
                key,
                Entry {
                    value: Value::Number(value),
                    expires_at,
                },
            );
            value
        }
    }
}

/// Registry of named dictionaries (`ngx.shared`), created on first use.
#[derive(Default)]
pub struct SharedDicts {
    capacities: HashMap<String, usize>,
    dicts: Mutex<HashMap<String, Arc<SharedDict>>>,
    wasm_counters: std::sync::OnceLock<Arc<crate::WasmCounters>>,
}

impl SharedDicts {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_capacities(capacities: HashMap<String, usize>) -> Self {
        Self {
            capacities,
            ..Self::default()
        }
    }

    pub fn capacity(&self, name: &str) -> usize {
        if let Some(size) = self.capacities.get(name) {
            return *size;
        }
        let name = name.strip_prefix("stream_").unwrap_or(name);
        match name {
            "kong"
            | "kong_healthchecks"
            | "kong_cluster_events"
            | "kong_secrets"
            | "kong_dns_cache"
            | "prometheus_metrics"
            | "kyorux_oidc" => 5 * MIB,
            "kong_locks" => 8 * MIB,
            "kong_core_db_cache" | "kong_db_cache" => 128 * MIB,
            "kyorux_oidc_locks" => MIB,
            "kyorux_oidc_state" => 16 * MIB,
            _ => MAX_BYTES,
        }
    }

    /// Snapshot of (name, free bytes, capacity) for native dictionaries.
    pub fn usage(&self) -> Vec<(String, usize, usize)> {
        self.dicts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .iter()
            .map(|(name, dict)| {
                let entries = dict.lock();
                (
                    name.clone(),
                    entries.capacity - entries.bytes,
                    entries.capacity,
                )
            })
            .collect()
    }

    pub fn wasm_counters(&self) -> Arc<crate::WasmCounters> {
        self.wasm_counters
            .get_or_init(|| {
                Arc::new(crate::WasmCounters::new(
                    self.capacity("kyorux_wasm_counters"),
                ))
            })
            .clone()
    }

    pub fn get(&self, name: &str) -> Arc<SharedDict> {
        self.dicts
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(name.into())
            .or_insert_with(|| Arc::new(SharedDict::with_capacity(self.capacity(name))))
            .clone()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn logout_markers_never_displace_live_records() {
        let dict = SharedDict::with_capacity(ENTRY_BYTES + 32);
        let ttl = Duration::from_secs(60);
        assert!(dict.safe_marker(b"first", ttl));
        assert!(dict.safe_marker(b"first", ttl));
        assert!(!dict.safe_marker(b"second", ttl));
        assert_eq!(dict.get(b"first"), Some(1));
        assert_eq!(dict.get(b"second"), None);
        assert_eq!(
            SharedDicts::default().capacity("kyorux_oidc_state"),
            16 * MIB
        );
    }

    #[test]
    fn bounded_dict_keeps_hot_counters_and_reclaims_key_bytes() {
        let d = SharedDict::default();
        let large = vec![0; 1024 * 1024];
        d.set("hot", 1, None);
        for i in 0..15 {
            let mut key = large.clone();
            key[0] = i;
            d.set(&key, i.into(), None);
            assert_eq!(d.get("hot"), Some(1));
        }
        assert_eq!(d.get(&large), None);
        d.delete("hot");
        d.set("new", 1, Some(Duration::ZERO));
        assert_eq!(d.flush_expired(), 1);
        assert!(d.lock().bytes <= MAX_BYTES);
    }

    #[test]
    fn configured_budget_evicts_lru_by_bytes() {
        let registry =
            SharedDicts::with_capacities(HashMap::from([("kong".into(), 2 * (ENTRY_BYTES + 1))]));
        let dict = registry.get("kong");
        dict.set("a", 1, None);
        dict.set("b", 2, None);
        assert_eq!(dict.get("a"), Some(1));
        dict.set("c", 3, None);
        assert_eq!(dict.get("a"), Some(1));
        assert_eq!(dict.get("b"), None);
        assert_eq!(dict.get("c"), Some(3));
        assert!(!dict.store_bytes(b"a", bytes::Bytes::from(vec![0; 512]), None, false));
        assert_eq!(dict.get("a"), Some(1));
        assert_eq!(
            registry.usage(),
            [("kong".to_owned(), 0, 2 * (ENTRY_BYTES + 1))]
        );
        assert_eq!(registry.capacity("kong_locks"), 8 * MIB);
    }

    #[test]
    fn counter_and_deadline_arithmetic_never_wraps() {
        let d = SharedDict::default();
        assert_eq!(d.incr("k", 1, i64::MAX, None), i64::MAX);
        assert_eq!(d.incr("k", 1, 0, None), i64::MAX);
        d.set("k", 1, Some(Duration::MAX));
        assert_eq!(d.get("k"), None);
    }

    #[test]
    fn incr_initializes_then_accumulates_and_expires() {
        let d = SharedDict::default();
        let t0 = Instant::now();
        let ttl = Some(Duration::from_secs(60));
        assert_eq!(d.incr_at("k", 1, 0, ttl, t0), 1);
        assert_eq!(d.incr_at("k", 2, 0, ttl, t0 + Duration::from_secs(10)), 3);
        assert_eq!(d.get_at("k", t0 + Duration::from_secs(59)), Some(3));
        assert_eq!(d.get_at("k", t0 + Duration::from_secs(60)), None);
        // Expired key restarts from init with a fresh ttl.
        assert_eq!(d.incr_at("k", 1, 0, ttl, t0 + Duration::from_secs(61)), 1);
    }

    #[test]
    fn registry_returns_same_dict_by_name() {
        let r = SharedDicts::new();
        r.get("a").set("x", 5, None);
        assert_eq!(r.get("a").get("x"), Some(5));
        assert_eq!(r.get("b").get("x"), None);
    }

    #[test]
    fn concurrent_incr_is_atomic() {
        let d = Arc::new(SharedDict::default());
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let d = d.clone();
                std::thread::spawn(move || {
                    for _ in 0..1000 {
                        d.incr("k", 1, 0, None);
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert_eq!(d.get("k"), Some(8000));
    }
}
