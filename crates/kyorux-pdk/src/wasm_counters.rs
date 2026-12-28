use std::{
    collections::{BTreeSet, HashMap, HashSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

// Charge bounded names, keys, namespace and expiry index nodes conservatively.
const KEY_BYTES: usize = 256;
const ENTRY_BYTES: usize = 1024;

type Key = (String, String);

struct Entry {
    value: i64,
    expiry: Option<Instant>,
}

impl Entry {
    fn live(&self, now: Instant) -> bool {
        self.expiry.is_none_or(|expiry| expiry > now)
    }
}

#[derive(Default)]
struct Namespace {
    entries: HashMap<Arc<Key>, Entry>,
    expiry: BTreeSet<(Instant, Arc<Key>)>,
}

#[derive(Default)]
struct State {
    namespaces: HashMap<String, Namespace>,
    expiry: BTreeSet<(Instant, String, Arc<Key>)>,
    count: usize,
    active: Option<HashSet<String>>,
}

impl State {
    fn remove(&mut self, plugin: &str, key: &Key) {
        let namespace = self.namespaces.get_mut(plugin).expect("counter namespace");
        if let Some((key, entry)) = namespace.entries.remove_entry(key) {
            self.count -= 1;
            if let Some(expiry) = entry.expiry {
                namespace.expiry.remove(&(expiry, key.clone()));
                self.expiry
                    .remove(&(expiry, plugin.to_owned(), key.clone()));
            }
        }
        if namespace.entries.is_empty() {
            self.namespaces.remove(plugin);
        }
    }

    fn reclaim(&mut self, plugin: &str, now: Instant) {
        // One expired entry in the caller's namespace is enough to make
        // room for one new key, even when both quotas are full.
        let local = self
            .namespaces
            .get(plugin)
            .and_then(|namespace| namespace.expiry.first())
            .filter(|(expiry, _)| *expiry <= now)
            .map(|(_, key)| key.clone());
        if let Some(key) = local {
            self.remove(plugin, &key);
        } else if let Some((expiry, namespace, key)) = self.expiry.first().cloned()
            && expiry <= now
        {
            self.remove(&namespace, &key);
        }
    }
}

/// Shared WebAssembly counters. Values are local to this node and lost on restart.
/// Each configured plugin has its own entry quota. Expiry indices ensure that
/// new keys can reclaim capacity with bounded work and without evicting live keys.
pub struct WasmCounters {
    capacity: usize,
    state: Mutex<State>,
}

impl WasmCounters {
    pub fn new(bytes: usize) -> Self {
        Self {
            capacity: bytes / ENTRY_BYTES,
            state: Mutex::new(State::default()),
        }
    }

    fn key(plugin: &str, name: &str, key: &str) -> Result<Key, &'static str> {
        if name.len() + key.len() > KEY_BYTES {
            return Err("counter name and key exceed 256 bytes");
        }
        if plugin.len() > KEY_BYTES {
            return Err("counter namespace exceeds 256 bytes");
        }
        Ok((name.into(), key.into()))
    }

    /// Retire removed configured plugins at revision publication. Old requests
    /// cannot recreate retired namespaces after publication.
    pub fn retain_namespaces(&self, active: HashSet<String>) {
        let mut state = self.state.lock().expect("Wasm counter lock");
        state.namespaces.retain(|plugin, _| active.contains(plugin));
        state
            .expiry
            .retain(|(_, plugin, _)| active.contains(plugin));
        state.count = state.namespaces.values().map(|n| n.entries.len()).sum();
        state.active = Some(active);
    }

    pub fn get(&self, plugin: &str, name: &str, key: &str) -> Option<i64> {
        let key = Self::key(plugin, name, key).ok()?;
        let mut state = self.state.lock().expect("Wasm counter lock");
        let entry = state.namespaces.get(plugin)?.entries.get(&key)?;
        if entry.live(Instant::now()) {
            return Some(entry.value);
        }
        state.remove(plugin, &key);
        None
    }

    pub fn incr(
        &self,
        plugin: &str,
        name: &str,
        key: &str,
        by: i64,
        ttl: Duration,
        quota: usize,
    ) -> Result<i64, &'static str> {
        let key = Self::key(plugin, name, key)?;
        let now = Instant::now();
        let mut state = self.state.lock().expect("Wasm counter lock");
        if state
            .active
            .as_ref()
            .is_some_and(|active| !active.contains(plugin))
        {
            return Err("counter namespace retired");
        }
        if let Some(entry) = state
            .namespaces
            .get_mut(plugin)
            .and_then(|namespace| namespace.entries.get_mut(&key))
            && entry.live(now)
        {
            entry.value = entry.value.checked_add(by).ok_or("counter overflow")?;
            return Ok(entry.value);
        }
        let expiry = if ttl.is_zero() {
            None
        } else {
            Some(now.checked_add(ttl).ok_or("counter TTL too large")?)
        };
        if state
            .namespaces
            .get(plugin)
            .is_some_and(|n| n.entries.contains_key(&key))
        {
            state.remove(plugin, &key);
        } else {
            state.reclaim(plugin, now);
        }
        if state.count >= self.capacity
            || state.namespaces.get(plugin).map_or(0, |n| n.entries.len()) >= quota
        {
            return Err("counter quota exceeded");
        }
        let key = Arc::new(key);
        let namespace = state.namespaces.entry(plugin.into()).or_default();
        namespace
            .entries
            .insert(key.clone(), Entry { value: by, expiry });
        if let Some(expiry) = expiry {
            namespace.expiry.insert((expiry, key.clone()));
            state.expiry.insert((expiry, plugin.into(), key));
        }
        state.count += 1;
        Ok(by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn counter_expiry_reclaims_capacity_without_evicting_live_entries() {
        let dict = WasmCounters::new(ENTRY_BYTES * 2);
        assert_eq!(
            dict.incr("one", "c", "old", 2, Duration::from_nanos(1), 1),
            Ok(2)
        );
        assert_eq!(
            dict.incr("two", "c", "key", i64::MAX, Duration::ZERO, 1),
            Ok(i64::MAX)
        );
        assert_eq!(
            dict.incr("two", "c", "key", 1, Duration::ZERO, 1),
            Err("counter overflow")
        );
        assert_eq!(dict.incr("three", "c", "key", 3, Duration::ZERO, 1), Ok(3));
        assert_eq!(dict.get("one", "c", "old"), None);
        assert_eq!(dict.get("two", "c", "key"), Some(i64::MAX));
        assert!(dict.incr("four", "c", "key", 4, Duration::ZERO, 1).is_err());
    }
}

#[cfg(test)]
#[test]
fn expired_namespace_entry_makes_room_even_with_other_live_entries() {
    let dict = WasmCounters::new(ENTRY_BYTES * 10);
    dict.incr("one", "c", "expired", 1, Duration::from_millis(10), 1)
        .unwrap();
    dict.incr("other", "c", "live", 1, Duration::ZERO, 3)
        .unwrap();
    dict.incr("other", "c", "live2", 1, Duration::ZERO, 3)
        .unwrap();
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(dict.incr("one", "c", "new", 1, Duration::ZERO, 1), Ok(1));
}
