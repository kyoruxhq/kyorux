//! Typed state shared across workers and revisions when held in a static LazyLock.
//! Expiry is monotonic. Live coordination records must never be evicted.
use lru::LruCache;
use std::{
    collections::HashMap,
    hash::Hash,
    num::NonZeroUsize,
    sync::{Arc, Mutex, Weak},
    time::Duration,
};
use tokio::{
    sync::{Mutex as AsyncMutex, OwnedMutexGuard},
    time::Instant,
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Capacity {
    Reject,
    EvictLru,
}

struct Entry<V> {
    value: Arc<V>,
    expires: Instant,
}

pub struct Store<K, V> {
    entries: Mutex<LruCache<K, Entry<V>>>,
    policy: Capacity,
}

impl<K: Hash + Eq + Clone, V> Store<K, V> {
    pub fn new(limit: usize, policy: Capacity) -> Self {
        Self {
            entries: Mutex::new(LruCache::new(
                NonZeroUsize::new(limit).expect("positive capacity"),
            )),
            policy,
        }
    }

    pub fn get(&self, key: &K) -> Option<Arc<V>> {
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.get(key)?;
        if entry.expires <= Instant::now() {
            entries.pop(key);
            return None;
        }
        Some(entry.value.clone())
    }

    pub fn add(&self, key: K, value: V, ttl: Duration) -> bool {
        self.compare_exchange(key, None, Arc::new(value), ttl)
    }

    /// Replace the exact snapshot read by the caller. None requires an empty
    /// slot. A zero TTL deletes a matching entry.
    pub fn compare_exchange(
        &self,
        key: K,
        expected: Option<&Arc<V>>,
        value: Arc<V>,
        ttl: Duration,
    ) -> bool {
        let mut entries = self.entries.lock().unwrap();
        let now = Instant::now();
        let current = entries.peek(&key).filter(|e| e.expires > now);
        match (current, expected) {
            (Some(e), Some(old)) if Arc::ptr_eq(&e.value, old) => (),
            (None, None) => (),
            _ => return false,
        }
        if ttl.is_zero() {
            entries.pop(&key);
            return true;
        }
        if current.is_none()
            && self.policy == Capacity::Reject
            && entries.len() == entries.cap().get()
        {
            let Some(expired) = entries
                .iter()
                .find(|(_, e)| e.expires <= now)
                .map(|(k, _)| k.clone())
            else {
                return false;
            };
            entries.pop(&expired);
        }
        let Some(expires) = now.checked_add(ttl) else {
            return false;
        };
        entries.put(key, Entry { value, expires });
        true
    }
}

/// One asynchronous writer per key. Re-read the snapshot after admission.
/// Cancellation releases the guard, including on revision retirement.
pub struct Flights<K> {
    slots: Mutex<HashMap<K, Weak<AsyncMutex<()>>>>,
    limit: usize,
}

impl<K: Eq + Hash> Flights<K> {
    pub fn new(limit: usize) -> Self {
        Self {
            slots: Mutex::default(),
            limit,
        }
    }

    pub async fn enter(&self, key: K) -> Option<OwnedMutexGuard<()>> {
        let lock = {
            let mut slots = self.slots.lock().unwrap();
            if let Some(lock) = slots.get(&key).and_then(Weak::upgrade) {
                lock
            } else {
                if slots.len() >= self.limit {
                    slots.retain(|_, v| v.strong_count() > 0);
                    if slots.len() >= self.limit {
                        return None;
                    }
                }
                let lock = Arc::new(AsyncMutex::new(()));
                slots.insert(key, Arc::downgrade(&lock));
                lock
            }
        };
        Some(lock.lock_owned().await)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test(start_paused = true)]
    async fn expiry_and_snapshot_ownership() {
        let s = Store::new(1, Capacity::Reject);
        let ttl = Duration::from_secs(2);
        assert!(s.add("a", 1, ttl));
        let first = s.get(&"a").unwrap();
        assert!(!s.add("b", 2, ttl));
        assert!(s.compare_exchange("a", Some(&first), Arc::new(1), ttl));
        assert!(!s.compare_exchange("a", Some(&first), Arc::new(2), ttl));
        tokio::time::advance(ttl).await;
        assert!(s.add("b", 2, ttl));
        assert!(s.get(&"a").is_none());
        let cache = Store::new(1, Capacity::EvictLru);
        assert!(cache.add("a", 1, ttl) && cache.add("b", 2, ttl));
        assert!(cache.get(&"a").is_none());
    }
    #[tokio::test(start_paused = true)]
    async fn flight_is_exclusive_bounded_and_cancel_safe() {
        let flights = Flights::new(1);
        let guard = flights.enter("a").await.unwrap();
        assert!(flights.enter("b").await.is_none());
        assert!(
            tokio::time::timeout(Duration::from_secs(1), flights.enter("a"))
                .await
                .is_err()
        );
        drop(guard);
        assert!(flights.enter("b").await.is_some());
    }
}
