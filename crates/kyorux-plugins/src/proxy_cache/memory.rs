use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use lru::LruCache;

pub(super) const MAX_BODY: usize = 1024 * 1024;
const MAX_ENTRIES: usize = 4096;
const MAX_BYTES: usize = 64 * 1024 * 1024;

pub(super) type Key = (&'static str, Option<String>, [u8; 32], [u8; 32]);

pub(super) struct Response {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub names: HashMap<HeaderName, String>,
    pub request_body: Option<Bytes>,
    pub body: Bytes,
    pub timestamp: u64,
    pub ttl: f64,
    pub vary: HashMap<HeaderName, Vec<HeaderValue>>,
}

struct Entry {
    response: Arc<Response>,
    expires: Option<Instant>,
    size: usize,
}

struct Entries {
    lru: LruCache<Key, Entry>,
    size: usize,
}

pub(super) struct Cache {
    entries: Mutex<Entries>,
    max_bytes: usize,
}

impl Default for Cache {
    fn default() -> Self {
        Self::new(MAX_BYTES)
    }
}

impl Cache {
    pub fn new(max_bytes: usize) -> Self {
        Self {
            entries: Mutex::new(Entries {
                lru: LruCache::unbounded(),
                size: 0,
            }),
            max_bytes,
        }
    }

    pub fn get(&self, key: &Key, now: Instant) -> Option<Arc<Response>> {
        let mut entries = self.entries.lock().unwrap();
        let entry = entries.lru.get(key)?;
        if entry.expires.is_none_or(|expires| expires > now) {
            return Some(entry.response.clone());
        }
        let entry = entries.lru.pop(key).expect("entry held under lock");
        entries.size -= entry.size;
        None
    }

    pub fn inspect(&self, dictionary: &str, digest: &[u8; 32]) -> Option<Arc<Response>> {
        let now = Instant::now();
        let entries = self.entries.lock().unwrap();
        entries.lru.iter().find_map(|(key, entry)| {
            (key.3 == *digest
                && key.0 == dictionary
                && entry.expires.is_none_or(|expires| expires > now))
            .then(|| entry.response.clone())
        })
    }

    pub fn purge(&self, dictionaries: &HashSet<&str>, digest: Option<[u8; 32]>) -> bool {
        let now = Instant::now();
        let mut entries = self.entries.lock().unwrap();
        if digest.is_none()
            && entries
                .lru
                .iter()
                .all(|(key, _)| dictionaries.contains(key.0))
        {
            entries.size = 0;
            let old = std::mem::replace(&mut entries.lru, LruCache::unbounded());
            drop(entries);
            drop(old);
            return true;
        }
        let matches: Vec<_> = entries
            .lru
            .iter()
            .filter(|(key, _)| dictionaries.contains(key.0) && digest.is_none_or(|d| d == key.3))
            .map(|(key, entry)| (key.clone(), entry.response.clone()))
            .collect();
        drop(entries);
        let mut found = false;
        for batch in matches.chunks(32) {
            let mut entries = self.entries.lock().unwrap();
            for (key, response) in batch {
                if entries
                    .lru
                    .peek(key)
                    .is_some_and(|entry| Arc::ptr_eq(&entry.response, response))
                {
                    let entry = entries.lru.pop(key).expect("entry held under lock");
                    entries.size -= entry.size;
                    found |= entry.expires.is_none_or(|expires| expires > now);
                }
            }
        }
        digest.is_none() || found
    }

    pub fn store(
        &self,
        key: Key,
        response: Response,
        body_capacity: usize,
        ttl: f64,
        now: Instant,
    ) {
        // Account for entry/key overhead and header map storage as well as payload bytes.
        let size = 512
            + body_capacity
            + response.request_body.as_ref().map_or(0, Bytes::len)
            + response
                .names
                .values()
                .map(|name| 128 + name.len())
                .sum::<usize>()
            + response
                .headers
                .iter()
                .map(|(name, value)| 128 + name.as_str().len() + value.as_bytes().len())
                .sum::<usize>()
            + response
                .vary
                .iter()
                .map(|(name, values)| {
                    128 + name.as_str().len()
                        + values
                            .iter()
                            .map(|value| 128 + value.as_bytes().len())
                            .sum::<usize>()
                })
                .sum::<usize>();
        if size > self.max_bytes {
            return;
        }
        // Only an explicit zero means unlimited storage.
        let expires = if ttl == 0.0 {
            None
        } else {
            let Some(expiry) = Duration::try_from_secs_f64(ttl)
                .ok()
                .and_then(|d| now.checked_add(d))
            else {
                return;
            };
            Some(expiry)
        };
        let entry = Entry {
            response: Arc::new(response),
            expires,
            size,
        };
        let mut entries = self.entries.lock().unwrap();
        if let Some(old) = entries.lru.pop(&key) {
            entries.size -= old.size;
        }
        while entries.size + size > self.max_bytes || entries.lru.len() >= MAX_ENTRIES {
            let (_, evicted) = entries.lru.pop_lru().expect("cache is over budget");
            entries.size -= evicted.size;
        }
        entries.lru.put(key, entry);
        entries.size += size;
    }
}
