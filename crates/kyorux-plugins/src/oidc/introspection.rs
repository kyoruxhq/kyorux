//! RFC 7662. Cache the provider verdict, then validate the claims on every use.
use super::{
    Failure::{self, Invalid, Unavailable},
    provider::Provider,
    token::{self, TokenKey},
};
use kyorux_pdk::state::{Capacity, Flights, Store};
use serde_json::Value;
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};
use tokio::time::{Instant, timeout};

static ANSWERS: LazyLock<Store<TokenKey, Answer>> =
    LazyLock::new(|| Store::new(512, Capacity::EvictLru));
static CALLS: LazyLock<Flights<TokenKey>> = LazyLock::new(|| Flights::new(4096));
struct Answer {
    // Keep at most one bounded wire body per active verdict. Inactive
    // answers need no payload. Parsing on hits gives each caller a copy.
    active: Option<Box<[u8]>>,
    at: Instant,
    until: Instant,
}

impl Provider {
    fn cached(&self, key: &TokenKey) -> Option<Value> {
        let a = ANSWERS.get(key)?;
        let ttl = if a.active.is_some() {
            self.c.active_ttl
        } else {
            self.c.negative_ttl
        };
        if a.at.elapsed() >= Duration::from_secs(ttl) || a.until <= Instant::now() {
            return None;
        }
        match &a.active {
            Some(body) => serde_json::from_slice(body).ok(),
            None => Some(serde_json::json!({"active":false})),
        }
    }

    pub async fn introspect(&self, raw: &str) -> Result<Value, Failure> {
        let key = TokenKey::new(&self.authority, raw);
        let doc = match self.cached(&key) {
            Some(doc) => doc,
            None => self.call(key, raw).await?,
        };
        if doc["active"] != true {
            return Err(Invalid);
        }
        token::validate(&self.c, &doc, true, token::now().floor())?;
        Ok(doc)
    }

    async fn call(&self, key: TokenKey, raw: &str) -> Result<Value, Failure> {
        let c = &self.c;
        // A zero active TTL must not serialize active calls even when the
        // negative cache is enabled. A saturated flight table bypasses writes.
        let guard = if c.active_ttl > 0 {
            timeout(self.wait(), CALLS.enter(key.clone()))
                .await
                .map_err(|_| Unavailable)?
        } else {
            None
        };
        if let Some(doc) = self.cached(&key) {
            return Ok(doc);
        }
        let before = ANSWERS.get(&key);
        let endpoint = self.endpoint(false).await?;
        let bytes = self.request(&endpoint, Some(raw)).await?;
        let doc: Value = serde_json::from_slice(&bytes).map_err(|_| Unavailable)?;
        let active = doc["active"].as_bool().ok_or(Unavailable)?;
        let at = Instant::now();
        let ttl = if active {
            let left = doc["exp"]
                .as_f64()
                .map(|exp| (exp - token::now().floor()).floor() as u64)
                .unwrap_or(u64::MAX);
            Duration::from_secs(c.active_ttl.min(left))
        } else if c.active_ttl == 0 && c.negative_ttl == 0 {
            // A revocation during a zero-TTL revision must supersede an
            // earlier active answer if caching is later switched back on.
            before
                .as_ref()
                .map_or(Duration::ZERO, |a| a.until.saturating_duration_since(at))
        } else {
            Duration::from_secs(c.negative_ttl)
        };
        if !ttl.is_zero() && (guard.is_some() || !active && c.active_ttl == 0) {
            ANSWERS.compare_exchange(
                key,
                before.as_ref(),
                Arc::new(Answer {
                    active: active.then(|| Box::from(bytes.as_ref())),
                    at,
                    until: at + ttl,
                }),
                ttl,
            );
        }
        Ok(doc)
    }
}
