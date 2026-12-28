//! login.lua coordination and state.lua, 8721e38d9. No lock is held across
//! an await except the expiring, per-cycle lease itself.
use super::super::{
    Failure::{self, Unavailable},
    login::random,
};
use crate::redis_pool::RedisPool;
use kyorux_pdk::state::{Capacity, Store};
use lru::LruCache;
use redis::{Cmd, FromRedisValue, cmd};
use std::{
    sync::{Arc, LazyLock, Mutex},
    time::Duration,
};
use tokio::time::{Instant, sleep};

pub(super) const POLL: Duration = Duration::from_millis(50);
const MARGIN: Duration = Duration::from_secs(1);

const UNLOCK: &str = r#"if redis.call("get", KEYS[1]) == ARGV[1] then
  return redis.call("del", KEYS[1])
end
return 0
"#;

const OWNS: &str = r#"if redis.call("get", KEYS[1]) == ARGV[1] and redis.call("pttl", KEYS[1]) > tonumber(ARGV[2]) then
  return 1
end
return 0
"#;

const SET_IF_OWNER: &str = r#"if redis.call("get", KEYS[1]) == ARGV[1] and redis.call("pttl", KEYS[1]) > tonumber(ARGV[4]) then
  redis.call("set", KEYS[2], ARGV[2], "EX", ARGV[3])
  return 1
end
return 0
"#;

// Live locks cannot be evicted. The cache has independent entry and byte
// limits. Admission and publication take the same mutex so an expired owner
// cannot publish across a successor's CAS.
static LOCKS: LazyLock<Store<String, String>> =
    LazyLock::new(|| Store::new(8192, Capacity::Reject));
static RESULTS: LazyLock<Mutex<Results>> = LazyLock::new(|| {
    Mutex::new(Results {
        cache: LruCache::new(16384.try_into().unwrap()),
        bytes: 0,
    })
});

struct Results {
    cache: LruCache<String, (Instant, String)>,
    bytes: usize,
}

impl Results {
    fn insert(&mut self, key: &str, value: &str, ttl: u64) {
        let expires = Instant::now() + Duration::from_secs(ttl);
        if let Some((_, (_, old))) = self.cache.push(key.into(), (expires, value.into())) {
            self.bytes -= old.len();
        }
        self.bytes += value.len();
        while self.bytes > 32 * 1024 * 1024 {
            let (_, (_, evicted)) = self.cache.pop_lru().unwrap();
            self.bytes -= evicted.len();
        }
    }
}

async fn query<T: FromRedisValue>(pool: &RedisPool, command: &mut Cmd) -> Result<T, Failure> {
    let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
    let value = command
        .query_async(&mut conn.redis)
        .await
        .map_err(|_| Unavailable)?;
    pool.put_back(conn);
    Ok(value)
}

pub(super) async fn get(pool: Option<&RedisPool>, key: &str) -> Result<Option<String>, Failure> {
    if let Some(pool) = pool {
        query(pool, cmd("GET").arg(format!("kyorux_oidc:{key}"))).await
    } else {
        let mut results = RESULTS.lock().unwrap();
        Ok(results
            .cache
            .get(key)
            .filter(|(end, _)| *end > Instant::now())
            .map(|(_, v)| v.clone()))
    }
}

pub(super) struct Lease {
    key: String,
    owner: Arc<String>,
    redis: Option<Arc<RedisPool>>,
    expires: Instant,
    active: bool,
}

impl Lease {
    pub async fn acquire(
        pool: Option<&Arc<RedisPool>>,
        id: &str,
        timeout: Duration,
    ) -> Result<Self, Failure> {
        let hold = Duration::from_secs(60).max(timeout * 12);
        let until =
            Instant::now() + Duration::from_secs(30).min(timeout * 6 + Duration::from_secs(1));
        let mut lease = Self {
            key: format!("kyorux_oidc:lock|{id}"),
            owner: Arc::new(random::<16>().map_err(|_| Unavailable)?),
            redis: pool.cloned(),
            expires: Instant::now(),
            active: false,
        };
        loop {
            if let Some(pool) = pool {
                let (permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
                // Count from send, and arm cleanup before awaiting a possibly lost reply.
                lease.expires = Instant::now() + hold;
                lease.active = true;
                let reply = cmd("SET")
                    .arg(&lease.key)
                    .arg(lease.owner.as_str())
                    .arg("NX")
                    .arg("PX")
                    .arg(hold.as_millis() as u64)
                    .query_async::<Option<String>>(&mut conn.redis)
                    .await;
                let Ok(reply) = reply else {
                    drop(conn);
                    drop(permit);
                    lease.release().await;
                    return Err(Unavailable);
                };
                pool.put_back(conn);
                lease.active = reply.is_some();
            } else {
                let _guard = RESULTS.lock().unwrap();
                // Check contention first. An owner may release between a
                // failed CAS and a later read, which could look like capacity.
                if LOCKS.get(&lease.key).is_none() {
                    lease.expires = Instant::now() + hold;
                    lease.active =
                        LOCKS.compare_exchange(lease.key.clone(), None, lease.owner.clone(), hold);
                    if !lease.active {
                        return Err(Unavailable);
                    }
                }
            }
            if lease.active {
                return Ok(lease);
            }
            sleep(POLL).await;
            if Instant::now() >= until {
                return Err(Unavailable);
            }
        }
    }

    pub fn deadline(&self) -> Instant {
        self.expires - Duration::from_secs(5)
    }

    fn held(&self) -> bool {
        self.expires > Instant::now() + MARGIN
            && LOCKS
                .get(&self.key)
                .is_some_and(|v| Arc::ptr_eq(&v, &self.owner))
    }

    pub async fn owns(&self) -> bool {
        if let Some(pool) = &self.redis {
            query::<bool>(
                pool,
                cmd("EVAL")
                    .arg(OWNS)
                    .arg(1)
                    .arg(&self.key)
                    .arg(self.owner.as_str())
                    .arg(MARGIN.as_millis() as u64),
            )
            .await
            .unwrap_or(false)
        } else {
            self.held()
        }
    }

    pub async fn publish(&self, key: &str, value: &str, ttl: u64) -> Result<bool, Failure> {
        if let Some(pool) = &self.redis {
            return query(
                pool,
                cmd("EVAL")
                    .arg(SET_IF_OWNER)
                    .arg(2)
                    .arg(&self.key)
                    .arg(format!("kyorux_oidc:{key}"))
                    .arg(self.owner.as_str())
                    .arg(value)
                    .arg(ttl)
                    .arg(MARGIN.as_millis() as u64),
            )
            .await;
        }
        let mut results = RESULTS.lock().unwrap();
        if !self.held() {
            return Ok(false);
        }
        results.insert(key, value, ttl);
        Ok(true)
    }

    pub async fn release(mut self) {
        if let Some(pool) = &self.redis {
            unlock(pool, &self.key, &self.owner).await;
            self.active = false;
        }
    }
}

async fn unlock(pool: &RedisPool, key: &str, owner: &str) {
    let _ = query::<i64>(pool, cmd("EVAL").arg(UNLOCK).arg(1).arg(key).arg(owner)).await;
}

impl Drop for Lease {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        if let Some(pool) = self.redis.take() {
            // Cancellation (including a lost SET reply). Expiry is the last
            // line of defence during runtime shutdown.
            if let Ok(runtime) = tokio::runtime::Handle::try_current() {
                let key = self.key.clone();
                let owner = self.owner.clone();
                runtime.spawn(async move { unlock(&pool, &key, &owner).await });
            }
        } else {
            LOCKS.compare_exchange(
                self.key.clone(),
                Some(&self.owner),
                self.owner.clone(),
                Duration::ZERO,
            );
        }
    }
}
