use super::Usage;
use crate::redis_pool::{RedisConfig, RedisPool as Connections, RedisResult};
use redis::aio::MultiplexedConnection;
use std::{
    collections::HashMap,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::time::{Instant, sleep_until, timeout};

const READ_USAGE: &str = r#"
    local key, expiration = KEYS[1], ARGV[1]
    local count = redis.call("incr", key)
    if count == 1 then
        redis.call("expire", key, expiration)
    end
    return count - 1
"#;

const FLUSH_DELTA: &str = r#"
    local key, delta, expiration = KEYS[1], tonumber(ARGV[1]), ARGV[2]
    local exists = redis.call("exists", key)
    redis.call("incrby", key, delta)
    if exists == 0 then
        redis.call("expireat", key, expiration)
    end
"#;

pub(super) struct RedisPool {
    pub connections: Connections,
    batch: tokio::sync::Mutex<HashMap<Vec<u8>, CachedUsage>>,
}

impl RedisPool {
    pub fn new(settings: RedisConfig) -> Self {
        Self {
            connections: Connections::new(settings),
            batch: Default::default(),
        }
    }

    async fn flush(&self, batch: &HashMap<Vec<u8>, CachedUsage>) -> RedisResult<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let mut pipeline = redis::pipe();
        for (key, counter) in batch {
            pipeline
                .cmd("EVAL")
                .arg(FLUSH_DELTA)
                .arg(1)
                .arg(key)
                .arg(counter.delta)
                .arg(counter.expire_at);
        }
        let (_permit, mut connection) = self.connections.checkout().await?;
        pipeline.query_async::<()>(&mut connection.redis).await?;
        self.connections.put_back(connection);
        Ok(())
    }
}

struct CachedUsage {
    count: i64,
    delta: i64,
    expire_at: i64,
}

impl CachedUsage {
    fn new(usage: &Usage, count: i64, delta: i64) -> Self {
        Self {
            count,
            delta,
            // Kong passes its millisecond window start plus the TTL in seconds to EXPIREAT.
            expire_at: usage.start * 1000 + usage.ttl,
        }
    }
}

const MAX_BATCH_KEYS: usize = 4096;

fn needs_flush(batch: &HashMap<Vec<u8>, CachedUsage>, usage: &[Usage]) -> bool {
    batch.len() + usage.len() > MAX_BATCH_KEYS
        && batch.len()
            + usage
                .iter()
                .filter(|entry| !batch.contains_key(&entry.key))
                .count()
            > MAX_BATCH_KEYS
}

pub(super) struct RedisPolicy {
    pool: Arc<RedisPool>,
    interval: Option<Duration>,
    sync_pending: Arc<AtomicBool>,
}

impl RedisPolicy {
    pub fn new(pool: Arc<RedisPool>, interval: Option<Duration>) -> Self {
        Self {
            pool,
            interval,
            sync_pending: Arc::default(),
        }
    }

    pub async fn check(&self, usage: &mut [Usage], now: i64) -> RedisResult<()> {
        let Some(interval) = self.interval else {
            let (_permit, mut connection) = self.pool.connections.checkout().await?;
            for entry in usage {
                entry.remaining -= read_usage(entry, &mut connection.redis).await? as f64;
            }
            self.pool.connections.put_back(connection);
            return Ok(());
        };

        // Keep cache reads, accepted-request deltas and flushes ordered across gateway workers.
        let mut batch = timeout(
            self.pool.connections.settings.timeout,
            self.pool.batch.lock(),
        )
        .await?;
        // Flush the whole batch before a new request. Evicting individual keys
        // would discard pending increments or split a multi-period decision.
        if needs_flush(&batch, usage) {
            let pending = std::mem::take(&mut *batch);
            self.pool.flush(&pending).await?;
        }
        let mut connection = None;
        for entry in &mut *usage {
            let count = match batch.get_mut(&entry.key) {
                Some(cached) => {
                    if cached.expire_at <= now {
                        *cached = CachedUsage::new(entry, 0, 0);
                    }
                    cached.count as f64 + cached.delta as f64
                }
                None => {
                    if connection.is_none() {
                        connection = Some(self.pool.connections.checkout().await?);
                    }
                    let (_, conn) = connection.as_mut().expect("Redis connection checked out");
                    let count = read_usage(entry, &mut conn.redis).await?;
                    // Offset the Redis reservation on subsequent cache hits.
                    batch.insert(entry.key.clone(), CachedUsage::new(entry, count, -1));
                    count as f64
                }
            };
            entry.remaining -= count;
        }
        if let Some((_permit, connection)) = connection {
            self.pool.connections.put_back(connection);
        }
        if usage.iter().all(|u| u.remaining > 0.0) {
            for entry in usage {
                batch.get_mut(&entry.key).expect("usage cached").delta += 1;
            }
            self.schedule_flush(interval);
        }
        Ok(())
    }

    fn schedule_flush(&self, interval: Duration) {
        if self.sync_pending.swap(true, Ordering::Relaxed) {
            return;
        }
        let pool = self.pool.clone();
        let pending = self.sync_pending.clone();
        let now = Instant::now();
        let deadline = now.checked_add(interval).unwrap_or(now);
        tokio::spawn(async move {
            sleep_until(deadline).await;
            let mut batch = pool.batch.lock().await;
            pending.store(false, Ordering::Relaxed);
            if pool.flush(&batch).await.is_err() {
                tracing::error!("rate-limiting: failed to sync Redis counters");
            }
            // A pipeline may have applied some commands before failing. Never replay it.
            batch.clear();
        });
    }
}

async fn read_usage(
    usage: &Usage,
    connection: &mut MultiplexedConnection,
) -> redis::RedisResult<i64> {
    redis::cmd("EVAL")
        .arg(READ_USAGE)
        .arg(1)
        .arg(&usage.key)
        .arg(usage.ttl)
        .query_async(connection)
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batch_pressure_reserves_room_for_all_periods_before_admission() {
        let mut batch = HashMap::new();
        for index in 0..MAX_BATCH_KEYS {
            batch.insert(
                index.to_be_bytes().to_vec(),
                CachedUsage {
                    count: 1,
                    delta: 1,
                    expire_at: 10,
                },
            );
        }
        let mut usage = Usage::new(b"prefix", "minute", 60, 0, 10.0);
        usage.key = 0usize.to_be_bytes().to_vec();
        assert!(!needs_flush(&batch, std::slice::from_ref(&usage)));
        let another = Usage::new(b"prefix", "hour", 3600, 0, 10.0);
        assert!(needs_flush(&batch, &[usage, another]));
    }

    #[test]
    fn batch_offsets_the_lookup_increment_and_retains_kongs_absolute_expiry() {
        let usage = Usage::new(
            b"ratelimit:route:service:client",
            "day",
            86400,
            1_704_067_200,
            3.0,
        );
        let mut cache = CachedUsage::new(&usage, 2, -1);
        assert_eq!(cache.count + cache.delta, 1);
        assert_eq!(cache.expire_at, 1_704_067_286_400);
        cache.delta += 1;
        assert_eq!((cache.count + cache.delta, cache.delta), (2, 0));
        cache.delta += 2;
        assert_eq!((cache.count + cache.delta, cache.delta), (4, 2));
    }
}
