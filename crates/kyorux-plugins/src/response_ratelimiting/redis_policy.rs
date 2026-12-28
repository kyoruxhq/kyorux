use std::sync::{Arc, Mutex, Weak};

use tokio::sync::Semaphore;

use crate::{
    number_header,
    redis_pool::{RedisConfig, RedisPool, RedisResult},
};

use super::Usage;

#[derive(Default)]
pub(super) struct Pools(Mutex<Vec<Weak<RedisPolicy>>>);

impl Pools {
    pub fn get(&self, settings: RedisConfig) -> Arc<RedisPolicy> {
        let mut pools = self
            .0
            .lock()
            .expect("response-ratelimiting pool registry lock");
        pools.retain(|pool| pool.strong_count() > 0);
        pools
            .iter()
            .filter_map(Weak::upgrade)
            .find(|pool| pool.connections.settings == settings)
            .unwrap_or_else(|| {
                let pool = Arc::new(RedisPolicy {
                    connections: RedisPool::new(settings),
                    jobs: Arc::new(Semaphore::new(100)),
                });
                pools.push(Arc::downgrade(&pool));
                pool
            })
    }
}

pub(super) struct RedisPolicy {
    connections: RedisPool,
    jobs: Arc<Semaphore>,
}

impl RedisPolicy {
    pub async fn read(&self, usage: &mut [Usage]) -> RedisResult<()> {
        let (_permit, mut connection) = self.connections.checkout().await?;
        let mut pipeline = redis::pipe();
        for entry in usage.iter() {
            pipeline.cmd("GET").arg(&entry.key);
        }
        let counts: Vec<Option<f64>> = pipeline.query_async(&mut connection.redis).await?;
        for (entry, count) in usage.iter_mut().zip(counts) {
            entry.remaining -= count.unwrap_or_default();
        }
        self.connections.put_back(connection);
        Ok(())
    }

    pub fn schedule(self: &Arc<Self>, updates: Vec<(String, i64, f64)>) {
        let Ok(permit) = self.jobs.clone().try_acquire_owned() else {
            tracing::warn!("response-ratelimiting Redis increment queue is full");
            return;
        };
        let pool = self.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if let Err(error) = pool.increment(updates).await {
                tracing::warn!(%error, "response-ratelimiting Redis increment failed");
            }
        });
    }

    async fn increment(&self, updates: Vec<(String, i64, f64)>) -> RedisResult<()> {
        // Preserve the TTL of existing counters, including when a negative
        // increment brings an existing counter back to zero.
        const SCRIPT: &str = "
local exists = redis.call('EXISTS', KEYS[1])
redis.call('INCRBY', KEYS[1], ARGV[1])
if exists == 0 then redis.call('EXPIRE', KEYS[1], ARGV[2]) end
return 1";
        let (_permit, mut connection) = self.connections.checkout().await?;
        let mut pipeline = redis::pipe();
        for (key, ttl, change) in updates {
            pipeline
                .cmd("EVAL")
                .arg(SCRIPT)
                .arg(1)
                .arg(key)
                .arg(number_header(change).as_bytes())
                .arg(ttl)
                .ignore();
        }
        pipeline.query_async::<()>(&mut connection.redis).await?;
        self.connections.put_back(connection);
        Ok(())
    }
}
