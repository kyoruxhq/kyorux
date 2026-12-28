use std::{sync::Arc, time::Duration};

use async_trait::async_trait;
use bytes::Bytes;
use kyorux_pdk::{
    SharedDicts,
    client::{ClientConfig, HttpClient},
};
use redis::{Cmd, FromRedisValue};

use crate::redis_pool::RedisPool;

use super::schema::Backend;
use super::{Error, Result};

mod remote;

#[async_trait]
pub(super) trait Storage: Send + Sync {
    async fn get(&self, key: &str) -> Result<Option<Bytes>>;
    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        add: bool,
    ) -> Result<bool>;
    async fn delete(&self, key: &str, owner: Option<&[u8]>) -> Result<()>;
    async fn list(&self, prefix: &str) -> Result<Vec<String>>;

    async fn set(&self, key: &str, value: Bytes, ttl: Option<Duration>) -> Result<()> {
        self.write(key, value, ttl, false)
            .await?
            .then_some(())
            .ok_or(Error::Storage)
    }

    async fn add(&self, key: &str, value: Bytes, ttl: Option<Duration>) -> Result<bool> {
        self.write(key, value, ttl, true).await
    }
}

pub(super) fn open(backend: Backend, dicts: &SharedDicts) -> Result<Box<dyn Storage>> {
    Ok(match backend {
        Backend::Shm(name) => Box::new(Shm(dicts.get(&name))),
        Backend::Redis(settings, namespace, scan_count) => Box::new(Redis {
            pool: RedisPool::new(settings),
            namespace,
            scan_count,
        }),
        Backend::Consul(config) => Box::new(remote::Consul::new(config)?),
        Backend::Vault(config, options) => Box::new(remote::Vault::new(config, options)?),
    })
}

struct Shm(Arc<kyorux_pdk::SharedDict>);

#[async_trait]
impl Storage for Shm {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        Ok(self.0.get_bytes(key.as_bytes()))
    }

    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        add: bool,
    ) -> Result<bool> {
        Ok(self.0.store_bytes(key.as_bytes(), value, ttl, add))
    }

    async fn delete(&self, key: &str, owner: Option<&[u8]>) -> Result<()> {
        if let Some(owner) = owner {
            self.0.delete_bytes_if(key.as_bytes(), owner);
        } else {
            self.0.delete(key.as_bytes());
        }
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(self
            .0
            .keys_with_prefix(prefix.as_bytes())
            .into_iter()
            .filter_map(|key| String::from_utf8(key).ok())
            .collect())
    }
}

struct Redis {
    pool: RedisPool,
    namespace: String,
    scan_count: f64,
}

impl Redis {
    async fn call<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T> {
        let (_permit, mut connection) = self.pool.checkout().await.map_err(|_| Error::Storage)?;
        let result = cmd
            .query_async(&mut connection.redis)
            .await
            .map_err(|_| Error::Storage)?;
        self.pool.put_back(connection);
        Ok(result)
    }

    fn key(&self, key: &str) -> String {
        format!("{}{key}", self.namespace)
    }
}

#[async_trait]
impl Storage for Redis {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        let r: Option<Vec<u8>> = self.call(redis::cmd("GET").arg(self.key(key))).await?;
        Ok(r.map(Bytes::from))
    }

    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        add: bool,
    ) -> Result<bool> {
        let mut cmd = redis::cmd("SET");
        cmd.arg(self.key(key)).arg(value.as_ref());
        if add {
            cmd.arg("NX");
        }
        if let Some(ttl) = ttl {
            cmd.arg("PX")
                .arg(ttl.as_millis().clamp(1, i64::MAX as u128) as u64);
        }
        let result: Option<String> = self.call(&cmd).await?;
        Ok(result.is_some())
    }

    async fn delete(&self, key: &str, owner: Option<&[u8]>) -> Result<()> {
        let key = self.key(key);
        if let Some(owner) = owner {
            self.call(redis::cmd("EVAL").arg(
                "if redis.call('GET',KEYS[1]) == ARGV[1] then return redis.call('DEL',KEYS[1]) end"
            ).arg(1).arg(key).arg(owner)).await
        } else {
            self.call(redis::cmd("DEL").arg(key)).await
        }
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let prefix = self.key(prefix);
        let mut pattern = String::new();
        for ch in prefix.chars() {
            if matches!(ch, '\\' | '*' | '?' | '[' | ']') {
                pattern.push('\\');
            }
            pattern.push(ch);
        }
        pattern.push('*');
        let mut cursor = 0u64;
        let mut keys = Vec::new();
        loop {
            let (next, page): (u64, Vec<String>) = self
                .call(
                    redis::cmd("SCAN")
                        .arg(cursor)
                        .arg("MATCH")
                        .arg(&pattern)
                        .arg("COUNT")
                        .arg(self.scan_count.to_string()),
                )
                .await?;
            keys.extend(
                page.into_iter()
                    .filter_map(|key| key.strip_prefix(&self.namespace).map(str::to_owned)),
            );
            if next == 0 {
                return Ok(keys);
            }
            cursor = next;
        }
    }
}

fn http_client(timeout: Duration, verify: bool, server_name: Option<String>) -> Result<HttpClient> {
    HttpClient::with_server_name(
        ClientConfig {
            timeout,
            connect_timeout: timeout.min(Duration::from_secs(5)),
            verify,
            ..ClientConfig::default()
        },
        server_name,
    )
    .map_err(|_| Error::Storage)
}
