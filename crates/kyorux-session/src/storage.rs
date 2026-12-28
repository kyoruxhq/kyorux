//! The caller supplies an already connected Redis connection and the current
//! time at the operation, so pool waits do not extend a login's deadline.

use redis::{aio::ConnectionLike, cmd};

use crate::{Codec, Config, Error, Meta, Result, Session, crypto};

const SAVE: &str = include_str!("save.lua");
const EXPIRE: &str = include_str!("expire.lua");
const GET_KEEP: &str = include_str!("get_keep.lua");
pub(crate) const MAX_TTL: u64 = 34_560_000;

/// Request-local limits from login.lua. Use a session with no floor when
/// opening a grant solely to retire it (no keep-alive).
#[derive(Clone, Copy)]
pub enum Retention {
    Session {
        deadline: Option<u64>,
        lifetime: u32,
    },
    Grant {
        deadline: Option<u64>,
        keep_alive: u32,
        legacy: bool,
    },
}

impl Retention {
    fn kind(self) -> &'static str {
        match self {
            Self::Grant { .. } => "grant",
            Self::Session { .. } => "session",
        }
    }

    pub(crate) fn ttl(self, now: u64, base: u64) -> Result<u64> {
        let (deadline, ttl) = match self {
            Self::Session { deadline, lifetime } => (deadline, base.max(u64::from(lifetime))),
            Self::Grant {
                deadline,
                keep_alive,
                ..
            } => (deadline, u64::from(keep_alive)),
        };
        let ttl = deadline.map_or(ttl, |end| ttl.min(end.saturating_sub(now)));
        (ttl > 0).then_some(ttl).ok_or(Error::Expired)
    }
}

impl Config {
    pub(crate) fn store_ttl(&self, age: u64) -> u64 {
        // session.lua:1233 passes creation and current time in reverse order
        // to get_store_ttl. session_redis.lua caps the result at write time.
        let rolling = match self.rolling {
            0 => MAX_TTL,
            n => u64::from(n).min(MAX_TTL),
        };
        if self.absolute != 0 && u64::from(self.absolute) < MAX_TTL {
            rolling.min(u64::from(self.absolute) + age)
        } else {
            rolling
        }
    }
}

impl From<redis::RedisError> for Error {
    fn from(_: redis::RedisError) -> Self {
        Self::Storage
    }
}

impl Codec {
    pub async fn open_redis(
        &self,
        conn: &mut impl ConnectionLike,
        retention: Retention,
        cookies: &str,
        now: u64,
    ) -> Result<Session<'_>> {
        let meta = self.authenticate(cookies, now, true)?;
        let key = meta.header.redis_key(&self.config.name);
        let record: Option<Vec<u8>> = match retention {
            Retention::Grant { legacy, .. } => {
                let ttl = retention.ttl(now, 0).unwrap_or(1);
                cmd("EVAL")
                    .arg(GET_KEEP)
                    .arg(1)
                    .arg(key)
                    .arg(ttl)
                    .arg(ttl.div_ceil(2))
                    .arg(if legacy { 30 } else { -1 })
                    .query_async(conn)
                    .await?
            }
            Retention::Session { .. } => cmd("GET").arg(key).query_async(conn).await?,
        };
        self.decode_record(meta, &record.ok_or(Error::Missing)?)
    }

    pub(crate) fn decode_record<'a>(
        &'a self,
        meta: Meta<'a>,
        record: &[u8],
    ) -> Result<Session<'a>> {
        if record.len() != meta.header.data_size() + 4 {
            return Err(Error::Invalid);
        }
        let [payload]: [&str; 1] = serde_json::from_slice(record).map_err(|_| Error::Invalid)?;
        self.decode(meta, Some(payload))
    }
}

impl Session<'_> {
    fn redis_key(&self) -> Result<String> {
        let meta = self.meta.as_ref().ok_or(Error::Missing)?;
        if !meta.header.redis() {
            return Err(Error::Invalid);
        }
        Ok(meta.header.redis_key(&self.codec.config.name))
    }

    pub async fn save_redis(
        &self,
        conn: &mut impl ConnectionLike,
        retention: Retention,
        now: u64,
    ) -> Result<Vec<String>> {
        let (header, payload) = self.seal(now, true, crypto::random()?)?;
        let config = &self.codec.config;
        let key = header.redis_key(&config.name);
        let record = format!(r#"["{payload}"]"#);
        let ttl = retention.ttl(now, config.store_ttl(now - header.created()))?;
        let reply: String = if self.meta.is_some() {
            cmd("EVAL")
                .arg(SAVE)
                .arg(2)
                .arg(key)
                .arg(self.redis_key()?)
                .arg(record)
                .arg(ttl)
                .arg(config.stale_ttl)
                .arg(retention.kind())
                .query_async(conn)
                .await?
        } else {
            cmd("SET")
                .arg(key)
                .arg(record)
                .arg("EX")
                .arg(ttl)
                .query_async(conn)
                .await?
        };
        if reply != "OK" {
            return Err(Error::Storage);
        }
        self.cookies(&header, &payload)
    }

    pub async fn expire_old(
        &self,
        conn: &mut impl ConnectionLike,
        retention: Retention,
    ) -> Result<()> {
        cmd("EVAL")
            .arg(EXPIRE)
            .arg(1)
            .arg(self.redis_key()?)
            .arg(self.codec.config.stale_ttl)
            .arg(retention.kind())
            .query_async::<i64>(conn)
            .await?;
        Ok(())
    }

    pub async fn delete_redis(&self, conn: &mut impl ConnectionLike) -> Result<()> {
        cmd("UNLINK")
            .arg(self.redis_key()?)
            .query_async::<i64>(conn)
            .await?;
        Ok(())
    }
}
