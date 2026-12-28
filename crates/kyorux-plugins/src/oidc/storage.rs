//! login.lua and state.lua, add22e447. Independently authenticated identity,
//! grant and pending login records. Only the identity rolls on activity.
use super::{
    Failure::{self, Internal, Missing, Unavailable},
    token,
};
use crate::redis_pool::RedisPool;
use http::{HeaderValue, header};
use kyorux_pdk::{
    HttpCtx, cookies,
    state::{Capacity, Store},
};
use kyorux_session::{Codec, Config, Error, Keys, Refresh, Retention, SameSite, Session};
use openssl::sha::sha256;
use serde_json::{Value, json};
use std::{
    sync::{Arc, LazyLock},
    time::Duration,
};

// Separate budgets so anonymous callbacks cannot crowd out logout records.
static USED: LazyLock<Store<String, ()>> = LazyLock::new(|| Store::new(65536, Capacity::Reject));

pub(super) fn now() -> u64 {
    token::now() as u64
}

pub(super) fn digest(value: &str) -> String {
    sha256(value.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(super) fn emit(ctx: &mut HttpCtx, values: Vec<String>) -> Result<(), Failure> {
    for s in values {
        let mut v = HeaderValue::from_str(&s).map_err(|_| Internal)?;
        v.set_sensitive(true);
        ctx.response.headers.append(header::SET_COOKIE, v);
    }
    Ok(())
}

pub(super) struct Retirement<'a> {
    identity: Option<Session<'a>>,
    grant: Option<Session<'a>>,
    matched: bool,
    pub record_failed: bool,
}

impl Retirement<'_> {
    pub fn tokens(&self) -> Option<&Value> {
        self.grant
            .as_ref()
            .filter(|_| self.matched)
            .map(|g| &g.data["g"])
    }
}

pub(super) struct Storage {
    pub(super) config: Config,
    pub(super) revocations: Arc<kyorux_pdk::SharedDict>,
    pub(super) redis: Option<Arc<RedisPool>>,
    pub(super) keys: Keys,
    identity: Codec,
    grant: Codec,
    pending: Codec,
    retired: Codec,
    retired_grant: Codec,
}

fn cookie_header(ctx: &HttpCtx) -> String {
    ctx.request
        .headers
        .get_all(header::COOKIE)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()))
        .collect::<Vec<_>>()
        .join("; ")
}

impl Storage {
    pub fn new(
        config: Config,
        secret: &str,
        fallbacks: &[String],
        redis: Option<RedisPool>,
    ) -> kyorux_session::Result<Self> {
        let fallbacks = fallbacks.iter().map(|s| s.as_bytes()).collect::<Vec<_>>();
        let codec = |cfg| Codec::new(cfg, Keys::new(secret.as_bytes(), &fallbacks)?);
        Ok(Self {
            revocations: Arc::default(),
            identity: codec(config.clone())?,
            grant: codec(config.clone().grant())?,
            pending: codec(config.clone().pending())?,
            retired: codec(config.clone().retire())?,
            retired_grant: codec(config.clone().grant().retire())?,
            config,
            keys: Keys::new(secret.as_bytes(), &fallbacks)?,
            redis: redis.map(Arc::new),
        })
    }

    pub fn strict(&self) -> bool {
        self.config.same_site == SameSite::Strict
    }

    fn clear(&self, ctx: &mut HttpCtx, suffix: &str) -> Result<(), Failure> {
        let site = self.config.same_site.as_str();
        let secure = if self.config.secure || site == "None" {
            "; Secure"
        } else {
            ""
        };
        for chunk in ["", "2", "3", "4", "5", "6", "7", "8", "9"] {
            let name = format!("{}{suffix}{chunk}", self.config.name);
            if cookies::first(&ctx.request.headers, &name).is_some() {
                emit(
                    ctx,
                    vec![format!(
                        "{name}=; Path=/; Max-Age=0; HttpOnly{secure}; SameSite={site}"
                    )],
                )?;
            }
        }
        Ok(())
    }

    pub(super) fn clear_logout_cookies(&self, ctx: &mut HttpCtx) -> Result<(), Failure> {
        for suffix in ["", "_g", "_lid"] {
            self.clear(ctx, suffix)?;
        }
        Ok(())
    }

    pub fn pending(&self, ctx: &HttpCtx) -> Vec<Value> {
        let t = now();
        let Ok(current) = self.pending.open_cookie(&cookie_header(ctx), t) else {
            return vec![];
        };
        current.data["p"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| {
                e["t"]
                    .as_u64()
                    .is_some_and(|start| t.saturating_sub(start) < 300)
            })
            .cloned()
            .collect()
    }

    pub fn write_pending(&self, ctx: &mut HttpCtx, entries: Vec<Value>) -> Result<(), Failure> {
        if entries.is_empty() {
            return match self.pending.open_cookie(&cookie_header(ctx), now()) {
                Ok(s) => emit(ctx, s.expire_cookies().map_err(|_| Internal)?),
                Err(_) => self.clear(ctx, "_login"),
            };
        }
        emit(
            ctx,
            self.pending
                .create(json!({"p":entries}))
                .save_cookie(now())
                .map_err(|_| Internal)?,
        )
    }

    pub async fn consume(&self, state: &str, expires: u64) -> Result<(), Failure> {
        let ttl = expires.saturating_sub(now());
        if ttl == 0 {
            return Err(Missing);
        }
        let key = format!("state|{}", digest(state));
        let fresh = if let Some(pool) = &self.redis {
            let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
            let ok: Option<String> = redis::cmd("SET")
                .arg(format!("kyorux_oidc:{key}"))
                .arg("1")
                .arg("NX")
                .arg("EX")
                .arg(ttl)
                .query_async(&mut conn.redis)
                .await
                .map_err(|_| Unavailable)?;
            pool.put_back(conn);
            ok.is_some()
        } else if USED.add(key.clone(), (), Duration::from_secs(ttl)) {
            true
        } else if USED.get(&key).is_some() {
            false
        } else {
            return Err(Unavailable);
        };
        (fresh && now() < expires).then_some(()).ok_or(Missing)
    }

    fn deadline(&self, u: &Value) -> u64 {
        u["dl"].as_u64().unwrap_or_else(|| {
            u["t"]
                .as_u64()
                .unwrap_or(0)
                .saturating_add(self.config.absolute.into())
        })
    }

    pub(super) async fn revoked(&self, u: &Value, record: bool) -> Result<bool, Failure> {
        let lid = u["lid"]
            .as_str()
            .or_else(|| u["n"].as_str())
            .ok_or(Missing)?;
        let key = format!(
            "revoked|{}",
            digest(&format!("{}|{lid}", self.config.audience))
        );
        let ttl = self.deadline(u).saturating_sub(now());
        if ttl == 0 {
            return Ok(true);
        }
        if let Some(pool) = &self.redis {
            let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
            let key = format!("kyorux_oidc:{key}");
            let result: Option<String> = if record {
                redis::cmd("SET")
                    .arg(key)
                    .arg("1")
                    .arg("EX")
                    .arg(ttl.saturating_add(5))
                    .query_async(&mut conn.redis)
                    .await
            } else {
                redis::cmd("GET")
                    .arg(key)
                    .query_async(&mut conn.redis)
                    .await
            }
            .map_err(|_| Unavailable)?;
            pool.put_back(conn);
            return Ok(result.is_some());
        }
        if record
            && self
                .revocations
                .safe_marker(key.as_bytes(), Duration::from_secs(ttl.saturating_add(5)))
        {
            return Ok(true);
        }
        let exists = self.revocations.get(&key).is_some();
        if record && !exists {
            return Err(Unavailable);
        }
        Ok(exists)
    }

    fn retention(&self, u: &Value, grant: bool) -> Retention {
        let deadline = Some(self.deadline(u));
        let lifetime = u["rolling"]
            .as_u64()
            .map(|n| n as u32)
            .unwrap_or(self.config.rolling);
        if grant {
            Retention::Grant {
                deadline,
                keep_alive: lifetime,
                legacy: u["rolling"].is_null(),
            }
        } else {
            Retention::Session { deadline, lifetime }
        }
    }

    async fn open<'a>(
        &self,
        ctx: &HttpCtx,
        codec: &'a Codec,
        grant: bool,
        identity: Option<&Value>,
    ) -> Result<Option<Session<'a>>, Failure> {
        let name = if grant {
            format!("{}_g", self.config.name)
        } else {
            self.config.name.clone()
        };
        if cookies::first(&ctx.request.headers, &name).is_none() {
            return Ok(None);
        }
        let cookies = cookie_header(ctx);
        let result = if let Some(pool) = &self.redis {
            let retention =
                identity
                    .map(|u| self.retention(u, grant))
                    .unwrap_or(Retention::Session {
                        deadline: None,
                        lifetime: 0,
                    });
            let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
            let result = codec
                .open_redis(&mut conn.redis, retention, &cookies, now())
                .await;
            if !matches!(result, Err(Error::Storage)) {
                pool.put_back(conn);
            }
            result
        } else {
            codec.open_cookie(&cookies, now())
        };
        match result {
            Ok(session) => Ok(Some(session)),
            Err(Error::Storage) => Err(Unavailable),
            Err(_) => Ok(None),
        }
    }

    pub(super) async fn save(
        &self,
        s: &Session<'_>,
        u: &Value,
        grant: bool,
    ) -> Result<Vec<String>, Failure> {
        if let Some(pool) = &self.redis {
            let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
            let headers = s
                .save_redis(&mut conn.redis, self.retention(u, grant), now())
                .await
                .map_err(|_| Unavailable)?;
            pool.put_back(conn);
            Ok(headers)
        } else {
            s.save_cookie(now()).map_err(|_| Internal)
        }
    }

    pub async fn create(&self, ctx: &mut HttpCtx, mut u: Value, g: Value) -> Result<(), Failure> {
        let deadline = now() + u64::from(self.config.absolute);
        u["dl"] = deadline.into();
        u["rolling"] = self.config.rolling.into();
        let mut headers = self
            .save(&self.grant.create(json!({"g":g})), &u, true)
            .await?;
        headers.extend(
            self.save(&self.identity.create(json!({"u":u})), &u, false)
                .await?,
        );
        if self.redis.is_some() {
            headers.push(
                self.identity
                    .lid_cookie(u["lid"].as_str().ok_or(Internal)?, deadline)
                    .map_err(|_| Internal)?,
            );
        }
        emit(ctx, headers)
    }

    // A replacement login and logout both retire even an expired session.
    // Record the denial before deleting anything, including browser cookies.
    pub async fn retire(&self, ctx: &HttpCtx) -> Result<Retirement<'_>, Failure> {
        let identity = self.open(ctx, &self.retired, false, None).await?;
        let grant = self.open(ctx, &self.retired_grant, true, None).await?;
        let login = identity
            .as_ref()
            .map(|s| &s.data["u"])
            .filter(|u| u.is_object())
            .cloned()
            .or_else(|| {
                self.redis.as_ref()?;
                let (lid, dl) = self.identity.open_lid(&cookie_header(ctx)).ok()?;
                Some(json!({"lid":lid,"dl":dl}))
            });
        let record_failed = if let Some(u) = &login {
            !matches!(self.revoked(u, true).await, Ok(true))
        } else {
            false
        };
        if record_failed {
            tracing::warn!("could not record the end of the OIDC login");
        }
        let matched = login
            .as_ref()
            .zip(grant.as_ref())
            .is_some_and(|(u, g)| matched(u, &g.data["g"]));
        Ok(Retirement {
            identity,
            grant,
            matched,
            record_failed,
        })
    }

    async fn end(&self, ctx: &mut HttpCtx, s: &Session<'_>) -> Result<(), Failure> {
        if let Some(pool) = &self.redis {
            let (_permit, mut conn) = pool.checkout().await.map_err(|_| Unavailable)?;
            s.delete_redis(&mut conn.redis)
                .await
                .map_err(|_| Unavailable)?;
            pool.put_back(conn);
        }
        emit(ctx, s.expire_cookies().map_err(|_| Internal)?)?;
        Ok(())
    }

    pub(super) async fn end_rejected(
        &self,
        ctx: &mut HttpCtx,
        identity: &Session<'_>,
        grant: &Session<'_>,
    ) {
        if self.end(ctx, grant).await.is_ok() {
            let _ = self.end(ctx, identity).await;
        }
    }

    pub async fn destroy(
        &self,
        ctx: &mut HttpCtx,
        old: &Retirement<'_>,
        logout: bool,
    ) -> Result<(), Failure> {
        for (session, suffix) in [(&old.grant, "_g"), (&old.identity, "")] {
            if let Some(s) = session {
                self.end(ctx, s).await?;
            } else if logout {
                self.clear(ctx, suffix)?;
            }
        }
        if logout {
            self.clear(ctx, "_lid")?;
        }
        Ok(())
    }

    pub async fn read(&self, ctx: &HttpCtx) -> Result<(Session<'_>, Session<'_>), Failure> {
        let identity = self
            .open(ctx, &self.identity, false, None)
            .await?
            .ok_or(Missing)?;
        let u = &identity.data["u"];
        if !u.is_object() || self.deadline(u) <= now() {
            return Err(Missing);
        }
        let grant = self
            .open(ctx, &self.grant, true, Some(u))
            .await?
            .ok_or(Missing)?;
        let g = &grant.data["g"];
        if !matched(u, g) || self.revoked(u, false).await? {
            return Err(Missing);
        }
        Ok((identity, grant))
    }

    pub async fn touch(&self, ctx: &mut HttpCtx, s: &Session<'_>) -> Result<(), Failure> {
        if cookies::first(&ctx.request.headers, &format!("{}_login", self.config.name)).is_some()
            && self.pending(ctx).is_empty()
        {
            let _ = self.write_pending(ctx, vec![]);
        }
        let result = match s.refresh().map_err(|_| Internal)? {
            Refresh::Skip => return Ok(()),
            Refresh::Touch => s.touch(now()).map(|v| vec![v]).map_err(|_| Internal),
            Refresh::Save => self.save(s, &s.data["u"], false).await,
        };
        match result {
            Ok(headers) => emit(ctx, headers),
            Err(_) if self.redis.is_some() => Err(Unavailable),
            Err(_) => Ok(()),
        }
    }
}

fn matched(u: &Value, g: &Value) -> bool {
    u["lid"]
        .as_str()
        .zip(g["lid"].as_str())
        .is_some_and(|(a, b)| token::equal(a, b))
}
