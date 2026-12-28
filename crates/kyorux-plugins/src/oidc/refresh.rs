//! Grant rotation and sharing from kong/plugins/kyorux-oidc/login.lua
//! (8721e38d9). Identity activity is deliberately independent of the grant.
mod coord;
#[cfg(test)]
mod tests;

use super::{
    Failure::{self, Internal, Missing, Unavailable},
    login::token_response,
    provider::Provider,
    schema::Browser,
    storage::{digest, emit, now},
    token,
};
use crate::redis_pool::RedisPool;
use coord::{Lease, POLL, get};
use kyorux_pdk::HttpCtx;
use kyorux_session::{Keys, Session};
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};
use tokio::time::{Instant, sleep, timeout_at};

const RESULT_TTL: u64 = 30;
const FAILED_TTL: u64 = 5;
const MAX_HOPS: usize = 8;

fn refresh_key(audience: &str, g: &Value) -> Result<String, Failure> {
    let lid = g["lid"]
        .as_str()
        .or_else(|| g["n"].as_str())
        .ok_or(Unavailable)?;
    let rt = g["rt"].as_str().ok_or(Unavailable)?;
    let ae = g["ae"].as_u64().ok_or(Unavailable)?;
    Ok(digest(&format!("{audience}|{lid}|{rt}|{ae}")))
}

// The full identity belongs in the shared envelope, but only grant fields
// go into the browser's grant record. Never copy gc into the next generation.
fn copy_grant(from: &Value, to: &mut Value) {
    for field in ["lid", "idr", "at", "ae", "ax", "rt", "sc", "rs"] {
        if let Some(value) = from.get(field) {
            to[field] = value.clone();
        }
    }
}

fn renewed(user: &Value, tokens: &Value, issued: u64, lifetime: u64) -> Value {
    let mut next = user.clone();
    let ax = issued.saturating_add(lifetime);
    next["ax"] = ax.into();
    next["ae"] = (ax - 10.min(lifetime / 4)).into();
    next["at"] = tokens["access_token"].clone();
    for (field, key) in [("id_token", "idr"), ("refresh_token", "rt")] {
        if let Some(value) = tokens.get(field) {
            next[key] = value.clone();
        }
    }
    if let Some(new) = tokens["scope"].as_str() {
        next["sc"] = if let Some(old) = user["sc"].as_str() {
            let allowed: HashSet<_> = old.split(' ').collect();
            new.split(' ')
                .filter(|s| !s.is_empty() && allowed.contains(s))
                .collect::<Vec<_>>()
                .join(" ")
                .into()
        } else {
            new.into()
        };
    }
    next
}

// Any error following a result is fatal, including on routes that would
// otherwise continue with an earlier identity during a provider outage.
async fn shared(
    pool: Option<&RedisPool>,
    keys: &Keys,
    audience: &str,
    mut marker: String,
    wait: Option<Duration>,
) -> Result<Option<Value>, Failure> {
    let mut latest = None;
    let mut until = None;
    for _ in 0..MAX_HOPS {
        let Some(mut sealed) = get(pool, &marker).await? else {
            return Ok(latest);
        };
        let data = loop {
            let data = keys
                .open_marker(&sealed, marker.as_bytes())
                .map_err(|_| Unavailable)?;
            let Some(budget) = wait.filter(|_| !data["gc"].is_string()) else {
                break data;
            };
            let deadline =
                until.get_or_insert_with(|| Instant::now() + budget.min(Duration::from_secs(5)));
            if Instant::now() >= *deadline {
                return Err(Unavailable);
            }
            sleep(POLL).await;
            sealed = get(pool, &marker).await?.ok_or(Unavailable)?;
        };
        marker = format!("refreshed|{}", refresh_key(audience, &data)?);
        latest = Some(data);
    }
    // Eight is valid only when there is no ninth result.
    if get(pool, &marker).await?.is_some() {
        Err(Unavailable)
    } else {
        Ok(latest)
    }
}

enum Problem {
    // Only a transient failure can fall back to the original identity.
    Transient,
    LogoutReadFailed,
    Rejected,
    LoggedOut(Value),
    Fatal(Failure),
}

struct Cycle<'a> {
    browser: &'a Browser,
    provider: &'a Provider,
    user: Value,
    id: String,
    marker: String,
    failed: String,
}

impl Cycle<'_> {
    async fn settled(&self) -> Result<Option<Value>, Problem> {
        let store = &self.browser.store;
        let pool = store.redis.as_deref();
        let latest = shared(
            pool,
            &store.keys,
            &store.config.audience,
            self.marker.clone(),
            pool.map(|_| self.provider.c.timeout),
        )
        .await
        .map_err(Problem::Fatal)?;
        if latest.is_none()
            && self.browser.refresh_tokens
            && !matches!(get(pool, &self.failed).await, Ok(None))
        {
            return Err(Problem::Transient);
        }
        Ok(latest)
    }

    async fn check_logout(&self, tokens: &Value) -> Result<(), Problem> {
        match self.browser.store.revoked(&self.user, false).await {
            Ok(false) => Ok(()),
            Ok(true) => Err(Problem::LoggedOut(
                json!({"rt":tokens["refresh_token"],"at":tokens["access_token"]}),
            )),
            Err(_) => Err(Problem::LogoutReadFailed),
        }
    }

    async fn exchange(&self) -> Result<Value, Problem> {
        let issued = now();
        let p = self.provider;
        let discovery = p.discovery().await.map_err(|_| Problem::Transient)?;
        let endpoint = discovery.doc["token_endpoint"]
            .as_str()
            .ok_or(Problem::Transient)?;
        let mut form = vec![
            ("grant_type", "refresh_token"),
            (
                "refresh_token",
                self.user["rt"].as_str().ok_or(Problem::Transient)?,
            ),
        ];
        if let Some(scope) = self.user["rs"].as_str() {
            form.push(("scope", scope));
        }
        let response = p
            .post(endpoint, &form)
            .await
            .map_err(|_| Problem::Transient)?;
        let classify = |err| {
            if err == Missing {
                Problem::Rejected
            } else {
                Problem::Transient
            }
        };
        let (tokens, lifetime) =
            token_response(response.status(), response.body(), issued).map_err(classify)?;
        self.check_logout(&tokens).await?;
        let verification = if let Some(id) = tokens["id_token"].as_str() {
            let old =
                token::session_claims(&p.c, self.user["idr"].as_str().ok_or(Problem::Rejected)?)
                    .ok_or(Problem::Rejected)?;
            p.verify_id(
                id,
                self.user["n"].as_str().unwrap_or_default(),
                Some(old["sub"].as_str().unwrap_or_default()),
            )
            .await
            .map(|_| ())
        } else {
            Ok(())
        };
        // Verification may have fetched JWKS. Check even on failure.
        self.check_logout(&tokens).await?;
        verification.map_err(classify)?;
        Ok(renewed(&self.user, &tokens, issued, lifetime))
    }

    async fn save(
        &self,
        ctx: &mut HttpCtx,
        grant: &mut Session<'_>,
        user: &Value,
    ) -> Result<Option<String>, Failure> {
        let mut g = json!({});
        copy_grant(user, &mut g);
        grant.data["g"] = g;
        let store = &self.browser.store;
        let headers = store.save(grant, user, true).await?;
        let cookie = store.redis.as_ref().and_then(|_| headers.first().cloned());
        emit(ctx, headers)?;
        Ok(cookie)
    }

    async fn publish(&self, lease: &Lease, user: &Value) -> Result<bool, Failure> {
        let sealed = self
            .browser
            .store
            .keys
            .seal_marker(user, self.marker.as_bytes())
            .map_err(|_| Internal)?;
        lease.publish(&self.marker, &sealed, RESULT_TTL).await
    }

    async fn under_lease(
        &self,
        ctx: &mut HttpCtx,
        grant: &mut Session<'_>,
        lease: &Lease,
    ) -> Result<Value, Problem> {
        let deadline = lease.deadline();
        if Instant::now() >= deadline {
            return Err(Problem::Transient);
        }
        let mut next = match timeout_at(deadline, self.exchange()).await {
            Ok(Ok(next)) => next,
            Ok(Err(Problem::Transient)) | Err(_) => {
                let _ = lease.publish(&self.failed, "1", FAILED_TTL).await;
                return Err(Problem::Transient);
            }
            Ok(Err(e)) => return Err(e),
        };
        if Instant::now() >= deadline {
            return Err(Problem::Transient);
        }
        // Commit before saving. A failed Redis save must never let a
        // sibling use the earlier, possibly wider grant.
        match self.publish(lease, &next).await {
            Ok(false) => return Err(Problem::Transient),
            Err(_) => {
                tracing::warn!("kyorux-oidc: refresh result publication failed");
                if Instant::now() >= deadline || !lease.owns().await {
                    return Err(Problem::Transient);
                }
            }
            Ok(true) => (),
        }
        if let Some(cookie) = self.save(ctx, grant, &next).await.map_err(Problem::Fatal)? {
            next["gc"] = cookie.into();
            if !matches!(self.publish(lease, &next).await, Ok(true)) {
                tracing::warn!("kyorux-oidc: refreshed grant cookie publication failed");
            }
        }
        Ok(next)
    }

    async fn run(
        &self,
        ctx: &mut HttpCtx,
        grant: &mut Session<'_>,
    ) -> Result<Option<Value>, Problem> {
        let store = &self.browser.store;
        let mut shared = self.settled().await?;
        if shared.is_none() && self.browser.refresh_tokens {
            let lease = Lease::acquire(store.redis.as_ref(), &self.id, self.provider.c.timeout)
                .await
                .map_err(|_| Problem::Transient)?;
            // A previous owner may have completed while we waited.
            match self.settled().await {
                Ok(Some(data)) => shared = Some(data),
                Ok(None) => {
                    let result = self.under_lease(ctx, grant, &lease).await;
                    lease.release().await;
                    return result.map(Some);
                }
                Err(problem) => {
                    lease.release().await;
                    return Err(problem);
                }
            }
            lease.release().await;
        }
        if let Some(latest) = &shared {
            let id = latest["idr"].as_str().ok_or(Problem::Fatal(Missing))?;
            token::session_claims(&self.provider.c, id).ok_or(Problem::Fatal(Missing))?;
            if store.revoked(latest, false).await.map_err(Problem::Fatal)? {
                return Err(Problem::Fatal(Missing));
            }
            if store.redis.is_some() {
                let cookie = latest["gc"].as_str().ok_or(Problem::Fatal(Unavailable))?;
                emit(ctx, vec![cookie.into()]).map_err(Problem::Fatal)?;
            } else {
                self.save(ctx, grant, latest)
                    .await
                    .map_err(Problem::Fatal)?;
            }
        }
        Ok(shared)
    }
}

impl Browser {
    pub(super) async fn latest_for_logout(&self, grant: &Value) -> Option<Value> {
        let store = &self.store;
        let audience = &store.config.audience;
        let id = refresh_key(audience, grant).ok()?;
        shared(
            store.redis.as_deref(),
            &store.keys,
            audience,
            format!("refreshed|{id}"),
            None,
        )
        .await
        .ok()
        .flatten()
    }

    pub(super) async fn refresh(
        &self,
        p: &Provider,
        ctx: &mut HttpCtx,
        identity: &Session<'_>,
        grant: &mut Session<'_>,
    ) -> Result<Option<Value>, Failure> {
        let mut user = identity.data["u"].clone();
        copy_grant(&grant.data["g"], &mut user);
        let id = refresh_key(&self.store.config.audience, &user)?;
        let cycle = Cycle {
            browser: self,
            provider: p,
            user,
            id: id.clone(),
            marker: format!("refreshed|{id}"),
            failed: format!("refresh_failed|{id}"),
        };
        match cycle.run(ctx, grant).await {
            Ok(latest) => Ok(latest),
            Err(Problem::Transient | Problem::LogoutReadFailed) => {
                p.warn_unavailable("session refresh");
                if self.forward_access.is_some() {
                    return Err(Unavailable);
                }
                if self.store.revoked(&cycle.user, false).await? {
                    Err(Missing)
                } else {
                    Ok(None)
                }
            }
            Err(Problem::Fatal(e)) => {
                tracing::warn!("kyorux-oidc: refreshed grant could not be read or saved");
                Err(e)
            }
            Err(reason @ (Problem::Rejected | Problem::LoggedOut(_))) => {
                if let Problem::LoggedOut(tokens) = reason
                    && !self.revoke.is_empty()
                {
                    let discovery = if self.revocation.is_none() {
                        p.discovery().await.ok()
                    } else {
                        None
                    };
                    self.revoke_tokens(
                        p,
                        &tokens,
                        discovery.as_ref().map_or(&Value::Null, |d| &d.doc),
                    )
                    .await;
                }
                self.store.revoked(&cycle.user, true).await?;
                self.store.end_rejected(ctx, identity, grant).await;
                Err(Missing)
            }
        }
    }
}
