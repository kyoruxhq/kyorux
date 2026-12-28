//! Authorization code flow from kong/plugins/kyorux-oidc/login.lua at add22e447.
use super::{
    Failure::{self, Internal, Invalid, Missing, Unavailable},
    identity,
    provider::{Provider, escape},
    schema::Browser,
    storage::now,
    token,
};
use crate::request_transformer::query;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http::{HeaderValue, Method, StatusCode, header};
use kyorux_pdk::{Flow, HttpCtx, LocalResponse};
use openssl::{rand::rand_bytes, sha::sha256};
use serde_json::{Value, json};

const RESERVED: &[&str] = &[
    "client_id",
    "response_type",
    "scope",
    "redirect_uri",
    "state",
    "nonce",
    "code_challenge",
    "code_challenge_method",
    "response_mode",
    "request",
    "request_uri",
    "dpop_jkt",
];

pub(super) fn random<const N: usize>() -> Result<String, Failure> {
    let mut bytes = [0; N];
    rand_bytes(&mut bytes).map_err(|_| Internal)?;
    Ok(B64.encode(bytes))
}

fn sanitize(target: &str) -> &str {
    let path = target
        .split(['?', '#'])
        .next()
        .unwrap()
        .to_ascii_lowercase();
    if target.len() > 512
        || !target.starts_with('/')
        || target.starts_with("//")
        || path.contains('\\')
        || ["%2f", "%5c", "%2e"].iter().any(|s| path.contains(s))
        || path.split('/').any(|p| matches!(p, "." | ".."))
    {
        return "/";
    }
    let decoded = query::decode(&query::decode(target.as_bytes()));
    if decoded.starts_with(b"//")
        || decoded.starts_with(b"/\\")
        || decoded.iter().any(u8::is_ascii_control)
    {
        "/"
    } else {
        target
    }
}

// ngx.var.uri has decoded escapes, merged slashes and resolved dot segments.
fn normalized(path: &str) -> String {
    let bytes = query::decode(path.replace('+', "%2B").as_bytes());
    let path = String::from_utf8_lossy(&bytes);
    let mut parts = vec![];
    for part in path.split('/') {
        match part {
            "" | "." => (),
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    let mut result = format!("/{}", parts.join("/"));
    if result != "/" && (path.ends_with('/') || path.ends_with("/.") || path.ends_with("/..")) {
        result.push('/');
    }
    result
}

pub(super) fn redirect(url: &str, args: &[(&str, &str)]) -> Result<Flow, Failure> {
    let mut location = url.to_owned();
    let mut sep = if url.contains('?') { '&' } else { '?' };
    for (name, value) in args {
        location.push(sep);
        location.push_str(&escape(name));
        location.push('=');
        location.push_str(&escape(value));
        sep = '&';
    }
    let mut value = HeaderValue::from_str(&location).map_err(|_| Internal)?;
    value.set_sensitive(true);
    Ok(Flow::Exit(
        LocalResponse::new(StatusCode::FOUND)
            .with_header(header::LOCATION, value)
            .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
    ))
}

impl Browser {
    pub async fn reserved(&self, p: &Provider, ctx: &mut HttpCtx) -> Option<Result<Flow, Failure>> {
        let path = normalized(&ctx.request.path);
        if self.callback.as_ref() == Some(&path) {
            Some(self.callback(p, ctx).await)
        } else if ctx.request.method == Method::POST && self.logout.as_ref() == Some(&path) {
            Some(self.logout(p, ctx).await)
        } else {
            None
        }
    }

    pub async fn authenticate(&self, p: &Provider, ctx: &mut HttpCtx) -> Result<Flow, Failure> {
        let (session, mut grant) = match self.store.read(ctx).await {
            Ok(pair) => pair,
            Err(Missing) => return self.start(p, ctx).await,
            Err(e) => return Err(e),
        };
        let claims_for = |g: &Value| token::session_claims(&p.c, g["idr"].as_str()?);
        let Some(mut claims) = claims_for(&grant.data["g"]) else {
            return self.start(p, ctx).await;
        };
        let g = &grant.data["g"];
        let refreshable = self.refresh_tokens && g["rt"].is_string();
        let latest = if g["rt"].is_string() && g["ae"].as_u64().is_some_and(|ae| now() >= ae) {
            match self.refresh(p, ctx, &session, &mut grant).await {
                Ok(latest) => latest,
                Err(Missing) => return self.start(p, ctx).await,
                Err(Unavailable) => {
                    let _ = self.store.touch(ctx, &session).await;
                    return Err(Unavailable);
                }
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let g = if let Some(latest) = &latest {
            claims = claims_for(latest).ok_or(Missing)?;
            latest
        } else {
            &grant.data["g"]
        };
        self.store.touch(ctx, &session).await?;
        let expired = || g["ax"].as_f64().is_some_and(|exp| exp <= now() as f64);
        if refreshable && self.forward_access.is_some() && expired() {
            return Err(Unavailable);
        }
        let scopes = g["sc"]
            .as_str()
            .unwrap_or_default()
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect();
        identity::apply_scopes(&p.c, ctx, claims, "session", scopes)?;
        if let (Some(name), Some(at)) = (&self.forward_access, g["at"].as_str())
            && g["ax"].is_number()
        {
            if expired() {
                if refreshable {
                    return Err(Unavailable);
                }
            } else {
                let value = if name == header::AUTHORIZATION {
                    format!("Bearer {at}")
                } else {
                    at.to_owned()
                };
                let mut value = HeaderValue::from_str(&value).map_err(|_| Unavailable)?;
                value.set_sensitive(true);
                ctx.upstream.set_header(name.clone(), value);
            }
        }
        if let Some(name) = &self.forward_id {
            let mut value =
                HeaderValue::from_str(g["idr"].as_str().ok_or(Missing)?).map_err(|_| Internal)?;
            value.set_sensitive(true);
            ctx.upstream.set_header(name.clone(), value);
        }
        Ok(Flow::Continue)
    }

    async fn start(&self, p: &Provider, ctx: &mut HttpCtx) -> Result<Flow, Failure> {
        let uri = self.redirect.as_deref().ok_or(Missing)?;
        let req = &ctx.request;
        if !self.methods.iter().any(|m| m == req.method.as_str())
            || req.headers.contains_key("sec-fetch-mode")
                && req.get_header("sec-fetch-mode") != Some("navigate")
            || req
                .get_header("content-type")
                .is_some_and(|s| s.to_ascii_lowercase().starts_with("application/grpc"))
        {
            return Err(Missing);
        }
        let d = p.discovery().await?;
        let url = d.doc["authorization_endpoint"]
            .as_str()
            .ok_or(Unavailable)?;
        let state = random::<32>()?;
        let nonce = random::<32>()?;
        let mut target = req.path.clone();
        if let Some(q) = &req.raw_query {
            target.push('?');
            target.push_str(q);
        }
        let mut entry =
            json!({"s":state,"n":nonce,"t":now(),"r":sanitize(&target),"c":self.scopes});
        if self.entra {
            entry["e"] = true.into();
        }
        let mut args: Vec<_> = self
            .extra
            .iter()
            .filter(|(k, _)| !RESERVED.contains(&k.as_str()))
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        args.extend([
            ("response_type", "code"),
            ("client_id", &p.c.client_id),
            ("redirect_uri", uri),
            ("scope", &self.scopes),
            ("state", &state),
            ("nonce", &nonce),
        ]);
        let challenge;
        if self.pkce {
            let verifier = random::<32>()?;
            challenge = B64.encode(sha256(verifier.as_bytes()));
            entry["v"] = verifier.into();
            args.extend([
                ("code_challenge", challenge.as_str()),
                ("code_challenge_method", "S256"),
            ]);
        }
        let mut pending = self.store.pending(ctx);
        pending.push(entry);
        pending.drain(..pending.len().saturating_sub(3));
        self.store.write_pending(ctx, pending)?;
        redirect(url, &args)
    }

    async fn callback(&self, p: &Provider, ctx: &mut HttpCtx) -> Result<Flow, Failure> {
        if ctx.request.method != Method::GET {
            return Ok(Flow::Exit(
                LocalResponse::message(StatusCode::METHOD_NOT_ALLOWED, "Method Not Allowed")
                    .with_header(header::ALLOW, HeaderValue::from_static("GET")),
            ));
        }
        let raw = ctx.request.raw_query.as_deref().unwrap_or_default();
        let args = query::parse(raw.as_bytes());
        if raw.split('&').count() > 32
            || ["code", "state", "error", "iss"].iter().any(|k| {
                args.get(k.as_bytes())
                    .is_some_and(|v| !matches!(v.as_slice(), [Some(_)]))
            })
        {
            return Ok(Flow::Exit(LocalResponse::message(
                StatusCode::BAD_REQUEST,
                "Bad Request",
            )));
        }
        let get = |k: &str| {
            args.get(k.as_bytes())
                .and_then(|v| v[0].as_deref())
                .and_then(|v| std::str::from_utf8(v).ok())
        };
        let state = get("state").ok_or(Missing)?;
        let mut pending = self.store.pending(ctx);
        let i = pending
            .iter()
            .position(|v| v["s"].as_str().is_some_and(|s| token::equal(s, state)))
            .ok_or(Missing)?;
        let entry = pending.remove(i);
        if args.contains_key(b"error".as_slice()) {
            return Err(Missing);
        }
        let code = get("code").filter(|s| !s.is_empty()).ok_or(Missing)?;
        let nonce = entry["n"].as_str().ok_or(Missing)?;
        let mut form = vec![
            ("grant_type", "authorization_code"),
            ("code", code),
            ("redirect_uri", self.redirect.as_deref().ok_or(Internal)?),
        ];
        if self.pkce {
            form.push(("code_verifier", entry["v"].as_str().ok_or(Missing)?));
        }
        let issued = now();
        let discovery = p.discovery().await?;
        let require_issuer = args.contains_key(b"iss".as_slice())
            || discovery.doc["authorization_response_iss_parameter_supported"] == true;
        if require_issuer && get("iss") != Some(p.c.issuer.as_str()) {
            return Err(Missing);
        }
        let endpoint = discovery.doc["token_endpoint"]
            .as_str()
            .ok_or(Unavailable)?;
        self.store
            .consume(
                state,
                entry["t"].as_u64().ok_or(Missing)?.saturating_add(300),
            )
            .await?;
        // The atomic marker is authoritative even if the cookie cannot be updated.
        let _ = self.store.write_pending(ctx, pending);
        let response = p.post(endpoint, &form).await?;
        let callback_error = |e| if e == Invalid { Missing } else { e };
        let (tokens, lifetime) =
            token_response(response.status(), response.body(), issued).map_err(callback_error)?;
        let claims = p
            .verify_id(tokens["id_token"].as_str().ok_or(Missing)?, nonce, None)
            .await
            .map_err(callback_error)?;
        if self.login_limit > 0 {
            let subject = claims["sub"].as_str().ok_or(Missing)?;
            let key = format!(
                "login-rate|{}",
                super::storage::digest(&format!("{}\0{}\0{subject}", p.c.issuer, p.c.client_id))
            );
            let count = ctx.shared_dict("kyorux_oidc").incr(
                key,
                1,
                0,
                Some(std::time::Duration::from_secs(60)),
            );
            if count > self.login_limit as i64 {
                return Ok(Flow::Exit(
                    LocalResponse::message(
                        StatusCode::TOO_MANY_REQUESTS,
                        "Too many logins; try again in a minute",
                    )
                    .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
                    .with_header(header::RETRY_AFTER, HeaderValue::from_static("60")),
                ));
            }
        }
        let lid = random::<16>()?;
        let ax = issued.saturating_add(lifetime);
        let u = json!({"lid":lid,"n":nonce,"t":issued});
        let mut g = json!({
            "lid": lid,
            "idr": tokens["id_token"],
            "at": tokens["access_token"],
            "ax": ax,
            "ae": ax - 10.min(lifetime / 4),
            "sc": tokens.get("scope").unwrap_or(&entry["c"]),
        });
        if let Some(rt) = tokens.get("refresh_token") {
            g["rt"] = rt.clone();
        }
        if self.entra || entry["e"] == true {
            g["rs"] = entry["c"].clone();
        }
        let old = self.store.retire(ctx).await?;
        self.store.destroy(ctx, &old, false).await?;
        self.store.create(ctx, u, g).await?;
        redirect(sanitize(entry["r"].as_str().unwrap_or("/")), &[])
    }
}

pub(super) fn token_response(
    status: StatusCode,
    body: &[u8],
    issued: u64,
) -> Result<(Value, u64), Failure> {
    let d: Value = serde_json::from_slice(body).map_err(|_| Unavailable)?;
    if matches!(status.as_u16(), 400 | 401) && d["error"].is_string() {
        return Err(Missing);
    }
    if status != StatusCode::OK || !(d.is_object() || d.is_array()) {
        return Err(Unavailable);
    }
    let at = d["access_token"]
        .as_str()
        .filter(|s| !s.is_empty())
        .ok_or(Invalid)?;
    if !d["token_type"]
        .as_str()
        .is_some_and(|s| s.eq_ignore_ascii_case("bearer"))
        || ["id_token", "refresh_token", "scope"]
            .iter()
            .any(|k| d.get(k).is_some_and(|v| !v.is_string()))
    {
        return Err(Invalid);
    }
    let lifetime = if let Some(v) = d.get("expires_in") {
        v.as_f64()
            .or_else(|| v.as_str()?.trim().parse().ok())
            .filter(|n| n.is_finite() && *n >= 0.)
            .ok_or(Invalid)? as u64
    } else {
        token::expiry(at).map_or(300, |exp| (exp as u64).saturating_sub(issued))
    };
    Ok((d, lifetime))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_origin_relative_targets_survive_two_decodings() {
        for s in [
            "//evil.test",
            "/\\evil",
            "https://evil",
            "evil",
            "/%2F%2Fevil",
            "/%5cevil",
            "/%252Fevil",
            "/a%0d%0ab",
            "/%09/evil",
            "/a/../b",
            "/a/./b",
            "/a/..",
            "/x%2fy",
            "/%2e%2e/evil",
            "/x%5Cy",
            "/a\\b",
            "/ok?x=%250d",
        ] {
            assert_eq!(sanitize(s), "/", "{s}");
        }
        let max = format!("/{}", "x".repeat(511));
        assert_eq!(sanitize(&max), max);
        assert_eq!(sanitize(&(max + "x")), "/");
        assert_eq!(sanitize("/a/b?x=%2F"), "/a/b?x=%2F");
    }

    #[test]
    fn token_errors_and_expiry() {
        for (status, body, error) in [
            (400, r#"{"error":"invalid_grant"}"#, Missing),
            (401, r#"{"error":"invalid_client"}"#, Missing),
            (400, "{}", Unavailable),
            (429, r#"{"error":"slow_down"}"#, Unavailable),
            (200, "bad", Unavailable),
            (200, "{}", Invalid),
        ] {
            assert_eq!(
                token_response(StatusCode::from_u16(status).unwrap(), body.as_bytes(), 100),
                Err(error)
            );
        }
        let mut d = json!({"access_token":"opaque","token_type":"BEARER"});
        let read =
            |d: &Value| token_response(StatusCode::OK, d.to_string().as_bytes(), 100).map(|r| r.1);
        assert_eq!(read(&d), Ok(300));
        d["expires_in"] = json!("8.75");
        assert_eq!(read(&d), Ok(8));
        for (key, value) in [
            ("expires_in", json!("-1")),
            ("expires_in", json!("NaN")),
            ("scope", json!(5)),
            ("id_token", json!(false)),
            ("refresh_token", Value::Null),
            ("token_type", json!("Other")),
            ("access_token", json!("")),
        ] {
            let mut bad = d.clone();
            bad[key] = value;
            assert_eq!(read(&bad), Err(Invalid));
        }
    }
}
