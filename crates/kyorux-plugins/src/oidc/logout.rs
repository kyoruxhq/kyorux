//! login.lua logout and presets.lua, add22e447.
use super::{Failure, login::redirect, provider::Provider, schema::Browser, urls};
use http::{HeaderMap, HeaderValue, StatusCode, header};
use kyorux_pdk::{Flow, HttpCtx, LocalResponse};
use serde_json::Value;

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?;
    if values.next().is_some() {
        return None;
    }
    value.to_str().ok()
}

fn allowed(headers: &HeaderMap, https: bool, origins: &[String]) -> bool {
    let origin = if headers.contains_key(header::ORIGIN) {
        let Some(origin) = single(headers, "origin").and_then(|v| urls::canonical_origin(v).ok())
        else {
            return false;
        };
        if origins.contains(&origin) {
            return true;
        }
        Some(origin)
    } else {
        None
    };
    if headers.contains_key("sec-fetch-site")
        && !single(headers, "sec-fetch-site").is_some_and(|s| {
            s.eq_ignore_ascii_case("same-origin") || s.eq_ignore_ascii_case("none")
        })
    {
        return false;
    }
    let Some(origin) = origin else {
        return true;
    };
    // No trusted_ips in the native PDK. Use the original Host with its port,
    // never an untrusted forwarded authority or the upstream service host.
    let Some(host) = single(headers, "host").and_then(urls::authority) else {
        return false;
    };
    let mut authority = host
        .host()
        .strip_suffix('.')
        .unwrap_or(host.host())
        .to_ascii_lowercase();
    if let Some(port) = host.port_u16().filter(|p| *p != 443 && (https || *p != 80)) {
        authority.push_str(&format!(":{port}"));
    }
    origin == format!("https://{authority}") || !https && origin == format!("http://{authority}")
}

fn partial_logout(status: StatusCode, headers: HeaderMap) -> Flow {
    let mut response = LocalResponse::message(
        status,
        "Browser logged out; other copies of the session may remain valid",
    )
    .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))
    .with_header(
        http::HeaderName::from_static("x-kyorux-logout-status"),
        HeaderValue::from_static("partial"),
    );
    response.headers.extend(headers);
    Flow::Exit(response)
}

impl Browser {
    fn incomplete_logout(
        &self,
        p: &Provider,
        ctx: &mut HttpCtx,
        error: Failure,
    ) -> Result<Flow, Failure> {
        tracing::warn!(?error, "could not complete OIDC logout");
        self.store.clear_logout_cookies(ctx)?;
        let status = if error == Failure::Internal {
            StatusCode::INTERNAL_SERVER_ERROR
        } else {
            p.c.unavailable
        };
        Ok(Flow::Exit(
            LocalResponse::error(
                status,
                Some("Browser logged out; other copies of the session may remain valid"),
            )
            .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ))
    }

    fn end_url(&self, doc: &Value) -> Option<String> {
        if let Some(url) = self
            .end_session
            .as_deref()
            .or_else(|| doc["end_session_endpoint"].as_str())
        {
            return Some(url.to_owned());
        }
        if self.cognito {
            let url = doc["authorization_endpoint"].as_str()?;
            let uri = url.parse::<http::Uri>().ok()?;
            if uri.path() == "/oauth2/authorize" {
                return Some(format!(
                    "{}://{}/logout",
                    uri.scheme_str()?,
                    uri.authority()?
                ));
            }
        }
        None
    }

    pub(super) async fn revoke_tokens(&self, p: &Provider, tokens: &Value, doc: &Value) {
        if let Some(url) = self
            .revocation
            .as_deref()
            .or_else(|| doc["revocation_endpoint"].as_str())
        {
            for (hint, field) in [("refresh_token", "rt"), ("access_token", "at")] {
                if self.revoke.iter().any(|t| t == hint)
                    && let Some(value) = tokens[field].as_str()
                {
                    // Revocation is best effort. Never log the body or token.
                    if !p
                        .post(url, &[("token", value), ("token_type_hint", hint)])
                        .await
                        .is_ok_and(|r| {
                            r.status() == 200
                                || r.status() == 400
                                    && serde_json::from_slice::<Value>(r.body())
                                        .is_ok_and(|doc| doc["error"] == "unsupported_token_type")
                        })
                    {
                        p.warn_unavailable("revocation");
                    }
                }
            }
        }
    }

    pub async fn logout(&self, p: &Provider, ctx: &mut HttpCtx) -> Result<Flow, Failure> {
        if !allowed(
            &ctx.request.headers,
            ctx.request.scheme == "https",
            &self.origins,
        ) {
            return Ok(Flow::Exit(LocalResponse::error(
                StatusCode::FORBIDDEN,
                Some("Forbidden"),
            )));
        }
        let old = match self.store.retire(ctx).await {
            Ok(old) => old,
            Err(error) => return self.incomplete_logout(p, ctx, error),
        };
        let grant = old.tokens();
        let revoke = grant.is_some() && !self.revoke.is_empty();
        let discovery = if self.end_session.is_none() || revoke && self.revocation.is_none() {
            p.discovery().await.ok()
        } else {
            None
        };
        let doc = discovery.as_ref().map_or(&Value::Null, |d| &d.doc);
        let tokens = grant.unwrap_or(&Value::Null);
        if revoke {
            // A stale browser still names the generation whose tokens have
            // to be revoked. The ID token hint stays bound to its own grant.
            let latest = self.latest_for_logout(tokens).await;
            self.revoke_tokens(p, latest.as_ref().unwrap_or(tokens), doc)
                .await;
        }
        let destruction = self.store.destroy(ctx, &old, true).await;
        let partial = old.record_failed || destruction.is_err();
        if let Err(error) = &destruction {
            tracing::warn!(?error, "could not end the OIDC session");
            self.store.clear_logout_cookies(ctx)?;
        }
        if let Some(url) = self.end_url(doc) {
            let mut args = vec![(self.client_param.as_str(), p.c.client_id.as_str())];
            if let Some(post) = &self.post {
                args.push((&self.redirect_param, post));
            }
            if self.hint
                && let Some(id) = tokens["idr"].as_str()
            {
                args.push(("id_token_hint", id));
            }
            let flow = redirect(&url, &args)?;
            if partial && let Flow::Exit(response) = flow {
                return Ok(partial_logout(StatusCode::FOUND, response.headers));
            }
            return Ok(flow);
        }
        if partial {
            let status = if destruction == Err(Failure::Internal) && self.store.redis.is_none() {
                StatusCode::INTERNAL_SERVER_ERROR
            } else {
                StatusCode::SERVICE_UNAVAILABLE
            };
            return Ok(partial_logout(status, HeaderMap::new()));
        }
        if let Some(post) = &self.post {
            return redirect(post, &[]);
        }
        Ok(Flow::Exit(
            LocalResponse::message(StatusCode::OK, "Logged out")
                .with_header(header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn origin_against_host_with_default_ports_and_untrusted_forwarding() {
        let mut headers = HeaderMap::new();
        assert!(allowed(&headers, false, &[]));
        headers.insert("x-forwarded-host", "evil.test".parse().unwrap());
        for (host, origin, https, ok) in [
            ("App.test.", "https://app.test:443", false, true),
            ("app.test:80", "https://app.test", false, true),
            ("app.test", "http://app.test", true, false),
            ("app.test", "https://evil.test", false, false),
            ("app.test", "https://app.test:8443", false, false),
            ("app.test", "https://app.test..", false, false),
            ("app.test", "null", false, false),
            ("app.test:99999", "https://app.test", false, false),
            ("[::1]:8000", "http://[::1]:8000", false, true),
        ] {
            headers.insert("host", host.parse().unwrap());
            headers.insert("origin", origin.parse().unwrap());
            assert_eq!(allowed(&headers, https, &[]), ok, "{host} {origin}");
        }
        headers.insert("sec-fetch-site", "same-site".parse().unwrap());
        assert!(!allowed(&headers, false, &[]));
        headers.insert("origin", "https://SPA.test:443".parse().unwrap());
        let list = ["https://spa.test".into()];
        assert!(allowed(&headers, false, &list));
        headers.append("origin", "https://evil.test".parse().unwrap());
        assert!(!allowed(&headers, false, &list));
    }
}
