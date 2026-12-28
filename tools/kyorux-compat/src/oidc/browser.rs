//! Same-origin test browser. Only the local mock handles provider redirects.
use super::{Authorization, Mock};
use crate::{
    case::{BrowserStep, Concurrent, Request, Step},
    wire,
};
use anyhow::{Context, Result, ensure};
use std::collections::{BTreeMap, HashMap};

#[derive(Default, Clone)]
struct Jar {
    cookies: BTreeMap<String, String>,
    callback: String,
}

impl Jar {
    fn store(&mut self, headers: &wire::Headers) -> Result<()> {
        for raw in wire::header_values(headers, "set-cookie") {
            let mut fields = std::str::from_utf8(raw)?.split(';');
            let (name, value) = fields
                .next()
                .unwrap()
                .split_once('=')
                .context("invalid Set-Cookie")?;
            let attrs = fields
                .map(|s| s.trim().to_ascii_lowercase())
                .collect::<Vec<_>>();
            ensure!(
                attrs.iter().any(|a| a == "httponly") && attrs.iter().any(|a| a == "path=/"),
                "expected HttpOnly and Path=/"
            );
            if value.is_empty() || attrs.iter().any(|a| a == "max-age=0") {
                self.cookies.remove(name);
            } else {
                self.cookies.insert(name.to_owned(), value.to_owned());
            }
        }
        Ok(())
    }
}

#[derive(Default)]
pub struct Browser {
    jar: Jar,
    copies: HashMap<String, Jar>,
}

impl Browser {
    pub fn request(&mut self, step: &Step) -> Result<Request> {
        let mut req = step.request.clone();
        let Some(opts) = &step.browser else {
            return Ok(req);
        };
        if let Some(key) = &opts.restore {
            self.jar = self
                .copies
                .get(key)
                .context("unknown cookie snapshot")?
                .clone();
        }
        if req.target.contains("${OIDC_CALLBACK}") {
            ensure!(!self.jar.callback.is_empty(), "no authorization redirect");
            req.target = req.target.replace("${OIDC_CALLBACK}", &self.jar.callback);
        }
        if !req
            .headers
            .iter()
            .any(|(n, _)| n.eq_ignore_ascii_case("host"))
        {
            req.headers.push(("Host".into(), "app.test".into()));
        }
        if !self.jar.cookies.is_empty() {
            let value = self
                .jar
                .cookies
                .iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("; ");
            req.headers.push(("Cookie".into(), value));
        }
        Ok(req)
    }

    pub fn receive(
        &mut self,
        step: &Step,
        response: &wire::Response,
        mock: Option<&Mock>,
    ) -> Result<()> {
        let Some(opts) = &step.browser else {
            return Ok(());
        };
        self.jar.store(&response.headers)?;
        if let Some(expected) = &opts.revoked {
            let state = &mock
                .context("revocation checks require a managed provider")?
                .state;
            ensure!(
                state.revoked.lock().unwrap().as_slice() == expected,
                "unexpected revocation order or token types"
            );
        }
        if opts.authorize.is_some() || opts.end_session.is_some() {
            let state = &mock
                .context("redirect checks require a managed provider")?
                .state;
            let location = wire::header_values(&response.headers, "location")
                .next()
                .context("missing provider redirect")?;
            let target = std::str::from_utf8(location)?
                .strip_prefix(&state.base)
                .context("redirect outside mock provider")?;
            let (path, query) = target
                .split_once('?')
                .context("missing redirect parameters")?;
            // Call the same GET handler in-process. No cookies or credentials
            // are sent to arbitrary hosts from a Location header.
            ensure!(
                matches!(path, "/logout" | "/end_session") == opts.end_session.is_some(),
                "wrong redirect endpoint"
            );
            let next = state.redirect(
                path,
                query,
                opts.authorize.unwrap_or(Authorization::Success),
            )?;
            if let Some(expected) = &opts.end_session {
                ensure!(next == *expected, "incorrect post-logout redirect");
            } else {
                self.jar.callback = next
                    .strip_prefix("https://app.test")
                    .context("foreign callback")?
                    .to_owned();
            }
        }
        if let Some(key) = &opts.save {
            self.copies.insert(key.clone(), self.jar.clone());
        }
        Ok(())
    }
}

impl Mock {
    pub async fn send_step(
        &self,
        opts: &BrowserStep,
        address: &hyper::http::uri::Authority,
        peer: Option<&hyper::http::uri::Authority>,
        request: &Request,
    ) -> Result<(wire::Response, Option<wire::Response>)> {
        use std::{sync::atomic::Ordering, time::Duration};
        use tokio::time::{sleep, timeout};
        let state = &self.state;
        *state.refresh.lock().unwrap() = (opts.refresh.unwrap_or_default(), opts.during_refresh);
        if let Some(ms) = opts.wait_ms {
            sleep(Duration::from_millis(ms)).await;
        }
        let primary = wire::send(address, request);
        let result = if let Some(action) = opts.during_refresh {
            let other = async {
                timeout(Duration::from_secs(5), state.refresh_started.notified())
                    .await
                    .context("refresh did not start")?;
                match action {
                    Concurrent::Logout => {
                        let mut logout = request.clone();
                        logout.method = "POST".into();
                        logout.target = "/logout".into();
                        let res = wire::send(address, &logout).await;
                        state.logged_out.notify_one();
                        ensure!(res?.status == 302, "concurrent logout failed");
                        Ok::<_, anyhow::Error>(None)
                    }
                    Concurrent::Replay => {
                        Ok(Some(wire::send(peer.unwrap_or(address), request).await?))
                    }
                }
            };
            tokio::try_join!(primary, other)?
        } else {
            (primary.await?, None)
        };
        if let Some(expected) = opts.refresh_calls {
            ensure!(
                state.refreshes.load(Ordering::SeqCst) == expected,
                "expected {expected} refresh calls"
            );
        }
        if opts.cross_check
            && let Some(other) = &result.1
            && result.0.status == 200
        {
            let grant = |r: &wire::Response| {
                wire::header_values(&r.headers, "set-cookie")
                    .find(|v| v.windows(3).any(|w| w == b"_g="))
                    .map(<[u8]>::to_vec)
            };
            let first = grant(&result.0);
            ensure!(
                first.is_some() && first == grant(other),
                "expected identical Redis grant cookies"
            );
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keeps_separate_fields_and_snapshots_and_expires_chunks() {
        let mut jar = Jar::default();
        let set = |s: &str| {
            (
                "Set-Cookie".into(),
                format!("{s}; Path=/; HttpOnly").into_bytes(),
            )
        };
        jar.store(&vec![set("a=1"), set("a2=2"), set("a=3")])
            .unwrap();
        let saved = jar.clone();
        jar.store(&vec![set("a2=; Max-Age=0")]).unwrap();
        assert_eq!(saved.cookies["a2"], "2");
        assert_eq!(jar.cookies["a"], "3");
        assert_eq!(jar.cookies.len(), 1);
    }

    #[tokio::test]
    async fn redirects_are_bound_to_the_mock_and_callbacks_to_the_saved_jar() {
        let mut case: crate::case::Case = serde_norway::from_str(include_str!(
            "../../../../compat/cases/oidc/oidc-login.yaml"
        ))
        .unwrap();
        let mock = Mock::start(&mut case, "127.0.0.1").await.unwrap();
        let start = case
            .steps
            .iter()
            .find(|s| s.browser.as_ref().is_some_and(|b| b.authorize.is_some()))
            .unwrap();
        let mut browser = Browser::default();
        let mut response = wire::Response {
            status: 302,
            headers: vec![(
                "Location".into(),
                b"https://evil.test/authorize?code=unused".to_vec(),
            )],
            body: vec![],
            trailers: vec![],
        };
        assert!(browser.receive(start, &response, Some(&mock)).is_err());

        use super::super::B64;
        use base64::Engine;
        let state = B64.encode([1; 32]);
        let nonce = B64.encode([2; 32]);
        let challenge = B64.encode([3; 32]);
        let location = format!(
            "{}/authorize?client_id=gw&redirect_uri=https://app.test/callback&response_type=code&scope=openid%20read&state={state}&nonce={nonce}&code_challenge_method=S256&code_challenge={challenge}",
            mock.state.base
        );
        response.headers[0].1 = location.into_bytes();
        browser.receive(start, &response, Some(&mock)).unwrap();
        let saved = browser.jar.callback.clone();
        assert!(saved.starts_with("/callback?code=") && saved.contains(&state));
        browser.jar.callback.clear();
        let replay = case
            .steps
            .iter()
            .find(|s| s.browser.as_ref().and_then(|b| b.restore.as_deref()) == Some("pending"))
            .unwrap();
        assert_eq!(browser.request(replay).unwrap().target, saved);
    }
}
