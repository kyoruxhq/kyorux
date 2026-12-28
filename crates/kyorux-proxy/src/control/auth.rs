//! Kyorux Admin authentication, applied to the entire listener before dispatch.
use std::{net::IpAddr, path::Path};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderValue, Method, Response, StatusCode, Uri, header, uri::Authority};
use openssl::{memcmp, sha::sha256};
use pingora_core::protocols::http::ServerSession;
use pingora_http::RequestHeader;
use pingora_http::authority::{RawTargetAuthority, raw_target_authority};

use super::{Admin, audit, empty, message, redact};

const ADMIN_TOKEN: &str = "kong-admin-token";
const ALLOW_HEADERS: &str = "Kong-Admin-Token, Authorization, Content-Type";
const ALLOW_METHODS: &str = "GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS";

#[derive(Default)]
pub struct AdminAuth {
    tokens: Vec<Token>,
    pub(super) origins: Vec<String>,
    audit: Option<audit::Log>,
    allowed_hosts: Vec<String>,
}

pub(super) struct Token {
    pub name: String,
    pub role: &'static str,
    digest: [u8; 32],
    actor: bool,
}

impl Token {
    fn parse(line: &str) -> Result<Self, &'static str> {
        // The optional actor flag is specified by docs/specs/admin-console.md section 7.
        let mut parts = line.trim().split(':');
        let (Some(name), Some(role), Some(hash)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err("invalid token entry (expected <name>:<role>:<sha256-hex>)");
        };
        let actor = match (parts.next(), parts.next()) {
            (None, None) => false,
            (Some("actor"), None) => true,
            _ => return Err("invalid token entry (only the optional actor flag is supported)"),
        };
        let alnum = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit();
        if !(1..=63).contains(&name.len())
            || !alnum(name.as_bytes()[0])
            || !name.bytes().all(|b| alnum(b) || b"._-".contains(&b))
        {
            return Err("invalid token name (allowed: [a-z0-9][a-z0-9._-]{0,62})");
        }
        let role = match role {
            "rw" => "rw",
            "ro" => "ro",
            _ => return Err("invalid role (expected 'ro' or 'rw')"),
        };
        if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("invalid hash (expected 64 hex characters, the SHA-256 of the token)");
        }
        let mut digest = [0; 32];
        for (i, byte) in digest.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&hash[i * 2..i * 2 + 2], 16).expect("validated hex");
        }
        Ok(Self {
            name: name.into(),
            role,
            digest,
            actor,
        })
    }

    fn actor<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
        if !self.actor {
            return None;
        }
        let value = single(headers, "x-kyorux-actor").ok()??.to_str().ok()?;
        ((1..=128).contains(&value.len())
            && value
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._@+-".contains(&b)))
        .then_some(value)
    }
}

impl AdminAuth {
    /// Generates a token and its three-field configuration entry.
    pub fn generate_token(name: &str, role: &str) -> Result<(String, String), String> {
        let candidate = Token::parse(&format!("{name}:{role}:{}", "0".repeat(64)))?;
        if candidate.name != name {
            return Err("invalid token name (allowed: [a-z0-9][a-z0-9._-]{0,62})".into());
        }
        let mut bytes = [0; 32];
        openssl::rand::rand_bytes(&mut bytes).map_err(|error| error.to_string())?;
        let token = URL_SAFE_NO_PAD.encode(bytes);
        let hash: String = sha256(token.as_bytes())
            .into_iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok((token, format!("{name}:{role}:{hash}")))
    }

    pub fn load<'a>(
        enabled: bool,
        entries: impl Iterator<Item = &'a str>,
        file: Option<&Path>,
        plain: Option<&str>,
        gui_urls: impl Iterator<Item = &'a str>,
    ) -> Result<Self, String> {
        if plain.is_some_and(|s| s.len() < 32) {
            return Err("kyorux_admin_auth_token must be at least 32 characters long".into());
        }
        let mut auth = Self::default();
        for url in gui_urls {
            let invalid = "admin_gui_url must contain a scheme and authority";
            let uri = url.parse::<Uri>().map_err(|_| invalid)?;
            let scheme = uri.scheme_str().ok_or(invalid)?;
            let authority = uri.authority().ok_or(invalid)?;
            if authority.as_str().contains('@') {
                return Err("admin_gui_url must not contain credentials".into());
            }
            auth.origins.push(format!("{scheme}://{authority}"));
        }
        for line in entries {
            auth.add_line(line, "kyorux_admin_auth_tokens")?;
        }
        if let Some(path) = file {
            let content = std::fs::read_to_string(path)
                .map_err(|e| format!("cannot read kyorux_admin_auth_tokens_file: {e}"))?;
            for line in content
                .lines()
                .map(str::trim)
                .filter(|s| !s.is_empty() && !s.starts_with('#'))
            {
                // prepare_conf replaces a stale inline env entry, never a mounted file entry.
                if plain.is_some() && line.starts_with("env:") {
                    return Err("kyorux_admin_auth_tokens_file: duplicate token name".into());
                }
                auth.add_line(line, "kyorux_admin_auth_tokens_file")?;
            }
        }
        if let Some(value) = plain {
            auth.tokens.retain(|t| t.name != "env");
            auth.add(
                Token {
                    name: "env".into(),
                    role: "rw",
                    digest: sha256(value.as_bytes()),
                    actor: false,
                },
                "kyorux_admin_auth_token",
            )?;
        }
        if enabled && auth.tokens.is_empty() {
            return Err("kyorux_admin_auth is on but no tokens are configured (set kyorux_admin_auth_token, kyorux_admin_auth_tokens or kyorux_admin_auth_tokens_file; generate one with 'kong kyorux admin-token')".into());
        }
        if !enabled {
            auth.tokens.clear();
        }
        Ok(auth)
    }

    fn add_line(&mut self, line: &str, source: &str) -> Result<(), String> {
        self.add(
            Token::parse(line).map_err(|e| format!("{source}: {e}"))?,
            source,
        )
    }

    fn add(&mut self, token: Token, source: &str) -> Result<(), String> {
        if self.tokens.iter().any(|t| t.name == token.name) {
            return Err(format!("{source}: duplicate token name"));
        }
        if self.lookup(&token.digest).is_some() {
            return Err(format!("{source}: duplicate token hash"));
        }
        self.tokens.push(token);
        Ok(())
    }

    fn lookup(&self, digest: &[u8; 32]) -> Option<&Token> {
        // Fixed-size CRYPTO_memcmp for every entry, including after a match.
        let mut found = None;
        for token in &self.tokens {
            if memcmp::eq(digest, &token.digest) {
                found = Some(token);
            }
        }
        found
    }

    pub fn enabled(&self) -> bool {
        !self.tokens.is_empty()
    }

    pub fn configure_tokenless<'a>(
        &mut self,
        hosts: impl Iterator<Item = &'a str>,
    ) -> Result<(), String> {
        self.allowed_hosts = hosts
            .map(|host| {
                if !kyorux_config::valid_plugin_host(host) {
                    return Err(format!("kyorux_admin_allowed_hosts: invalid host '{host}'"));
                }
                Ok(host.to_owned())
            })
            .collect::<Result<_, _>>()?;
        Ok(())
    }

    /// Without tokens, keep web pages from using the browser of someone who can
    /// reach this listener. Tools such as curl, decK and controllers send
    /// neither `Origin` nor `Sec-Fetch-Site`, and reach exposed listeners by
    /// any service name. Only a loopback connection implies a known host name.
    fn check_tokenless(
        &self,
        req: &RequestHeader,
        scheme: &str,
        loopback: bool,
    ) -> Result<(), &'static str> {
        const HOST_ERROR: &str = "Host is not allowed";
        const ORIGIN_ERROR: &str = "Origin is not allowed";
        let host = single(&req.headers, "host").map_err(|_| HOST_ERROR)?;
        let host = host.map(|host| host.to_str().ok().and_then(authority));
        let (target_scheme, target_authority) = match raw_target_authority(req.raw_path()) {
            RawTargetAuthority::Absolute {
                scheme, authority, ..
            } => (
                Some(std::str::from_utf8(scheme).map_err(|_| HOST_ERROR)?),
                Some(std::str::from_utf8(authority).map_err(|_| HOST_ERROR)?),
            ),
            RawTargetAuthority::None => (
                req.uri.scheme_str(),
                req.uri.authority().map(Authority::as_str),
            ),
            RawTargetAuthority::AmbiguousAuthority => return Err(HOST_ERROR),
        };
        let target = target_authority
            .map(|target| authority(target).ok_or(HOST_ERROR))
            .transpose()?;
        let default_port = if scheme == "https" { 443 } else { 80 };
        if target_scheme.is_some_and(|s| !s.eq_ignore_ascii_case(scheme))
            || matches!((&host, &target), (Some(host), Some(target))
                if !host.as_ref().is_some_and(|host| same_authority(host, target, default_port)))
        {
            return Err(HOST_ERROR);
        }
        let host = host.unwrap_or(target);
        if (loopback || !self.allowed_hosts.is_empty())
            && !host
                .as_ref()
                .is_some_and(|host| allowed_host(host.host(), &self.allowed_hosts))
        {
            return Err(HOST_ERROR);
        }
        if matches!(req.method, Method::GET | Method::HEAD | Method::OPTIONS) {
            return Ok(());
        }
        let origin = single(&req.headers, "origin").map_err(|_| ORIGIN_ERROR)?;
        if let Some(origin) = origin {
            return origin
                .to_str()
                .ok()
                .and_then(|origin| origin.split_once("://"))
                .and_then(|(origin_scheme, value)| (origin_scheme == scheme).then_some(value))
                .and_then(authority)
                .filter(|origin| {
                    host.as_ref()
                        .is_some_and(|host| same_authority(host, origin, default_port))
                })
                .map(|_| ())
                .ok_or(ORIGIN_ERROR);
        }
        let fetch_site = single(&req.headers, "sec-fetch-site").map_err(|_| ORIGIN_ERROR)?;
        if fetch_site.is_some_and(|site| site != "same-origin") {
            return Err(ORIGIN_ERROR);
        }
        Ok(())
    }

    pub fn open_audit(
        &mut self,
        prefix: &Path,
        destination: &str,
        reads: bool,
    ) -> Result<(), String> {
        if self.enabled() && !matches!(destination, "" | "off") {
            self.audit = Some(audit::Log::open(prefix, destination, reads)?);
        }
        Ok(())
    }
}

fn authority(value: &str) -> Option<Authority> {
    let authority = value.parse::<Authority>().ok()?;
    (kyorux_config::valid_plugin_host(authority.host())
        && !value.contains('@')
        && (value.len() == authority.host().len() || authority.port_u16().is_some()))
    .then_some(authority)
}

fn allowed_host(host: &str, allowed: &[String]) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.trim_matches(['[', ']']).parse::<IpAddr>().is_ok()
        || allowed.iter().any(|name| name.eq_ignore_ascii_case(host))
}

fn same_authority(left: &Authority, right: &Authority, default_port: u16) -> bool {
    left.host().eq_ignore_ascii_case(right.host())
        && left.port_u16().unwrap_or(default_port) == right.port_u16().unwrap_or(default_port)
}

fn single<'a>(headers: &'a HeaderMap, name: &str) -> Result<Option<&'a HeaderValue>, &'static str> {
    let mut values = headers.get_all(name).iter();
    let first = values.next();
    if values.next().is_some() {
        return Err("ambiguous");
    }
    Ok(first)
}

fn extract(headers: &HeaderMap) -> Result<&[u8], &'static str> {
    if headers.contains_key("kong_admin_token") {
        return Err("ambiguous");
    }
    let admin = single(headers, ADMIN_TOKEN)?.map(HeaderValue::as_bytes);
    let bearer = single(headers, "authorization")?.and_then(|v| {
        let (scheme, value) = v.as_bytes().split_at_checked(7)?;
        let value = value.trim_ascii();
        (scheme.eq_ignore_ascii_case(b"bearer ")
            && !value.is_empty()
            && !value.iter().any(u8::is_ascii_whitespace))
        .then_some(value)
    });
    if admin.is_some() && bearer.is_some() {
        return Err("ambiguous");
    }
    admin.or(bearer).filter(|v| !v.is_empty()).ok_or("missing")
}

fn cors(response: &mut Response<Vec<u8>>, origin: HeaderValue, options: bool, preflight: bool) {
    let headers = response.headers_mut();
    headers.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    headers.insert(
        header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        HeaderValue::from_static("true"),
    );
    headers.insert(header::VARY, HeaderValue::from_static("Origin"));
    if options {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            HeaderValue::from_static(ALLOW_HEADERS),
        );
    }
    if preflight {
        headers.insert(
            header::ACCESS_CONTROL_ALLOW_METHODS,
            HeaderValue::from_static(ALLOW_METHODS),
        );
    }
}

impl Admin {
    pub(super) async fn authenticated(&self, session: &mut ServerSession) -> Response<Vec<u8>> {
        let auth = &self.1.auth;
        if !auth.enabled() {
            let scheme = if session
                .digest()
                .is_some_and(|digest| digest.ssl_digest.is_some())
            {
                "https"
            } else {
                "http"
            };
            let loopback = session
                .server_addr()
                .and_then(|address| address.as_inet())
                .is_none_or(|address| address.ip().to_canonical().is_loopback());
            if let Err(reason) = auth.check_tokenless(session.req_header(), scheme, loopback) {
                return message(StatusCode::FORBIDDEN, reason);
            }
            return self.dispatch(session, false).await;
        }
        let req = session.req_header();
        let method = req.method.clone();
        let headers = &req.headers;
        let origin = single(headers, "origin")
            .ok()
            .flatten()
            .filter(|o| {
                auth.origins
                    .iter()
                    .any(|allowed| o.as_bytes() == allowed.as_bytes())
            })
            .cloned();
        if method == Method::OPTIONS
            && !headers.contains_key(ADMIN_TOKEN)
            && !headers.contains_key(header::AUTHORIZATION)
            && headers.contains_key(header::ACCESS_CONTROL_REQUEST_METHOD)
            && let Some(origin) = origin.clone()
        {
            let mut response = empty(StatusCode::NO_CONTENT);
            cors(&mut response, origin, true, true);
            return response;
        }

        let route = audit::route(req.uri.path());
        let client_ip = session
            .client_addr()
            .and_then(|a| a.as_inet())
            .map_or_else(|| "-".into(), |a| a.ip().to_string());
        let result = extract(headers).and_then(|v| auth.lookup(&sha256(v)).ok_or("unknown token"));
        let token = result.ok();
        let read = matches!(method, Method::GET | Method::HEAD);
        let mut response = match result {
            Err(reason) => {
                tracing::warn!(
                    target: "kyorux::node_log::admin",
                    "[kyorux] Admin API authentication failed ({reason}) from {client_ip}: {method} {route}"
                );
                let mut response = message(StatusCode::UNAUTHORIZED, "Unauthorized");
                response.headers_mut().insert(
                    header::WWW_AUTHENTICATE,
                    HeaderValue::from_static("Bearer realm=\"kong-admin\""),
                );
                response
            }
            Ok(t) if t.role == "ro" && (!read || redact::denied(route)) => {
                tracing::warn!(
                    target: "kyorux::node_log::admin",
                    "[kyorux] Admin API authorization failed (role ro) from {client_ip}: {method} {route}"
                );
                message(StatusCode::FORBIDDEN, "Forbidden")
            }
            Ok(t) => self.dispatch(session, t.role == "ro").await,
        };
        let status = response.status();
        let denied = matches!(status, StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN);
        if let Some(origin) = origin {
            cors(
                &mut response,
                origin,
                method == Method::OPTIONS && !denied,
                false,
            );
        }
        if let Some(log) = &auth.audit
            && (!read || denied || log.reads)
        {
            log.write(audit::Record {
                token,
                actor: token.and_then(|t| t.actor(&session.req_header().headers)),
                method: &method,
                route,
                status,
                client_ip: &client_ip,
                node: &self.1.hostname,
            });
        }
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokenless_requests_check_authority_and_origins() {
        let mut auth = AdminAuth::default();
        let mut req = RequestHeader::build("GET", b"/services", None).unwrap();
        // Service names are arbitrary on an exposed listener, unless configured.
        for host in [
            "kong:8001",
            "kong_admin:8001",
            "gateway-admin.kong.svc:8001",
        ] {
            req.insert_header("Host", host).unwrap();
            assert!(auth.check_tokenless(&req, "http", false).is_ok(), "{host}");
            assert_eq!(
                auth.check_tokenless(&req, "http", true),
                Err("Host is not allowed")
            );
        }
        req.remove_header("Host");
        assert!(auth.check_tokenless(&req, "http", false).is_ok());
        assert!(auth.check_tokenless(&req, "http", true).is_err());
        for host in ["localhost:8001", "127.0.0.1:8001", "[::1]:8001"] {
            req.insert_header("Host", host).unwrap();
            assert!(auth.check_tokenless(&req, "http", true).is_ok(), "{host}");
        }

        assert!(auth.configure_tokenless(["*.test"].into_iter()).is_err());
        auth.configure_tokenless(["admin.test"].into_iter())
            .unwrap();
        req.insert_header("Host", "other.test:8444").unwrap();
        assert!(auth.check_tokenless(&req, "https", false).is_err());
        req.insert_header("Host", "admin.test:8444").unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_ok());
        req.append_header("Host", "localhost").unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_err());
        req.insert_header("Host", "admin.test:8444").unwrap();
        for target in [
            "https://localhost:8444/services",
            "http://admin.test:8444/services",
        ] {
            req.set_raw_path(target.as_bytes()).unwrap();
            assert_eq!(
                auth.check_tokenless(&req, "https", false),
                Err("Host is not allowed")
            );
        }
        req.set_raw_path(b"https://admin.test:8444/services")
            .unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_ok());

        // Browsers send Origin with every write. `curl -d` does not.
        req.set_uri("/services".parse().unwrap());
        req.set_method(Method::POST);
        req.insert_header("Content-Type", "application/x-www-form-urlencoded")
            .unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_ok());
        for origin in [
            "null",
            "http://admin.test:8444",
            "https://admin.test",
            "https://admin.test:8444/",
            "https://other.test:8444",
        ] {
            req.insert_header("Origin", origin).unwrap();
            for loopback in [true, false] {
                assert!(
                    auth.check_tokenless(&req, "https", loopback).is_err(),
                    "{origin}"
                );
            }
        }
        req.insert_header("Origin", "https://ADMIN.test:8444")
            .unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_ok());
        req.append_header("Origin", "https://admin.test:8444")
            .unwrap();
        assert!(auth.check_tokenless(&req, "https", true).is_err());
        req.remove_header("Origin");
        for (site, allowed) in [
            ("same-origin", true),
            ("same-site", false),
            ("cross-site", false),
        ] {
            req.insert_header("Sec-Fetch-Site", site).unwrap();
            assert_eq!(auth.check_tokenless(&req, "https", true).is_ok(), allowed);
        }
    }

    fn load<'a>(lines: &'a [&'a str], plain: Option<&str>) -> Result<AdminAuth, String> {
        AdminAuth::load(true, lines.iter().copied(), None, plain, std::iter::empty())
    }

    #[test]
    fn rejects_invalid_entries_without_echoing_input() {
        let hash = "a".repeat(64);
        for line in [
            "malformed-entry".to_owned(),
            "name:rw:bad".into(),
            format!("UPPER:ro:{hash}"),
            format!("-name:ro:{hash}"),
            format!("{}:ro:{hash}", "n".repeat(64)),
            format!("x:admin:{hash}"),
            format!("x:rw:{hash}:other"),
            format!("x:rw:{hash}:actor:actor"),
            format!("x:rw:{}", "z".repeat(64)),
        ] {
            let error = load(&[&line], None).err().unwrap();
            assert!(error.contains("kyorux_admin_auth_tokens"));
            assert!(!error.contains(&line) && !error.contains(&hash));
        }
        let short = "short-secret";
        assert!(!load(&[], Some(short)).err().unwrap().contains(short));
        assert!(load(&[], None).err().unwrap().contains("no tokens"));
        let entry = format!("x:ro:{hash}");
        assert!(
            load(&[&entry, &format!("x:rw:{}", "b".repeat(64))], None)
                .err()
                .unwrap()
                .contains("duplicate token name")
        );
        assert!(
            load(&[&entry, &format!("y:rw:{}", hash.to_uppercase())], None)
                .err()
                .unwrap()
                .contains("duplicate token hash")
        );
    }

    #[test]
    fn rotates_env_and_checks_all_sources() {
        let old = format!("env:ro:{}", "a".repeat(64));
        let current = "a replacement bootstrap token of sufficient length";
        let auth = load(&[&old], Some(current)).unwrap();
        assert_eq!(auth.tokens.len(), 1);
        assert!(auth.lookup(&[0xaa; 32]).is_none());
        let token = auth.lookup(&sha256(current.as_bytes())).unwrap();
        assert_eq!((&*token.name, token.role), ("env", "rw"));
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            file.path(),
            format!("# test\n\n test:ro:{}\n", "A".repeat(64)),
        )
        .unwrap();
        let err = AdminAuth::load(
            false,
            [old.as_str()].into_iter(),
            Some(file.path()),
            None,
            std::iter::empty(),
        )
        .err()
        .unwrap();
        assert!(err.contains("kyorux_admin_auth_tokens_file: duplicate token hash"));
    }

    #[test]
    fn unambiguous_credentials_only() {
        let mut h = HeaderMap::new();
        h.insert("authorization", HeaderValue::from_static("BEARER   abc\t"));
        assert_eq!(extract(&h), Ok(&b"abc"[..]));
        h.insert(ADMIN_TOKEN, HeaderValue::from_static("abc"));
        assert_eq!(extract(&h), Err("ambiguous"));
        h.insert("authorization", HeaderValue::from_static("Basic xyz"));
        assert_eq!(extract(&h), Ok(&b"abc"[..]));
        h.append("authorization", HeaderValue::from_static("Basic xyz"));
        assert_eq!(extract(&h), Err("ambiguous"));
        h.remove("authorization");
        h.append(ADMIN_TOKEN, HeaderValue::from_static("abc"));
        assert_eq!(extract(&h), Err("ambiguous"));
        h.remove(ADMIN_TOKEN);
        h.insert(
            "authorization",
            HeaderValue::from_static("Bearer two words"),
        );
        assert_eq!(extract(&h), Err("missing"));
    }

    #[test]
    fn actor_requires_one_trusted_valid_value() {
        let line = format!("ui:rw:{}", "0".repeat(64));
        let ui = Token::parse(&format!("{line}:actor")).unwrap();
        let normal = Token::parse(&line).unwrap();
        let mut h = HeaderMap::new();
        for bad in ["", "alice smith", "bad/actor", &"x".repeat(129)] {
            h.insert("x-kyorux-actor", bad.parse().unwrap());
            assert!(ui.actor(&h).is_none());
        }
        let good = "A_1-2+tag@example.test";
        h.insert("x-kyorux-actor", good.parse().unwrap());
        assert_eq!(ui.actor(&h), Some(good));
        assert!(normal.actor(&h).is_none());
        h.append("x-kyorux-actor", good.parse().unwrap());
        assert!(ui.actor(&h).is_none());
    }
}
