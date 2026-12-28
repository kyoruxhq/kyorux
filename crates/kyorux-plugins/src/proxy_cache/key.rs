use std::fmt::Write as _;

use http::HeaderMap;
use kyorux_pdk::{HttpCtx, PdkError, PdkResult};
use openssl::sha::Sha256;

use crate::{
    acl::AuthenticatedGroups, auth::OAuth2Identity, oidc::OidcIdentity, request_transformer::query,
};

use super::schema::Config;

pub(super) fn digest(
    ctx: &HttpCtx,
    config: &Config,
    authorization: bool,
) -> PdkResult<Option<[u8; 32]>> {
    let Some(identity) = identity(ctx) else {
        return Ok(None);
    };
    let line = ctx.request_line.as_ref();
    let uri = line.split(|&byte| byte == b'?').next().unwrap_or_default();
    let mut hash = Sha256::new();
    hash.update(
        format!(
            "v2|{identity}|{authorization}|{}|{}|{}|",
            config.respect_authorization, config.cache_set_cookie, config.cache_control
        )
        .as_bytes(),
    );
    if let Some(route) = &ctx.route {
        if let Some(consumer) = ctx.client.consumer() {
            hash.update(consumer.id.as_bytes());
            hash.update(b":");
        }
        hash.update(route.route_id.as_bytes());
    } else {
        hash.update(b"default");
    }
    hash.update(b"|");
    hash.update(ctx.upstream.method.as_str().as_bytes());
    hash.update(b"|");
    if config.ignore_uri_case {
        hash.update(&uri.to_ascii_lowercase());
    } else {
        hash.update(uri);
    }
    hash.update(b"|");
    let raw_query = raw_query(ctx);
    hash.update(&params(raw_query, &config.vary_query_params)?);
    hash.update(b"|");
    hash.update(&headers(&ctx.upstream.headers, &config.vary_headers));
    Ok(Some(hash.finish()))
}

fn raw_query(ctx: &HttpCtx) -> &[u8] {
    let line = ctx.request_line.as_ref();
    if ctx.upstream.raw_query == ctx.request.raw_query
        && let Some(target) = line
            .split(|byte| byte.is_ascii_whitespace())
            .filter(|field| !field.is_empty())
            .nth(1)
    {
        return target
            .splitn(2, |&byte| byte == b'?')
            .nth(1)
            .unwrap_or_default();
    }
    ctx.upstream
        .raw_query
        .as_deref()
        .unwrap_or_default()
        .as_bytes()
}

/// The key of the stored response. The public digest joins its parts with
/// delimiters and has no Host, so encode every request dimension here as well.
pub(super) fn storage_digest(
    ctx: &HttpCtx,
    request_digest: &[u8; 32],
    config: &Config,
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(request_digest);
    let query = query::parse_with_limit(raw_query(ctx), usize::MAX);
    let mut fields: Vec<_> = query
        .into_iter()
        .filter(|(name, _)| {
            config.vary_query_params.is_empty()
                || config
                    .vary_query_params
                    .iter()
                    .any(|field| field.as_bytes() == name.as_slice())
        })
        .map(|(name, mut values)| {
            values.sort_unstable();
            (name, values)
        })
        .collect();
    fields.sort_unstable();
    let headers: Vec<_> = config
        .vary_headers
        .iter()
        .map(|name| {
            let values: Vec<_> = ctx
                .upstream
                .headers
                .get_all(name.as_str())
                .iter()
                .map(|value| value.as_bytes())
                .collect();
            (name, values)
        })
        .collect();
    let authority = ctx
        .request
        .headers
        .get(http::header::HOST)
        .map(|v| v.as_bytes());
    let host = ctx.upstream.host.as_ref().map(|v| v.as_bytes());
    let path = if config.ignore_uri_case {
        ctx.request.path.to_ascii_lowercase()
    } else {
        ctx.request.path.clone()
    };
    let client_ip = config
        .vary_headers
        .iter()
        .any(|name| name.eq_ignore_ascii_case("x-real-ip"))
        .then_some(ctx.request.client_ip);
    let dimensions = serde_json::to_vec(&(
        &ctx.request.host,
        client_ip,
        authority,
        host,
        &ctx.request.scheme,
        ctx.upstream.method.as_str(),
        path,
        &ctx.upstream.path,
        fields,
        &config.vary_query_params,
        headers,
    ))
    .expect("cache dimensions are serializable");
    hash.update(&dimensions);
    hash.finish()
}

pub(super) fn has_authorization(ctx: &HttpCtx) -> bool {
    [
        http::header::AUTHORIZATION,
        http::header::PROXY_AUTHORIZATION,
    ]
    .iter()
    .any(|name| ctx.request.headers.contains_key(name) || ctx.upstream.headers.contains_key(name))
}

// cache_key.lua v2 hashes a JSON array, including null slots. Only
// authenticated state contributes to the identity, never upstream headers.
fn identity(ctx: &HttpCtx) -> Option<String> {
    let consumer = ctx.client.consumer().map(|value| value.id.as_str());
    let credential = ctx.client.credential().map(|value| value.id.as_str());
    let oauth = ctx.shared.get::<OAuth2Identity>();
    let oidc = ctx.shared.get::<OidcIdentity>();
    let groups = ctx
        .shared
        .get::<AuthenticatedGroups>()
        .map(|groups| &groups.0);
    if consumer.is_none() && credential.is_none() {
        return (groups.is_none_or(Vec::is_empty) && oauth.is_none() && oidc.is_none())
            .then(|| "anonymous".into());
    }
    if consumer == Some("") || credential == Some("") {
        return None;
    }
    let mut issuer = None;
    let mut subject = None;
    let mut kind = None;
    if let Some(identity) = oidc {
        let (name, value) = ["sub", "client_id", "azp"].into_iter().find_map(|name| {
            identity.claims[name]
                .as_str()
                .filter(|v| !v.is_empty())
                .map(|value| (name, value))
        })?;
        issuer = credential?.strip_suffix(value)?.strip_suffix('|');
        subject = Some(value);
        kind = Some(name);
    }
    // Lua CJSON represents an empty Lua table as an object.
    let list = |items: &Vec<String>| {
        if items.is_empty() {
            serde_json::json!({})
        } else {
            serde_json::json!(items)
        }
    };
    let parts = (
        consumer,
        credential,
        ctx.shared
            .get::<crate::auth::CredentialUsername>()
            .map(|u| &u.0),
        issuer,
        subject,
        kind,
        oauth.and_then(|id| id.user.as_deref()),
        oauth.and_then(|id| id.scope.as_deref()),
        groups.map(list),
        oidc.map(|id| list(&id.scopes)),
    );
    // Lua CJSON escapes forward slashes too.
    let mut encoded = serde_json::to_string(&parts).ok()?.replace('/', "\\/");
    if ctx.client.is_authenticated() && credential.is_none() {
        // External authentication has no credential ID, but must have a
        // different cache identity from an anonymous consumer with that ID.
        encoded.insert_str(0, "external|");
    }
    Some(hex(&openssl::sha::sha256(encoded.as_bytes())))
}

pub(super) fn hex(digest: &[u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        write!(out, "{byte:02x}").expect("writing to a String");
    }
    out
}

pub(super) fn params(raw: &[u8], vary: &[String]) -> PdkResult<Vec<u8>> {
    let query = query::parse(raw);
    let mut fields: Vec<&[u8]> = if vary.is_empty() {
        let mut keys: Vec<_> = query.keys().map(Vec::as_slice).collect();
        keys.sort_unstable();
        keys
    } else {
        vary.iter().map(|field| field.as_bytes()).collect()
    };
    fields.retain(|&field| query.contains_key(field));

    let mut out = Vec::new();
    for field in fields {
        let values = &query[field];
        if values.as_slice() == [None] {
            append(&mut out, field, None);
        } else {
            let values = values
                .iter()
                .map(|value| {
                    value.as_deref().ok_or_else(|| {
                        PdkError::Internal(
                            "proxy-cache cannot sort repeated bare query arguments".into(),
                        )
                    })
                })
                .collect::<PdkResult<Vec<_>>>()?;
            append(&mut out, field, Some(values));
        }
    }
    Ok(out)
}

pub(super) fn headers(headers: &HeaderMap, vary: &[String]) -> Vec<u8> {
    let mut out = Vec::new();
    for field in vary {
        let mut values: Vec<_> = headers
            .get_all(field.as_str())
            .iter()
            .map(|v| v.as_bytes())
            .collect();
        if values.is_empty() && field.contains('_') {
            let alias = field.replace('_', "-");
            values.extend(headers.get_all(alias.as_str()).iter().map(|v| v.as_bytes()));
        }
        if !values.is_empty() {
            append(&mut out, field.as_bytes(), Some(values));
        }
    }
    out
}

fn append(out: &mut Vec<u8>, key: &[u8], values: Option<Vec<&[u8]>>) {
    if !out.is_empty() {
        out.push(b':');
    }
    out.extend_from_slice(key);
    if let Some(mut values) = values {
        out.push(b'=');
        values.sort_unstable();
        for (i, value) in values.into_iter().enumerate() {
            if i != 0 {
                out.push(b',');
            }
            out.extend_from_slice(value);
        }
    }
}
