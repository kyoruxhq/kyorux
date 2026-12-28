use super::{
    Failure::{self, Forbidden, Invalid},
    OidcIdentity,
    schema::Config,
};
use crate::{acl::AuthenticatedGroups, auth};
use http::{HeaderValue, header};
use kyorux_pdk::{Consumer, Credential, HttpCtx, cookies};
use serde_json::Value;

fn first<'a>(claims: &'a Value, fields: &[String]) -> Option<&'a Value> {
    fields
        .iter()
        .map(|name| &claims[name])
        .find(|v| !v.is_null())
}

pub(super) fn scopes(claims: &Value, fields: &[String]) -> Vec<String> {
    match first(claims, fields) {
        Some(Value::String(s)) => s
            .split(' ')
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
            .collect(),
        Some(Value::Array(a)) => a
            .iter()
            .map(|v| v.as_str().map(str::to_owned))
            .collect::<Option<_>>()
            .unwrap_or_default(),
        _ => vec![],
    }
}

fn number(n: &serde_json::Number) -> String {
    crate::number_header(n.as_f64().unwrap())
        .to_str()
        .unwrap()
        .to_owned()
}

fn find(c: &Config, ctx: &HttpCtx, d: &Value) -> Option<Consumer> {
    let value = match first(d, &c.consumer_claim)? {
        Value::String(s) if !s.is_empty() => s.clone(),
        Value::Number(n) => number(n),
        _ => return None,
    };
    c.consumer_by
        .iter()
        .find_map(|field| {
            if field == "id" {
                ctx.entities().select("consumers", &value)
            } else {
                ctx.entities().select_by("consumers", field, &value)
            }
        })
        .map(|v| auth::to_consumer(&v))
}

fn safe(s: &str) -> bool {
    !s.bytes().any(|b| b.is_ascii_control())
}
fn header_value(v: &Value) -> Option<HeaderValue> {
    let s = match v {
        Value::Null => return None,
        Value::Number(n) => number(n),
        Value::String(s) => s.clone(),
        Value::Array(a) if !a.is_empty() && a.iter().all(Value::is_string) => a
            .iter()
            .map(|s| s.as_str().unwrap())
            .collect::<Vec<_>>()
            .join(", "),
        _ => v.to_string(),
    };
    safe(&s).then(|| HeaderValue::from_str(&s).ok()).flatten()
}

pub(super) fn apply(
    c: &Config,
    ctx: &mut HttpCtx,
    d: Value,
    method: &'static str,
) -> Result<(), Failure> {
    let scopes = scopes(&d, &c.scope_claims);
    apply_scopes(c, ctx, d, method, scopes)
}

pub(super) fn apply_scopes(
    c: &Config,
    ctx: &mut HttpCtx,
    d: Value,
    method: &'static str,
    scopes: Vec<String>,
) -> Result<(), Failure> {
    if !c.required_scopes.is_empty() {
        let mut have = c.required_scopes.iter().map(|s| scopes.contains(s));
        let allowed = if c.any {
            have.any(|s| s)
        } else {
            have.all(|s| s)
        };
        if !allowed {
            return Err(Forbidden);
        }
    }
    let consumer = find(c, ctx, &d);
    if consumer.is_none() && !c.consumer_claim.is_empty() && c.consumer_required {
        return Err(Invalid);
    }
    let sub = ["sub", "client_id", "azp"]
        .iter()
        .find_map(|f| d[*f].as_str().filter(|s| !s.is_empty()));
    let credential = Credential {
        id: format!("{}|{}", c.issuer, sub.unwrap_or_default()),
        consumer_id: consumer.as_ref().map(|c| c.id.clone()),
    };
    auth::set_consumer(ctx, consumer, Some((credential, sub.unwrap_or_default())));
    if sub.is_none() {
        ctx.upstream.clear_header("x-credential-identifier");
    }
    let groups = match c.groups_claim.as_ref().map(|f| &d[f]) {
        Some(Value::String(s)) => vec![s.clone()],
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_owned)
            .collect(),
        _ => vec![],
    };
    ctx.shared.insert(AuthenticatedGroups(groups));
    let mut headers = Vec::new();
    for (name, field) in &c.upstream_headers {
        if let Some(v) = header_value(&d[field]) {
            ctx.upstream.set_header(name.clone(), v);
            headers.push(name.clone());
        }
    }
    ctx.shared.insert(super::IdentityHeaders(headers));
    ctx.shared.insert(OidcIdentity {
        claims: d,
        scopes,
        method,
    });
    Ok(())
}

pub(super) fn clear(c: &Config, ctx: &mut HttpCtx) {
    let authenticated = ctx.client.consumer().is_some() || ctx.client.credential().is_some();
    ctx.upstream.clear_header_variants(&c.clear, false);
    ctx.upstream.clear_header_variants(
        &[auth::X_CONSUMER_GROUPS, auth::X_AUTHENTICATED_GROUPS],
        false,
    );
    ctx.upstream
        .clear_header_variants(&auth::CONSUMER_HEADERS, authenticated);
}

pub(super) fn skipped(ctx: &mut HttpCtx) {
    if (ctx.client.consumer().is_some() || ctx.client.credential().is_some())
        && let Some(groups) = ctx.shared.get::<AuthenticatedGroups>()
        && !groups.0.is_empty()
        && groups.0.iter().all(|s| safe(s))
    {
        ctx.upstream.set_header(
            auth::X_AUTHENTICATED_GROUPS,
            crate::escape_header_value(&groups.0.join(", ")),
        );
    }
}

pub(super) fn hide(
    c: &Config,
    ctx: &mut HttpCtx,
    bearer: bool,
    verified: bool,
    auth: Option<HeaderValue>,
) {
    if c.hide {
        if bearer {
            ctx.upstream.clear_header("authorization");
        }
        cookies::retain(&mut ctx.upstream.headers, |name| !plugin_cookie(name));
    } else if verified
        && c.clear.contains(&header::AUTHORIZATION)
        && let Some(value) = auth
    {
        ctx.upstream.set_header(header::AUTHORIZATION, value);
    }
}

fn plugin_cookie(name: &[u8]) -> bool {
    let name = name.to_ascii_lowercase();
    let Some(i) = name.windows(6).rposition(|w| w == b"_oidc_") else {
        return false;
    };
    let Some((hash, suffix)) = name[i + 6..].split_at_checked(8) else {
        return false;
    };
    let suffix = match suffix {
        [base @ .., b'2'..=b'9'] => base,
        _ => suffix,
    };
    hash.iter().all(u8::is_ascii_hexdigit) && matches!(suffix, b"" | b"_g" | b"_lid" | b"_login")
}
