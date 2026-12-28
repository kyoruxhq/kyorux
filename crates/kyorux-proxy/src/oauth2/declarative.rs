use std::sync::Arc;

use kyorux_pdk::HttpCtx;
use kyorux_plugins::auth::to_consumer;
use serde_json::Value;
use uuid::Uuid;

use crate::postgres::{AccessToken, AuthorizationCode, RefreshToken};

use super::unix_seconds;

fn row(ctx: &HttpCtx, entity: &str, field: &str, key: &str) -> Option<Arc<Value>> {
    ctx.entities().select_by(entity, field, key).filter(|row| {
        row["ttl"]
            .as_f64()
            .is_none_or(|ttl| ttl > unix_seconds().floor())
    })
}

fn id(value: &Value) -> Option<Uuid> {
    value.as_str()?.parse().ok()
}

fn text(value: &Value) -> Option<String> {
    value.as_str().map(str::to_owned)
}

pub(super) fn token(ctx: &HttpCtx, access: &str) -> Option<AccessToken> {
    let token = row(ctx, "oauth2_tokens", "access_token", access)?;
    let credential_id = token["credential"]["id"].as_str()?;
    let credential = ctx.entities().select("oauth2_credentials", credential_id)?;
    let consumer = ctx
        .entities()
        .select("consumers", credential["consumer"]["id"].as_str()?)?;
    let expires = token["expires_in"].as_f64()?;
    let created = token["created_at"].as_f64()?;
    Some(AccessToken {
        access: text(&token["access_token"])?,
        service: id(&token["service"]["id"]),
        credential: credential_id.parse().ok()?,
        client_id: text(&credential["client_id"])?,
        consumer: to_consumer(&consumer),
        user: text(&token["authenticated_userid"]),
        scope: text(&token["scope"]),
        expired: expires > 0.0 && unix_seconds() - created > expires,
    })
}

pub(super) fn refresh(ctx: &HttpCtx, refresh: &str) -> Option<RefreshToken> {
    let token = row(ctx, "oauth2_tokens", "refresh_token", refresh)?;
    Some(RefreshToken {
        id: id(&token["id"])?,
        access: text(&token["access_token"])?,
        refresh: text(&token["refresh_token"])?,
        credential: id(&token["credential"]["id"])?,
        service: id(&token["service"]["id"]),
        user: text(&token["authenticated_userid"]),
        scope: text(&token["scope"]),
    })
}

pub(super) fn code(ctx: &HttpCtx, code: &str) -> Option<AuthorizationCode> {
    let code = row(ctx, "oauth2_authorization_codes", "code", code)?;
    Some(AuthorizationCode {
        id: id(&code["id"])?,
        code: text(&code["code"])?,
        credential: id(&code["credential"]["id"])?,
        service: id(&code["service"]["id"]),
        plugin: id(&code["plugin"]["id"]),
        user: text(&code["authenticated_userid"]),
        scope: text(&code["scope"]),
        challenge: text(&code["challenge"]),
        challenge_method: text(&code["challenge_method"]),
    })
}
