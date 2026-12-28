use base64::Engine;
use base64::alphabet::STANDARD;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use http::{HeaderName, HeaderValue, StatusCode};
use kyorux_pdk::{
    Consumer, Credential, Flow, HttpCtx, LocalResponse, PdkError, PdkResult, UpstreamRequest,
};
use openssl::{hash::MessageDigest, pkey::PKey, sign::Signer};
use serde_json::Value;

use crate::escape_header_value;

const X_CONSUMER_ID: HeaderName = HeaderName::from_static("x-consumer-id");
const X_CONSUMER_CUSTOM_ID: HeaderName = HeaderName::from_static("x-consumer-custom-id");
const X_CONSUMER_USERNAME: HeaderName = HeaderName::from_static("x-consumer-username");
const X_CREDENTIAL_IDENTIFIER: HeaderName = HeaderName::from_static("x-credential-identifier");
const X_ANONYMOUS_CONSUMER: HeaderName = HeaderName::from_static("x-anonymous-consumer");
pub(crate) const X_CONSUMER_GROUPS: HeaderName = HeaderName::from_static("x-consumer-groups");
pub(crate) const X_AUTHENTICATED_GROUPS: HeaderName =
    HeaderName::from_static("x-authenticated-groups");
pub(crate) const CONSUMER_HEADERS: [HeaderName; 5] = [
    X_CONSUMER_ID,
    X_CONSUMER_CUSTOM_ID,
    X_CONSUMER_USERNAME,
    X_CREDENTIAL_IDENTIFIER,
    X_ANONYMOUS_CONSUMER,
];

#[derive(Clone)]
pub(crate) struct CredentialUsername(pub String);

#[derive(Clone)]
pub struct OAuth2Identity {
    pub user: Option<String>,
    pub scope: Option<String>,
}

pub fn to_consumer(v: &Value) -> Consumer {
    let field = |name: &str| v[name].as_str().map(str::to_owned);
    Consumer {
        id: field("id").unwrap_or_default(),
        username: field("username"),
        custom_id: field("custom_id"),
    }
}

/// `set_consumer`: the identifier header uses the plugin's public credential field.
pub fn set_consumer(
    ctx: &mut HttpCtx,
    consumer: Option<Consumer>,
    credential: Option<(Credential, &str)>,
) {
    let anonymous = credential.is_none();
    set_consumer_identity(ctx, consumer, credential, anonymous);
}

/// Clear incoming identity headers, including underscore/hyphen aliases.
pub fn clear_identity_headers(ctx: &mut HttpCtx) {
    ctx.upstream.clear_header_variants(&CONSUMER_HEADERS, false);
    ctx.upstream.clear_header_variants(
        &[
            X_CONSUMER_GROUPS,
            X_AUTHENTICATED_GROUPS,
            HeaderName::from_static("x-authenticated-scope"),
            HeaderName::from_static("x-authenticated-userid"),
        ],
        false,
    );
}

/// Authenticate a consumer verified by an external service. No gateway credential is involved.
pub fn set_external_consumer(ctx: &mut HttpCtx, consumer: Consumer) {
    clear_identity_headers(ctx);
    ctx.shared.remove::<crate::acl::AuthenticatedGroups>();
    ctx.shared.remove::<OAuth2Identity>();
    ctx.shared.remove::<crate::oidc::OidcIdentity>();
    if let Some(headers) = ctx.shared.remove::<crate::oidc::IdentityHeaders>() {
        ctx.upstream.clear_header_variants(&headers.0, false);
    }
    ctx.shared.remove::<crate::jwt::AuthenticatedJwtToken>();
    crate::session::clear_restored_identity(ctx);
    set_consumer_identity(ctx, Some(consumer.clone()), None, false);
    ctx.client.authenticate_external(consumer);
}

fn set_consumer_identity(
    ctx: &mut HttpCtx,
    consumer: Option<Consumer>,
    credential: Option<(Credential, &str)>,
    anonymous: bool,
) {
    ctx.shared.remove::<CredentialUsername>();
    let up = &mut ctx.upstream;
    up.clear_header_variants(&CONSUMER_HEADERS, false);
    let set = |up: &mut UpstreamRequest, name: HeaderName, value: Option<&str>| {
        if let Some(value) = value {
            up.set_header(name, escape_header_value(value));
        }
    };
    set(up, X_CONSUMER_ID, consumer.as_ref().map(|c| c.id.as_str()));
    set(
        up,
        X_CONSUMER_CUSTOM_ID,
        consumer.as_ref().and_then(|c| c.custom_id.as_deref()),
    );
    set(
        up,
        X_CONSUMER_USERNAME,
        consumer.as_ref().and_then(|c| c.username.as_deref()),
    );
    set(
        up,
        X_CREDENTIAL_IDENTIFIER,
        credential.as_ref().map(|(_, identifier)| *identifier),
    );
    if anonymous {
        up.set_header(X_ANONYMOUS_CONSUMER, HeaderValue::from_static("true"));
    }
    ctx.client
        .authenticate(consumer, credential.map(|(credential, _)| credential));
}

pub fn set_anonymous(ctx: &mut HttpCtx, anonymous: &str) -> Flow {
    // `kong.client.load_consumer(anonymous, true)`: by id, then username.
    let found = ctx
        .entities()
        .select("consumers", anonymous)
        .or_else(|| ctx.entities().select_by("consumers", "username", anonymous));
    match found {
        Some(c) => {
            set_consumer(ctx, Some(to_consumer(&c)), None);
            Flow::Continue
        }
        None => Flow::Exit(LocalResponse::error(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(&format!(
                "anonymous consumer {anonymous} is configured but doesn't exist"
            )),
        )),
    }
}

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

pub fn decode_base64(input: &[u8]) -> Option<Vec<u8>> {
    // ngx.decode_base64 reads up to the first padding byte.
    BASE64.decode(input.split(|&b| b == b'=').next()?).ok()
}

pub(super) fn hmac(digest: MessageDigest, secret: &[u8], data: &[u8]) -> PdkResult<Vec<u8>> {
    let failed = |_| PdkError::Internal("HMAC calculation failed".into());
    let key = PKey::hmac(secret).map_err(failed)?;
    let mut signer = Signer::new(digest, &key).map_err(failed)?;
    signer.sign_oneshot_to_vec(data).map_err(failed)
}
