use std::time::{Duration, Instant};

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use bytes::Bytes;
use http::{HeaderValue, Request, Uri, header};
use kyorux_pdk::{
    ConfigError,
    client::{ClientConfig, HttpClient, HttpProxy},
};
use openssl::{
    hash::MessageDigest,
    pkey::{PKey, Private},
    sign::Signer,
};
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::aws_lambda::{
    credentials::{Chain, Credentials},
    signing,
};

use super::schema::{Llm, Model, Provider};

pub(super) enum Identity {
    None,
    Unavailable,
    Aws { chain: Box<Chain>, region: String },
    Google(Box<Google>),
}

impl Identity {
    pub(super) fn build(config: &Llm, timeout: u64) -> Result<Self, Vec<ConfigError>> {
        let auth = &config.auth;
        match config.model.provider {
            Provider::Bedrock => {
                let Some(region) = config.model.options["bedrock"]["aws_region"]
                    .as_str()
                    .map(str::to_owned)
                    .or_else(|| std::env::var("AWS_REGION").ok())
                    .or_else(|| std::env::var("AWS_DEFAULT_REGION").ok())
                else {
                    return Ok(Self::Unavailable);
                };
                let configured = auth
                    .aws_access_key_id
                    .as_ref()
                    .map(String::to_owned)
                    .or_else(|| std::env::var("AWS_ACCESS_KEY_ID").ok())
                    .zip(
                        auth.aws_secret_access_key
                            .as_ref()
                            .map(String::to_owned)
                            .or_else(|| std::env::var("AWS_SECRET_ACCESS_KEY").ok()),
                    )
                    .map(|(key, secret)| {
                        Credentials::new(
                            key,
                            secret,
                            if auth.aws_access_key_id.is_none()
                                && auth.aws_secret_access_key.is_none()
                            {
                                std::env::var("AWS_SESSION_TOKEN").ok()
                            } else {
                                None
                            },
                        )
                    });
                let timeout = Duration::from_millis(timeout);
                let chain = Chain::new(
                    configured,
                    None,
                    None,
                    false,
                    ClientConfig {
                        timeout,
                        connect_timeout: timeout,
                        ..Default::default()
                    },
                )
                .map_err(|_| {
                    vec![ConfigError::new(
                        "config.auth",
                        "cannot initialize AWS authentication",
                    )]
                })?;
                Ok(Self::Aws {
                    chain: Box::new(chain),
                    region,
                })
            }
            Provider::Gemini if auth.gcp_use_service_account => {
                let google = auth
                    .gcp_service_account_json
                    .as_ref()
                    .map(String::to_owned)
                    .or_else(|| std::env::var("GCP_SERVICE_ACCOUNT").ok())
                    .as_deref()
                    .and_then(Google::new);
                let Some(mut google) = google else {
                    return Ok(Self::Unavailable);
                };
                google.client = Some(super::schema::client(60_000, true)?);
                Ok(Self::Google(Box::new(google)))
            }
            _ => Ok(Self::None),
        }
    }

    pub(super) fn available(&self) -> bool {
        !matches!(self, Self::Unavailable)
    }

    pub(super) fn region<'a>(&'a self, model: &'a Model) -> Option<&'a str> {
        model.options["bedrock"]["aws_region"]
            .as_str()
            .or(match self {
                Self::Aws { region, .. } => Some(region),
                _ => None,
            })
    }

    pub(super) async fn apply(
        &self,
        request: &mut Request<Bytes>,
        model: &Model,
        proxy: Option<&HttpProxy>,
    ) -> Option<()> {
        match self {
            Self::None => {}
            Self::Unavailable => return None,
            Self::Aws { chain, .. } => {
                let region = self.region(model)?;
                let credentials = chain.get(region, proxy).await?;
                let mut signed = Request::builder()
                    .method(request.method())
                    .uri(request.uri())
                    .body(request.body().clone())
                    .ok()?;
                signing::sign(
                    &mut signed,
                    &credentials,
                    region,
                    "bedrock",
                    time::OffsetDateTime::now_utc(),
                )?;
                request.headers_mut().extend(signed.into_parts().0.headers);
            }
            Self::Google(google) => {
                let token = google.token(proxy).await?;
                request.headers_mut().insert(header::AUTHORIZATION, token);
            }
        }
        Some(())
    }
}

pub(super) struct Google {
    email: String,
    key: PKey<Private>,
    endpoint: Uri,
    client: Option<HttpClient>,
    cached: Mutex<Option<(Instant, HeaderValue)>>,
}

impl Google {
    fn new(raw: &str) -> Option<Self> {
        let account: Value = serde_json::from_str(raw).ok()?;
        let key = PKey::private_key_from_pem(account["private_key"].as_str()?.as_bytes()).ok()?;
        let endpoint: Uri = account["token_uri"]
            .as_str()
            .unwrap_or("https://oauth2.googleapis.com/token")
            .parse()
            .ok()?;
        if endpoint.scheme_str() != Some("https") || endpoint.host().is_none() {
            return None;
        }
        Some(Self {
            email: account["client_email"].as_str()?.to_owned(),
            key,
            endpoint,
            client: None,
            cached: Mutex::default(),
        })
    }

    async fn token(&self, proxy: Option<&HttpProxy>) -> Option<HeaderValue> {
        let mut cached = self.cached.lock().await;
        if let Some((expires, value)) = cached.as_ref()
            && *expires > Instant::now()
        {
            return Some(value.clone());
        }
        let now = time::OffsetDateTime::now_utc().unix_timestamp();
        let claims = json!({
            "iss": self.email, "aud": self.endpoint.to_string(), "iat": now, "exp": now + 3600,
            "scope": "https://www.googleapis.com/auth/cloud-platform",
        });
        let mut jwt = format!(
            "{}.{}",
            BASE64.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            BASE64.encode(claims.to_string())
        );
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key).ok()?;
        let signature = signer.sign_oneshot_to_vec(jwt.as_bytes()).ok()?;
        jwt.push('.');
        jwt.push_str(&BASE64.encode(signature));
        let body = format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Ajwt-bearer&assertion={jwt}"
        );
        let request = Request::post(self.endpoint.clone())
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .body(Bytes::from(body))
            .ok()?;
        let response = self
            .client
            .as_ref()?
            .request_with_proxy(request, proxy)
            .await
            .ok()?;
        if !response.status().is_success() {
            return None;
        }
        let response: Value = serde_json::from_slice(response.body()).ok()?;
        let token = signing::sensitive(&format!("Bearer {}", response["access_token"].as_str()?))?;
        let expiry = response["expires_in"]
            .as_u64()
            .unwrap_or(3600)
            .min(3600)
            .saturating_sub(30);
        *cached = Some((Instant::now() + Duration::from_secs(expiry), token.clone()));
        Some(token)
    }
}
