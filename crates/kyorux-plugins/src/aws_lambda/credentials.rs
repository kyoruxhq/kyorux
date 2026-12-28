use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use bytes::Bytes;
use http::{HeaderValue, Method, Request, StatusCode, Uri, header};
use kyorux_pdk::client::{ClientConfig, HttpClient, HttpProxy};
use serde_json::Value;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::{sync::Notify, time::Instant};

use crate::serverless;

use super::signing::{self, sensitive};

const EXPIRY_WINDOW: time::Duration = time::Duration::seconds(15);
const FAILURE_TTL: Duration = Duration::from_secs(5);
const METADATA_TIMEOUT: Duration = Duration::from_secs(5);
const METADATA_LIMIT: usize = 64 * 1024;
const IAM_PATH: &str = "/latest/meta-data/iam/security-credentials/";

pub(crate) struct Credentials {
    pub key: String,
    pub secret: String,
    pub token: Option<String>,
    expires: Option<OffsetDateTime>,
}

impl Credentials {
    pub fn new(key: String, secret: String, token: Option<String>) -> Self {
        Self {
            key,
            secret,
            token,
            expires: None,
        }
    }

    fn temporary(key: &str, secret: &str, token: &str, expires: &str) -> Option<Self> {
        if key.is_empty() || secret.is_empty() || token.is_empty() {
            return None;
        }
        let expires = OffsetDateTime::parse(expires, &Rfc3339).ok()?;
        (expires > OffsetDateTime::now_utc()).then(|| Self {
            key: key.to_owned(),
            secret: secret.to_owned(),
            token: Some(token.to_owned()),
            expires: Some(expires),
        })
    }

    fn reusable(&self) -> bool {
        self.expires
            .is_none_or(|t| t > OffsetDateTime::now_utc() + EXPIRY_WINDOW)
    }

    fn valid(&self) -> bool {
        self.expires.is_none_or(|t| t > OffsetDateTime::now_utc())
    }

    fn from_metadata(body: &Bytes) -> Option<Self> {
        let value: Value = serde_json::from_slice(body).ok()?;
        Self::temporary(
            value["AccessKeyId"].as_str()?,
            value["SecretAccessKey"].as_str()?,
            value["Token"].as_str()?,
            value["Expiration"].as_str()?,
        )
    }

    fn from_sts(body: &[u8], action: &str) -> Option<Self> {
        let doc = roxmltree::Document::parse(std::str::from_utf8(body).ok()?).ok()?;
        let root = doc.root_element();
        let response = format!("{action}Response");
        let result = format!("{action}Result");
        if !root.has_tag_name(response.as_str()) {
            return None;
        }
        let find = |name| root.children().find(|node| node.has_tag_name(name));
        let credentials = find(result.as_str())?
            .children()
            .find(|node| node.has_tag_name("Credentials"))?;
        let field = |name| {
            credentials
                .children()
                .find(|node| node.has_tag_name(name))?
                .text()
        };
        Self::temporary(
            field("AccessKeyId")?,
            field("SecretAccessKey")?,
            field("SessionToken")?,
            field("Expiration")?,
        )
    }
}

pub(crate) struct Role {
    pub arn: String,
    pub session_name: String,
}

struct WebIdentity {
    role: Role,
    token_file: PathBuf,
}

#[derive(Default)]
struct Cache {
    source: Option<Arc<Credentials>>,
    assumed: Option<Arc<Credentials>>,
    refreshing: bool,
    retry_at: Option<Instant>,
}

pub(crate) struct Chain {
    configured: Option<Arc<Credentials>>,
    role: Option<Role>,
    sts_endpoint: Option<Uri>,
    sts_client: HttpClient,
    metadata: HttpClient,
    require_imdsv2: bool,
    cache: Mutex<Cache>,
    changed: Notify,
}

struct Refresh<'a>(&'a Chain);

impl Drop for Refresh<'_> {
    fn drop(&mut self) {
        self.0.cache.lock().unwrap().refreshing = false;
        self.0.changed.notify_waiters();
    }
}

impl Chain {
    pub fn new(
        configured: Option<Credentials>,
        role: Option<Role>,
        sts_endpoint: Option<Uri>,
        require_imdsv2: bool,
        sts_config: ClientConfig,
    ) -> Result<Self, kyorux_pdk::client::ClientError> {
        Ok(Self {
            configured: configured.map(Arc::new),
            role,
            sts_endpoint,
            sts_client: HttpClient::new_with_dns(ClientConfig {
                verify: true,
                max_response_bytes: METADATA_LIMIT,
                ..sts_config
            })?,
            metadata: serverless::client(METADATA_TIMEOUT, Duration::ZERO, true, METADATA_LIMIT)?,
            require_imdsv2,
            cache: Mutex::default(),
            changed: Notify::new(),
        })
    }

    pub async fn get(&self, region: &str, proxy: Option<&HttpProxy>) -> Option<Arc<Credentials>> {
        if self.role.is_none() && self.configured.is_some() {
            return self.configured.clone();
        }
        let (refresh, cached_source) = loop {
            let changed = self.changed.notified();
            {
                let mut cache = self.cache.lock().unwrap();
                let current = if self.role.is_some() {
                    &cache.assumed
                } else {
                    &cache.source
                };
                let fallback = current.as_ref().filter(|creds| creds.valid()).cloned();
                if current.as_ref().is_some_and(|creds| creds.reusable())
                    || cache
                        .retry_at
                        .is_some_and(|retry_at| Instant::now() < retry_at)
                {
                    return fallback;
                }
                if !cache.refreshing {
                    cache.refreshing = true;
                    break (Refresh(self), cache.source.clone());
                }
                if fallback.is_some() {
                    return fallback;
                }
            }
            changed.await;
        };
        let sts = Sts {
            proxy,
            client: &self.sts_client,
            region,
            endpoint: self.sts_endpoint.as_ref(),
        };
        let source = if let Some(creds) = self.configured.as_ref().or(cached_source.as_ref())
            && creds.reusable()
        {
            Some(creds.clone())
        } else {
            self.source(&sts).await.map(Arc::new)
        };
        let assumed = if let (Some(role), Some(source)) = (&self.role, &source) {
            sts.request(role, StsAction::Assume(source))
                .await
                .map(Arc::new)
        } else {
            None
        };
        let success = if self.role.is_some() {
            assumed.is_some()
        } else {
            source.is_some()
        };
        let result = {
            let mut cache = self.cache.lock().unwrap();
            if source.is_some() {
                cache.source = source;
            }
            if assumed.is_some() {
                cache.assumed = assumed;
            }
            cache.retry_at = (!success).then(|| Instant::now() + FAILURE_TTL);
            let current = if self.role.is_some() {
                &cache.assumed
            } else {
                &cache.source
            };
            current.as_ref().filter(|creds| creds.valid()).cloned()
        };
        drop(refresh);
        result
    }

    async fn source(&self, sts: &Sts<'_>) -> Option<Credentials> {
        let web = env("AWS_ROLE_ARN")
            .zip(env("AWS_WEB_IDENTITY_TOKEN_FILE"))
            .map(|(arn, token_file)| WebIdentity {
                role: Role {
                    arn,
                    session_name: env("AWS_ROLE_SESSION_NAME")
                        .unwrap_or_else(|| "session@lua-resty-aws".into()),
                },
                token_file: token_file.into(),
            });
        if sts.proxy.is_some()
            && let Some(web) = web.as_ref()
        {
            return sts.web_identity(web).await;
        }
        for prefix in ["AWS", "AMAZON"] {
            if let Some(creds) = env_credentials(prefix) {
                return Some(creds);
            }
        }
        if let Some(creds) = shared_credentials().await {
            return Some(creds);
        }
        if let Some(credentials) = self.ecs().await {
            return Some(credentials);
        }
        if let Some(web) = web.as_ref()
            && let Some(credentials) = sts.web_identity(web).await
        {
            return Some(credentials);
        }
        if env("AWS_EC2_METADATA_DISABLED").is_some_and(|s| s != "false") {
            return None;
        }
        self.imds().await
    }

    async fn metadata(
        &self,
        target: Uri,
        method: Method,
        header: Option<(&'static str, HeaderValue)>,
    ) -> Option<Bytes> {
        let mut req = Request::builder().method(method).uri(target);
        if let Some((name, value)) = header {
            req = req.header(name, value);
        }
        let response = self
            .metadata
            .request(req.body(Bytes::new()).ok()?)
            .await
            .ok()?;
        (response.status() == StatusCode::OK).then(|| response.into_body())
    }

    async fn ecs(&self) -> Option<Credentials> {
        let target: Uri = if let Some(relative) = env("AWS_CONTAINER_CREDENTIALS_RELATIVE_URI") {
            if !relative.starts_with('/') {
                return None;
            }
            format!("http://169.254.170.2{relative}").parse().ok()?
        } else {
            let target: Uri = env("AWS_CONTAINER_CREDENTIALS_FULL_URI")?.parse().ok()?;
            match (target.scheme_str(), target.host()) {
                (Some("https"), Some(_))
                | (Some("http"), Some("127.0.0.1" | "localhost" | "169.254.170.23")) => target,
                _ => return None,
            }
        };
        let token = if let Some(file) = env("AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE") {
            Some(read_secret_file(file.into()).await?)
        } else {
            env("AWS_CONTAINER_AUTHORIZATION_TOKEN")
        };
        let header = match token {
            Some(token) => Some(("authorization", sensitive(&token)?)),
            None => None,
        };
        Credentials::from_metadata(&self.metadata(target, Method::GET, header).await?)
    }

    async fn imds(&self) -> Option<Credentials> {
        let endpoint = env("AWS_EC2_METADATA_SERVICE_ENDPOINT")
            .unwrap_or_else(|| "http://169.254.169.254".into());
        let target: Uri = endpoint.parse().ok()?;
        if target.path() != "/" || target.query().is_some() {
            return None;
        }
        let endpoint = endpoint.trim_end_matches('/');
        let token = self
            .metadata(
                format!("{endpoint}/latest/api/token").parse().ok()?,
                Method::PUT,
                Some((
                    "x-aws-ec2-metadata-token-ttl-seconds",
                    HeaderValue::from_static("300"),
                )),
            )
            .await;
        let token = match token {
            Some(token) if !token.is_empty() => Some((
                "x-aws-ec2-metadata-token",
                sensitive(std::str::from_utf8(&token).ok()?)?,
            )),
            _ if self.require_imdsv2 => return None,
            _ => None,
        };
        let role = self
            .metadata(
                format!("{endpoint}{IAM_PATH}").parse().ok()?,
                Method::GET,
                token.clone(),
            )
            .await?;
        let role = std::str::from_utf8(&role).ok()?.trim();
        if role.is_empty() || role.lines().count() != 1 {
            return None;
        }
        let role = serverless::uri_encode(role.as_bytes());
        let body = self
            .metadata(
                format!("{endpoint}{IAM_PATH}{role}").parse().ok()?,
                Method::GET,
                token,
            )
            .await?;
        Credentials::from_metadata(&body)
    }
}

struct Sts<'a> {
    proxy: Option<&'a HttpProxy>,
    client: &'a HttpClient,
    region: &'a str,
    endpoint: Option<&'a Uri>,
}

enum StsAction<'a> {
    Assume(&'a Credentials),
    WebIdentity(&'a str),
}

impl Sts<'_> {
    async fn web_identity(&self, web: &WebIdentity) -> Option<Credentials> {
        let token = read_secret_file(web.token_file.clone()).await?;
        self.request(&web.role, StsAction::WebIdentity(&token))
            .await
    }

    async fn request(&self, role: &Role, action: StsAction<'_>) -> Option<Credentials> {
        let (endpoint, signing_region) = self.endpoint()?;
        let action_name = match action {
            StsAction::Assume(_) => "AssumeRole",
            StsAction::WebIdentity(_) => "AssumeRoleWithWebIdentity",
        };
        let args = [
            ("Action", action_name),
            ("RoleArn", role.arn.as_str()),
            ("RoleSessionName", role.session_name.as_str()),
            ("Version", "2011-06-15"),
        ];
        let form = {
            let mut form = form_urlencoded::Serializer::new(String::new());
            form.extend_pairs(args);
            if let StsAction::WebIdentity(token) = action {
                form.append_pair("WebIdentityToken", token);
            }
            form.finish()
        };
        let mut req = Request::post(endpoint)
            .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
            .header(header::CONTENT_LENGTH, form.len())
            .body(Bytes::from(form))
            .ok()?;
        if let StsAction::Assume(credentials) = action {
            signing::sign(
                &mut req,
                credentials,
                signing_region,
                "sts",
                OffsetDateTime::now_utc(),
            )?;
        }
        let response = self.client.request_with_proxy(req, self.proxy).await.ok()?;
        if response.status() != StatusCode::OK || response.body().len() > METADATA_LIMIT {
            return None;
        }
        Credentials::from_sts(response.body(), action_name)
    }

    fn endpoint(&self) -> Option<(Uri, &str)> {
        if let Some(endpoint) = self.endpoint {
            return Some((endpoint.clone(), self.region));
        }
        if env("AWS_STS_REGIONAL_ENDPOINTS").as_deref() == Some("legacy")
            && !(self.region.starts_with("cn-") || self.region.starts_with("us-gov-"))
        {
            return Some((Uri::from_static("https://sts.amazonaws.com/"), "us-east-1"));
        }
        let suffix = if self.region.starts_with("cn-") {
            "amazonaws.com.cn"
        } else {
            "amazonaws.com"
        };
        Some((
            format!("https://sts.{}.{suffix}/", self.region)
                .parse()
                .ok()?,
            self.region,
        ))
    }
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|s| !s.is_empty())
}

fn env_credentials(prefix: &str) -> Option<Credentials> {
    Some(Credentials::new(
        env(&format!("{prefix}_ACCESS_KEY_ID"))?,
        env(&format!("{prefix}_SECRET_ACCESS_KEY"))?,
        env(&format!("{prefix}_SESSION_TOKEN")),
    ))
}

async fn read_secret_file(path: PathBuf) -> Option<String> {
    use tokio::io::AsyncReadExt;
    if !tokio::fs::metadata(&path).await.ok()?.is_file() {
        return None;
    }
    tokio::time::timeout(METADATA_TIMEOUT, async {
        let mut file = tokio::fs::File::open(path)
            .await
            .ok()?
            .take((METADATA_LIMIT + 1) as u64);
        let mut text = String::new();
        file.read_to_string(&mut text).await.ok()?;
        (text.len() <= METADATA_LIMIT).then(|| text.trim().to_owned())
    })
    .await
    .ok()?
}

async fn shared_credentials() -> Option<Credentials> {
    let profile = env("AWS_PROFILE").unwrap_or_else(|| "default".into());
    let home = env("HOME").map(PathBuf::from);
    let credentials = env("AWS_SHARED_CREDENTIALS_FILE")
        .map(PathBuf::from)
        .or_else(|| Some(home.as_ref()?.join(".aws/credentials")));
    if let Some(path) = credentials
        && let Some(text) = read_secret_file(path).await
    {
        return profile_credentials(&text, &profile);
    }
    let path = env("AWS_CONFIG_FILE")
        .map(PathBuf::from)
        .or_else(|| Some(home?.join(".aws/config")))?;
    let profile = if profile == "default" {
        profile
    } else {
        format!("profile {profile}")
    };
    profile_credentials(&read_secret_file(path).await?, &profile)
}

fn profile_credentials(text: &str, profile: &str) -> Option<Credentials> {
    let mut active = false;
    let mut key = None;
    let mut secret = None;
    let mut token = None;
    for line in text.lines().map(str::trim) {
        if let Some(section) = line
            .strip_prefix('[')
            .and_then(|line| line.strip_suffix(']'))
        {
            active = section.trim() == profile;
        } else if active
            && let Some((name, value)) = line.split_once('=')
            && !value.trim().is_empty()
        {
            match name.trim() {
                "aws_access_key_id" => key = Some(value.trim().to_owned()),
                "aws_secret_access_key" => secret = Some(value.trim().to_owned()),
                "aws_session_token" => token = Some(value.trim().to_owned()),
                _ => {}
            }
        }
    }
    Some(Credentials::new(key?, secret?, token))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::{
        io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
        net::TcpListener,
        time::timeout,
    };

    #[tokio::test]
    async fn concurrent_callers_keep_valid_credentials_and_failures_delay_refresh() {
        let sts = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let chain = Arc::new(
            Chain::new(
                Some(Credentials::new(
                    "source-key".into(),
                    "source-secret".into(),
                    None,
                )),
                Some(Role {
                    arn: "arn:aws:iam::123456789012:role/test".into(),
                    session_name: "test".into(),
                }),
                Some(
                    format!("http://{}/", sts.local_addr().unwrap())
                        .parse()
                        .unwrap(),
                ),
                false,
                ClientConfig {
                    timeout: Duration::from_secs(2),
                    ..Default::default()
                },
            )
            .unwrap(),
        );
        let mut previous = Credentials::new("previous-key".into(), "previous-secret".into(), None);
        previous.expires = Some(OffsetDateTime::now_utc() + EXPIRY_WINDOW);
        let previous = Arc::new(previous);
        chain.cache.lock().unwrap().assumed = Some(previous.clone());

        let worker = chain.clone();
        let refresh = tokio::spawn(async move { worker.get("us-east-1", None).await });
        let (peer, _) = timeout(Duration::from_secs(2), sts.accept())
            .await
            .unwrap()
            .unwrap();
        let mut peer = BufReader::new(peer);
        let mut headers = String::new();
        while !headers.ends_with("\r\n\r\n") {
            assert_ne!(peer.read_line(&mut headers).await.unwrap(), 0);
        }
        let length = headers
            .lines()
            .find_map(|line| {
                let (key, value) = line.split_once(':')?;
                key.eq_ignore_ascii_case("content-length")
                    .then(|| value.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        peer.read_exact(&mut vec![0; length]).await.unwrap();

        let fallback = timeout(Duration::from_secs(1), chain.get("us-east-1", None))
            .await
            .unwrap()
            .unwrap();
        assert!(Arc::ptr_eq(&fallback, &previous));
        peer.get_mut().write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await.unwrap();
        assert!(Arc::ptr_eq(&refresh.await.unwrap().unwrap(), &previous));
        {
            let mut cache = chain.cache.lock().unwrap();
            let remaining = cache
                .retry_at
                .unwrap()
                .saturating_duration_since(Instant::now());
            assert!(!remaining.is_zero() && remaining <= FAILURE_TTL);
            cache.assumed = None;
        }
        assert!(chain.get("us-east-1", None).await.is_none());

        chain.cache.lock().unwrap().retry_at = Some(Instant::now());
        let worker = chain.clone();
        let refresh = tokio::spawn(async move { worker.get("us-east-1", None).await });
        let _peer = timeout(Duration::from_secs(2), sts.accept())
            .await
            .unwrap()
            .unwrap();
        refresh.abort();
        assert!(matches!(refresh.await, Err(error) if error.is_cancelled()));
        assert!(!chain.cache.lock().unwrap().refreshing);
    }
}
