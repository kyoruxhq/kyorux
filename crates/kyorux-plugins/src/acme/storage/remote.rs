use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use bytes::Bytes;
use http::{Method, Request, StatusCode, header};
use kyorux_pdk::client::HttpClient;
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use serde_json::{Value, json};

use super::super::schema::{HttpBackend, VaultOptions};
use super::{Duration, Error, Result, Storage, http_client};

const PATH_ESCAPE: &AsciiSet = &CONTROLS.add(b' ').add(b'?').add(b'#').add(b'%');
const KEY_ESCAPE: &AsciiSet = &PATH_ESCAPE.add(b'/');

fn key_path(key: &str) -> String {
    utf8_percent_encode(&key.replace('/', "-"), KEY_ESCAPE).to_string()
}

fn prefix_path(path: &str) -> String {
    if path.starts_with('/') {
        utf8_percent_encode(path, PATH_ESCAPE).to_string()
    } else {
        format!("/{}", utf8_percent_encode(path, PATH_ESCAPE))
    }
}

struct Remote {
    client: HttpClient,
    base: String,
    token: Option<String>,
    header: &'static str,
    host_header: Option<String>,
}

impl Remote {
    fn new(config: HttpBackend, header: &'static str, server_name: Option<String>) -> Result<Self> {
        Ok(Self {
            host_header: server_name
                .clone()
                .filter(|_| config.base.starts_with("https://")),
            client: http_client(config.timeout, config.verify, server_name)?,
            base: config.base,
            token: config.token,
            header,
        })
    }

    async fn request(
        &self,
        method: Method,
        path: &str,
        body: Bytes,
        token: Option<&str>,
    ) -> Result<(StatusCode, Value)> {
        let mut req = Request::builder()
            .method(method)
            .uri(format!("{}{path}", self.base));
        if let Some(name) = &self.host_header {
            req = req.header(header::HOST, name);
        }
        if let Some(token) = token {
            req = req.header(self.header, token);
        }
        let res = self
            .client
            .request(req.body(body).map_err(|_| Error::Storage)?)
            .await
            .map_err(|_| Error::Storage)?;
        match res.status() {
            StatusCode::NO_CONTENT | StatusCode::NOT_FOUND => Ok((res.status(), Value::Null)),
            status => {
                let value = serde_json::from_slice(res.body()).map_err(|_| Error::Storage)?;
                Ok((status, value))
            }
        }
    }
}

pub(super) struct Consul {
    http: Remote,
    path: String,
}

impl Consul {
    pub fn new(config: HttpBackend) -> Result<Self> {
        Ok(Self {
            path: format!("/v1/kv{}/", prefix_path(&config.prefix)),
            http: Remote::new(config, "x-consul-token", None)?,
        })
    }

    async fn call(&self, method: Method, path: &str, body: Bytes) -> Result<Value> {
        let (status, value) = self
            .http
            .request(
                method,
                &format!("{}{path}", self.path),
                body,
                self.http.token.as_deref(),
            )
            .await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            Ok(value)
        } else {
            Err(Error::Storage)
        }
    }

    async fn entry(&self, path: &str) -> Result<Option<(Bytes, u64)>> {
        let value = self.call(Method::GET, path, Bytes::new()).await?;
        let Some(row) = value.get(0) else {
            return Ok(None);
        };
        let index = row["ModifyIndex"].as_u64().ok_or(Error::Storage)?;
        let expires = row["Flags"].as_u64().unwrap_or(0);
        if expires > 0 && expires <= epoch_ms() {
            self.remove(path, Some(index)).await?;
            return Ok(None);
        }
        let Some(value) = row["Value"].as_str() else {
            return Ok(None);
        };
        let value = STANDARD.decode(value).map_err(|_| Error::Storage)?;
        Ok(Some((Bytes::from(value), index)))
    }

    async fn remove(&self, path: &str, index: Option<u64>) -> Result<()> {
        let path = match index {
            Some(index) => format!("{path}?cas={index}"),
            None => path.to_owned(),
        };
        self.call(Method::DELETE, &path, Bytes::new()).await?;
        Ok(())
    }
}

#[async_trait]
impl Storage for Consul {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        Ok(self.entry(&key_path(key)).await?.map(|(value, _)| value))
    }

    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        add: bool,
    ) -> Result<bool> {
        let key = key_path(key);
        if add && self.entry(&key).await?.is_some() {
            return Ok(false);
        }
        let flags = ttl.map_or(0, |ttl| epoch_ms().saturating_add(ttl.as_millis() as u64));
        let path = format!("{key}?flags={flags}{}", if add { "&cas=0" } else { "" });
        self.call(Method::PUT, &path, value)
            .await?
            .as_bool()
            .ok_or(Error::Storage)
    }

    async fn delete(&self, key: &str, owner: Option<&[u8]>) -> Result<()> {
        let key = key_path(key);
        let index = if let Some(owner) = owner {
            let Some((_, index)) = self
                .entry(&key)
                .await?
                .filter(|(value, _)| value.as_ref() == owner)
            else {
                return Ok(());
            };
            Some(index)
        } else {
            None
        };
        self.remove(&key, index).await
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        Ok(list_keys(
            &self.call(Method::GET, "?keys", Bytes::new()).await?,
            prefix,
        ))
    }
}

pub(super) struct Vault {
    http: Remote,
    data: String,
    metadata: String,
    options: VaultOptions,
}

impl Vault {
    pub fn new(config: HttpBackend, options: VaultOptions) -> Result<Self> {
        let prefix = prefix_path(&config.prefix);
        let (mount, path) = prefix
            .trim_start_matches('/')
            .split_once('/')
            .unwrap_or((&prefix[1..], ""));
        let path = if path.is_empty() {
            String::new()
        } else {
            format!("{path}/")
        };
        Ok(Self {
            http: Remote::new(config, "x-vault-token", options.server_name.clone())?,
            data: format!("/v1/{mount}/data/{path}"),
            metadata: format!("/v1/{mount}/metadata/{path}"),
            options,
        })
    }

    async fn token(&self) -> Result<Option<String>> {
        if !self.options.kubernetes {
            return Ok(self.http.token.clone());
        }
        let jwt = tokio::fs::read_to_string(&self.options.jwt_path)
            .await
            .map_err(|_| Error::Storage)?;
        let path = format!("/v1/auth/{}/login", key_path(&self.options.auth_path));
        let payload = json!({"role": self.options.auth_role, "jwt": jwt});
        let (status, body) = self
            .http
            .request(Method::POST, &path, json_bytes(&payload), None)
            .await?;
        if !status.is_success() {
            return Err(Error::Storage);
        }
        body.pointer("/auth/client_token")
            .and_then(Value::as_str)
            .map(|token| Some(token.to_owned()))
            .ok_or(Error::Storage)
    }

    async fn call(
        &self,
        method: Method,
        path: &str,
        payload: Option<Value>,
    ) -> Result<(StatusCode, Value)> {
        let token = self.token().await?;
        self.http
            .request(
                method,
                path,
                payload.as_ref().map(json_bytes).unwrap_or_default(),
                token.as_deref(),
            )
            .await
    }

    async fn read(&self, path: &str) -> Result<Value> {
        let (status, value) = self.call(Method::GET, path, None).await?;
        if status.is_success() || status == StatusCode::NOT_FOUND {
            Ok(value)
        } else {
            Err(Error::Storage)
        }
    }
}

#[async_trait]
impl Storage for Vault {
    async fn get(&self, key: &str) -> Result<Option<Bytes>> {
        Ok(self
            .read(&format!("{}{}", self.data, key_path(key)))
            .await?
            .pointer("/data/data/value")
            .and_then(Value::as_str)
            .map(|value| Bytes::copy_from_slice(value.as_bytes())))
    }

    async fn write(
        &self,
        key: &str,
        value: Bytes,
        ttl: Option<Duration>,
        add: bool,
    ) -> Result<bool> {
        let key = key_path(key);
        let data = format!("{}{key}", self.data);
        let metadata = format!("{}{key}", self.metadata);
        let value = std::str::from_utf8(&value).map_err(|_| Error::Storage)?;
        let mut payload = json!({"data": {"value": value, "note": "managed by lua-resty-acme"}});
        if add {
            if self
                .read(&data)
                .await?
                .pointer("/data/data/value")
                .is_some()
            {
                return Ok(false);
            }
            let metadata = self.read(&metadata).await?;
            let version = metadata
                .pointer("/data/current_version")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            payload["options"] = json!({"cas": version});
        }
        if let Some(ttl) = ttl {
            let (status, _) = self
                .call(
                    Method::POST,
                    &metadata,
                    Some(json!({
                        "delete_version_after": format!("{}ms", ttl.as_millis().max(1000)),
                    })),
                )
                .await?;
            if !status.is_success() {
                return Err(Error::Storage);
            }
        }
        let (status, body) = self.call(Method::POST, &data, Some(payload)).await?;
        if add
            && status == StatusCode::BAD_REQUEST
            && body["errors"].as_array().is_some_and(|errors| {
                errors
                    .iter()
                    .any(|e| e.as_str().is_some_and(|s| s.contains("check-and-set")))
            })
        {
            return Ok(false);
        }
        status.is_success().then_some(true).ok_or(Error::Storage)
    }

    async fn delete(&self, key: &str, owner: Option<&[u8]>) -> Result<()> {
        // KV v2 can delete an identified version without touching subsequent writes.
        if let Some(owner) = owner {
            let key = key_path(key);
            let current = self.read(&format!("{}{key}", self.data)).await?;
            if current
                .pointer("/data/data/value")
                .and_then(Value::as_str)
                .map(str::as_bytes)
                == Some(owner)
                && let Some(version) = current
                    .pointer("/data/metadata/version")
                    .and_then(Value::as_u64)
            {
                let path = format!("{}{key}", self.data.replacen("/data/", "/delete/", 1));
                let (status, _) = self
                    .call(Method::POST, &path, Some(json!({"versions": [version]})))
                    .await?;
                if !status.is_success() {
                    return Err(Error::Storage);
                }
            }
        } else {
            let (status, _) = self
                .call(
                    Method::DELETE,
                    &format!("{}{}", self.metadata, key_path(key)),
                    None,
                )
                .await?;
            if !status.is_success() && status != StatusCode::NOT_FOUND {
                return Err(Error::Storage);
            }
        }
        Ok(())
    }

    async fn list(&self, prefix: &str) -> Result<Vec<String>> {
        let (status, body) = self
            .call(
                Method::from_bytes(b"LIST").expect("valid HTTP method"),
                &self.metadata,
                None,
            )
            .await?;
        if !status.is_success() && status != StatusCode::NOT_FOUND {
            return Err(Error::Storage);
        }
        Ok(list_keys(&body["data"]["keys"], prefix))
    }
}

fn list_keys(value: &Value, prefix: &str) -> Vec<String> {
    value
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .filter_map(|path| path.rsplit('/').next())
        .filter(|key| key.starts_with(prefix))
        .map(str::to_owned)
        .collect()
}

fn json_bytes(value: &Value) -> Bytes {
    Bytes::from(value.to_string())
}

fn epoch_ms() -> u64 {
    std::time::UNIX_EPOCH
        .elapsed()
        .unwrap_or_default()
        .as_millis() as u64
}
