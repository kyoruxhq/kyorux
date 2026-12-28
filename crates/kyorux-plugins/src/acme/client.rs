use std::time::Duration;

use bytes::Bytes;
use http::{HeaderMap, Method, Request, Response, header};
use kyorux_pdk::client::HttpClient;
use serde_json::{Value, json};

use super::crypto::{self, AccountSigner, b64};
use super::schema::Settings;
use super::storage::Storage;
use super::{Error, Result, challenge_key};

pub(super) struct Client<'a> {
    http: &'a HttpClient,
    signer: AccountSigner,
    directory: Value,
    directory_url: String,
    nonce: Option<String>,
    kid: Option<String>,
}

impl<'a> Client<'a> {
    pub async fn new(
        http: &'a HttpClient,
        settings: &Settings,
        signer: AccountSigner,
    ) -> Result<Self> {
        let directory_url = if settings.api.ends_with("/directory") {
            settings.api.clone()
        } else {
            format!("{}/directory", settings.api.trim_end_matches('/'))
        };
        let response = request(http, Method::GET, &directory_url, Bytes::new()).await?;
        if !response.status().is_success() {
            return Err(Error::Ca("directory request"));
        }
        let mut client = Self {
            http,
            signer,
            directory: body(&response)?,
            directory_url,
            nonce: header_value(response.headers(), "replay-nonce"),
            kid: None,
        };
        let url = client.endpoint("newAccount")?;
        let mut info = json!({
            "termsOfServiceAgreed": true,
            "contact": [format!("mailto:{}", settings.email)],
        });
        let binding = if let (Some(kid), Some(secret)) = (&settings.eab_kid, &settings.eab_key) {
            Some((kid.clone(), secret.clone()))
        } else if client.directory.pointer("/meta/externalAccountRequired")
            == Some(&Value::Bool(true))
        {
            let website = client
                .directory
                .pointer("/meta/website")
                .and_then(Value::as_str)
                .and_then(|website| url::Url::parse(website).ok());
            if website.as_ref().and_then(url::Url::host_str) != Some("zerossl.com") {
                return Err(Error::Ca("external account binding required"));
            }
            Some(zerossl_binding(http, &settings.email).await?)
        } else {
            None
        };
        if let Some((kid, secret)) = binding {
            let protected = json!({"alg": "HS256", "kid": kid, "url": url});
            let (protected, payload) = jws_input(&protected, Some(&client.signer.jwk));
            let signature =
                crypto::sign_binding(&secret, format!("{protected}.{payload}").as_bytes())?;
            info["externalAccountBinding"] = jws(protected, payload, &signature);
        }
        let response = client.post(&url, Some(&info)).await?;
        client.kid = Some(client.location(&response, &url)?);
        Ok(client)
    }

    pub async fn order(
        &mut self,
        host: &str,
        csr: &[u8],
        storage: &dyn Storage,
        preferred: Option<&str>,
    ) -> Result<Bytes> {
        let mut registered = Vec::new();
        let result = self
            .order_with_challenges(host, csr, storage, preferred, &mut registered)
            .await;
        for (key, response) in registered {
            if storage.delete(&key, Some(&response)).await.is_err() {
                tracing::warn!("ACME challenge cleanup failed");
            }
        }
        result
    }

    async fn order_with_challenges(
        &mut self,
        host: &str,
        csr: &[u8],
        storage: &dyn Storage,
        preferred: Option<&str>,
        registered: &mut Vec<(String, Bytes)>,
    ) -> Result<Bytes> {
        let url = self.endpoint("newOrder")?;
        let response = self
            .post(
                &url,
                Some(&json!({"identifiers": [{"type": "dns", "value": host}]})),
            )
            .await?;
        let order_url = self.location(&response, &url)?;
        let mut order = body(&response)?;
        if order["status"] != "ready" {
            let authzs = order["authorizations"]
                .as_array()
                .ok_or(Error::Ca("missing authorizations"))?;
            for authz in authzs {
                self.challenge(authz, &order_url, storage, registered)
                    .await?;
            }
            order = self.wait_order(&order_url, "ready", order).await?;
        }
        let finalize = self.resolve(&order_url, &order["finalize"])?;
        let response = self
            .post(&finalize, Some(&json!({"csr": b64(csr)})))
            .await?;
        let order = self
            .wait_order(&order_url, "valid", body(&response)?)
            .await?;
        let url = self.resolve(&order_url, &order["certificate"])?;
        let response = self.post(&url, None).await?;
        let Some(preferred) = preferred else {
            return Ok(response.into_body());
        };
        if !crypto::issuer_matches(response.body(), preferred) {
            for link in response.headers().get_all(header::LINK) {
                let Ok(link) = link.to_str() else { continue };
                for alternate in link.split(',').filter_map(alternate_link) {
                    if let Ok(url) = self.resolve(&url, &Value::String(alternate.into()))
                        && let Ok(chain) = self.post(&url, None).await
                        && crypto::issuer_matches(chain.body(), preferred)
                    {
                        return Ok(chain.into_body());
                    }
                }
            }
        }
        Ok(response.into_body())
    }

    async fn challenge(
        &mut self,
        authz: &Value,
        order_url: &str,
        storage: &dyn Storage,
        registered: &mut Vec<(String, Bytes)>,
    ) -> Result<()> {
        let url = self.resolve(order_url, authz)?;
        let authz = body(&self.post(&url, None).await?)?;
        if authz["status"] == "valid" {
            return Ok(());
        }
        let challenge = authz["challenges"]
            .as_array()
            .and_then(|choices| {
                choices.iter().find(|c| {
                    c["type"] == "http-01"
                        && matches!(
                            c["status"].as_str(),
                            Some("pending" | "processing" | "valid")
                        )
                })
            })
            .ok_or(Error::Ca("HTTP-01 challenge unavailable"))?;
        if challenge["status"] == "valid" {
            return Ok(());
        }
        let token = challenge["token"]
            .as_str()
            .filter(|s| {
                !s.is_empty()
                    && s.bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
            })
            .ok_or(Error::Ca("invalid HTTP-01 token"))?;
        let key = challenge_key(token);
        let response = Bytes::from(format!("{token}.{}", self.signer.thumbprint));
        storage
            .set(&key, response.clone(), Some(Duration::from_secs(3600)))
            .await?;
        registered.push((key, response));
        let challenge_url = self.resolve(&url, &challenge["url"])?;
        self.post(&challenge_url, Some(&json!({}))).await?;
        Ok(())
    }

    async fn wait_order(&mut self, url: &str, target: &str, mut order: Value) -> Result<Value> {
        for delay in [1, 1, 2, 3, 5, 8, 13, 21] {
            if order["status"] == target {
                return Ok(order);
            }
            if order["status"] == "invalid" {
                return Err(Error::Ca("order invalid"));
            }
            tokio::time::sleep(Duration::from_secs(delay)).await;
            order = body(&self.post(url, None).await?)?;
        }
        if order["status"] == target {
            return Ok(order);
        }
        Err(Error::Ca("order did not become ready or valid"))
    }

    fn endpoint(&self, name: &str) -> Result<String> {
        self.resolve(&self.directory_url, &self.directory[name])
    }

    fn location(&self, response: &Response<Bytes>, url: &str) -> Result<String> {
        let location =
            header_value(response.headers(), "location").ok_or(Error::Ca("missing location"))?;
        self.resolve(url, &Value::String(location))
    }

    fn resolve(&self, base: &str, value: &Value) -> Result<String> {
        let target = value
            .as_str()
            .ok_or(Error::Ca("missing ACME resource URL"))?;
        let base = url::Url::parse(base).map_err(|_| Error::Ca("invalid ACME resource URL"))?;
        let parsed = base
            .join(target)
            .map_err(|_| Error::Ca("invalid ACME resource URL"))?;
        if parsed.host().is_none()
            || !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.fragment().is_some()
            || !(parsed.scheme() == "https"
                || (parsed.scheme() == "http" && self.directory_url.starts_with("http://")))
        {
            return Err(Error::Ca("invalid ACME resource URL"));
        }
        Ok(parsed.into())
    }

    async fn post(&mut self, url: &str, payload: Option<&Value>) -> Result<Response<Bytes>> {
        for _ in 0..3 {
            let nonce = match self.nonce.take() {
                Some(nonce) => nonce,
                None => {
                    let url = self.endpoint("newNonce")?;
                    let res = request(self.http, Method::HEAD, &url, Bytes::new()).await?;
                    header_value(res.headers(), "replay-nonce").ok_or(Error::Ca("missing nonce"))?
                }
            };
            let mut protected = json!({"alg": self.signer.alg, "url": url, "nonce": nonce});
            if let Some(kid) = &self.kid {
                protected["kid"] = json!(kid);
            } else {
                protected["jwk"] = self.signer.jwk.clone();
            }
            let (protected, payload) = jws_input(&protected, payload);
            let signature = self
                .signer
                .sign(format!("{protected}.{payload}").as_bytes())?;
            let response = request(
                self.http,
                Method::POST,
                url,
                Bytes::from(jws(protected, payload, &signature).to_string()),
            )
            .await?;
            self.nonce = header_value(response.headers(), "replay-nonce");
            if response.status().is_success() {
                return Ok(response);
            }
            let bad_nonce = body(&response)
                .is_ok_and(|problem| problem["type"] == "urn:ietf:params:acme:error:badNonce");
            if !bad_nonce {
                return Err(Error::CaStatus(response.status()));
            }
        }
        Err(Error::Ca("nonce rejected"))
    }
}

async fn zerossl_binding(http: &HttpClient, email: &str) -> Result<(String, String)> {
    let payload: String = form_urlencoded::Serializer::new(String::new())
        .append_pair("email", email)
        .finish();
    let error = || Error::Ca("ZeroSSL account binding failed");
    let request = Request::post("https://api.zerossl.com/acme/eab-credentials-email")
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(Bytes::from(payload))
        .map_err(|_| error())?;
    let response = http.request(request).await.map_err(|_| error())?;
    if !response.status().is_success() {
        return Err(error());
    }
    let body = body(&response)?;
    if body["success"] != true {
        return Err(error());
    }
    Ok((
        body["eab_kid"].as_str().ok_or_else(error)?.into(),
        body["eab_hmac_key"].as_str().ok_or_else(error)?.into(),
    ))
}

fn alternate_link(link: &str) -> Option<&str> {
    let (url, parameters) = link.trim_start().strip_prefix('<')?.split_once('>')?;
    parameters
        .split(';')
        .any(|p| matches!(p.trim(), "rel=\"alternate\"" | "rel=alternate"))
        .then_some(url)
}

fn jws_input(protected: &Value, payload: Option<&Value>) -> (String, String) {
    (
        b64(protected.to_string()),
        payload.map_or_else(String::new, |p| b64(p.to_string())),
    )
}

fn jws(protected: String, payload: String, signature: &[u8]) -> Value {
    json!({"protected": protected, "payload": payload, "signature": b64(signature)})
}

fn body(response: &Response<Bytes>) -> Result<Value> {
    serde_json::from_slice(response.body()).map_err(|_| Error::Ca("invalid JSON response"))
}

fn header_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get(name)?.to_str().ok().map(str::to_owned)
}

async fn request(
    http: &HttpClient,
    method: Method,
    url: &str,
    body: Bytes,
) -> Result<Response<Bytes>> {
    let mut req = Request::builder().method(&method).uri(url);
    if method == Method::POST {
        req = req.header(header::CONTENT_TYPE, "application/jose+json");
    }
    http.request(
        req.body(body)
            .map_err(|_| Error::Ca("invalid HTTP request"))?,
    )
    .await
    .map_err(|_| Error::Ca("HTTP request failed"))
}
