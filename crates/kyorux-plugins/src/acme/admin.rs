use http::{Method, Request, StatusCode};
use openssl::{hash::MessageDigest, nid::Nid, x509::X509};
use serde_json::{Value, json};

use super::{Acme, Error, PREFIX, RENEW, Result, now, timestamp, valid_order_host};

impl Acme {
    pub async fn admin(&self, method: &Method, path: &str, params: &Value) -> (StatusCode, Value) {
        match (method, path) {
            (&Method::PATCH, "/acme") => {
                if self.queue_renewal() {
                    message(StatusCode::ACCEPTED, "Renewal process started successfully")
                } else {
                    message(StatusCode::SERVICE_UNAVAILABLE, "Renewal queue is full")
                }
            }
            (&Method::POST, "/acme") => self.admin_order(params).await,
            (&Method::GET, "/acme/certificates") => {
                match self.certificates(params["invalid_only"] == true).await {
                    Ok(value) => (StatusCode::OK, value),
                    Err(error) => message(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
                }
            }
            (&Method::GET, path) if path.starts_with("/acme/certificates/") => {
                let host = &path["/acme/certificates/".len()..];
                match self.inner.load_certificate(host).await {
                    Ok(Some(record)) => match describe(&record.cert) {
                        Ok(data) => (StatusCode::OK, json!({"data": data})),
                        Err(error) => message(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
                    },
                    Ok(None) => message(
                        StatusCode::NOT_FOUND,
                        format!("Certificate for host {host}not found in storage"),
                    ),
                    Err(error) => message(StatusCode::INTERNAL_SERVER_ERROR, error.to_string()),
                }
            }
            _ => (StatusCode::METHOD_NOT_ALLOWED, Value::Null),
        }
    }

    async fn admin_order(&self, params: &Value) -> (StatusCode, Value) {
        let Some(host) = params["host"].as_str() else {
            return message(
                StatusCode::BAD_REQUEST,
                "host must be provided and containing a single domain",
            );
        };
        if host.contains(':') {
            return message(StatusCode::BAD_REQUEST, "port is not allowed in host");
        }
        if !valid_order_host(host) {
            return message(
                StatusCode::BAD_REQUEST,
                "host must be provided and containing a single domain",
            );
        }
        if params["test_http_challenge_flow"] == true {
            return self.sanity_check(host).await;
        }
        if let Err(error) = self.inner.update(host, None, true).await {
            return message(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("failed to update certificate: {error}"),
            );
        }
        (
            StatusCode::CREATED,
            json!({"message": format!("certificate for host {host} is created")}),
        )
    }

    async fn sanity_check(&self, host: &str) -> (StatusCode, Value) {
        let error = if !self.inner.settings.domains.iter().any(|domain| {
            domain
                .strip_prefix('*')
                .map_or_else(|| domain == host, |suffix| host.ends_with(suffix))
        }) {
            "host is not included in plugin config.domains"
        } else {
            let request = Request::get(format!("http://{host}{PREFIX}x")).body(bytes::Bytes::new());
            if let Ok(request) = request
                && let Ok(response) = self.inner.http.request(request).await
                && response.body().as_ref() == b"Not found\n"
            {
                return message(
                    StatusCode::OK,
                    format!("sanity test for host {host} passed"),
                );
            }
            "unexpected response from challenge endpoint"
        };
        message(
            StatusCode::BAD_REQUEST,
            format!("problem found running sanity check for {host}: {error}"),
        )
    }

    async fn certificates(&self, invalid_only: bool) -> Result<Value> {
        let keys = self.inner.renewal_keys().await?;
        let mut data = Vec::new();
        for key in keys {
            let host = key.strip_prefix(RENEW).ok_or(Error::Storage)?;
            if let Some(record) = self.inner.load_certificate(host).await? {
                let cert = describe(&record.cert)?;
                if !invalid_only || cert["valid"] == false {
                    data.push(cert);
                }
            }
        }
        if data.is_empty() {
            Ok(json!({"data": {}}))
        } else {
            Ok(json!({"data": data}))
        }
    }
}

fn describe(pem: &str) -> Result<Value> {
    let cert = X509::from_pem(pem.as_bytes()).map_err(|_| Error::Certificate)?;
    let cn = |name: &openssl::x509::X509NameRef| {
        name.entries_by_nid(Nid::COMMONNAME)
            .next()
            .and_then(|entry| entry.data().to_string().ok())
    };
    let epoch = openssl::asn1::Asn1Time::from_unix(0)?;
    let seconds = |value: &openssl::asn1::Asn1TimeRef| -> Result<i64> {
        let diff = epoch.diff(value)?;
        Ok(i64::from(diff.days) * 86_400 + i64::from(diff.secs))
    };
    let before = seconds(cert.not_before())?;
    let after = seconds(cert.not_after())?;
    let now = now() as i64;
    let key = cert.public_key()?;
    let key_type = match key.id() {
        openssl::pkey::Id::RSA => "rsaEncryption",
        openssl::pkey::Id::EC => "id-ecPublicKey",
        _ => "unknown",
    };
    Ok(json!({
        "digest": colon_hex(&cert.digest(MessageDigest::sha1())?),
        "host": cn(cert.subject_name()),
        "issuer_cn": cn(cert.issuer_name()),
        "not_before": timestamp(before),
        "not_after": timestamp(after),
        "valid": before < now && after > now,
        "serial_number": colon_hex(&cert.serial_number().to_bn()?.to_vec()),
        "pubkey_type": key_type,
    }))
}

fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn message(status: StatusCode, text: impl Into<String>) -> (StatusCode, Value) {
    (status, json!({"message": text.into()}))
}
