use crate::{Certificate, CertificatePair, Config, ConfigErrors, Sni, Uuid};

use super::{Entry, Fields, Index, values};

pub(super) fn normalize(
    config: &mut Config,
    certificates: Vec<Entry>,
    mut snis: Vec<Entry>,
    now: i64,
    errors: &mut ConfigErrors,
) {
    let mut certificate_index = Index::default();
    for entry in certificates {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        // Kong has no endpoint or cache key to seed certificate IDs.
        let id = if fields.values.contains_key("id") {
            fields.id("certificates", None)
        } else {
            Uuid::new_v4()
        };
        certificate_index.insert(&mut fields, id, "id", None);
        snis.extend(fields.children("snis", Some(("certificate", id))));
        let cert = fields.required_string("cert");
        let key = fields.required_string("key");
        let primary = parse_pair(&mut fields, cert.as_deref(), key.as_deref(), "cert", "key");
        let cert_alt = fields.string("cert_alt");
        let key_alt = fields.string("key_alt");
        if cert_alt.is_some() != key_alt.is_some() {
            fields.error(
                if cert_alt.is_none() {
                    "cert_alt"
                } else {
                    "key_alt"
                },
                "cert_alt and key_alt must be set together",
            );
        }
        let alternate = parse_pair(
            &mut fields,
            cert_alt.as_deref(),
            key_alt.as_deref(),
            "cert_alt",
            "key_alt",
        );
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        let updated_at = fields.updated_at(now);
        if let Some(primary) = primary {
            if alternate
                .as_ref()
                .is_some_and(|alt| primary.key.id() == alt.key.id())
            {
                fields.error(
                    "cert_alt",
                    "certificate and alternative certificate must have different key types",
                );
            }
            config
                .admin_rows
                .entry("certificates")
                .or_default()
                .push(serde_json::json!({
                    "id": id, "cert": cert, "key": key, "cert_alt": cert_alt, "key_alt": key_alt,
                    "tags": tags, "created_at": created_at, "updated_at": updated_at,
                }));
            config.certificates.push(Certificate {
                id,
                primary,
                alternate,
                tags,
                created_at,
                updated_at,
            });
        }
        fields.finish();
    }

    let mut sni_index = Index::default();
    for entry in snis {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let name = fields.required_string("name");
        if let Some(name) = &name
            && let Err(message) = validate_name(name)
        {
            fields.error("name", message);
        }
        let id = fields.id("snis", name.as_deref());
        sni_index.insert(&mut fields, id, "name", name.as_deref());
        if entry.parent.is_none()
            && fields
                .values
                .get("certificate")
                .is_none_or(serde_json::Value::is_null)
        {
            fields.error("certificate", "a certificate reference is required");
        }
        let certificate = fields.reference("certificate", &certificate_index, entry.parent);
        let tags = fields.tags();
        let created_at = fields.created_at(now);
        let updated_at = fields.updated_at(now);
        if let (Some(name), Some(certificate)) = (name, certificate) {
            config.snis.push(Sni {
                id,
                name,
                certificate,
                tags,
                created_at,
                updated_at,
            });
        }
        fields.finish();
    }
}

pub(super) fn normalize_ca(
    config: &mut Config,
    certificates: Vec<Entry>,
    now: i64,
    errors: &mut ConfigErrors,
) -> Index {
    let mut index = Index::default();
    let mut digests = std::collections::HashSet::new();
    for entry in certificates {
        let Some(mut fields) = Fields::new(entry.value, entry.path, errors) else {
            continue;
        };
        let id = fields.id("ca_certificates", None);
        index.insert(&mut fields, id, "id", None);
        let cert = fields.required_string("cert");
        let mut digest = fields.string("cert_digest");
        if let Some(cert) = cert.as_deref() {
            match ca_digest(cert) {
                Ok((parsed, calculated)) => {
                    config.ca_certificates.insert(id, parsed);
                    if config.transform {
                        digest = Some(calculated);
                    }
                }
                Err(error) => fields.error("cert", error),
            }
        }
        if let Some(digest) = &digest
            && !digests.insert(digest.clone())
        {
            fields.error("cert_digest", "duplicate certificate digest");
        }
        config
            .admin_rows
            .entry("ca_certificates")
            .or_default()
            .push(serde_json::json!({
                "id": id, "cert": cert, "cert_digest": digest, "tags": fields.tags(),
                "created_at": fields.created_at(now), "updated_at": fields.updated_at(now),
            }));
        fields.finish();
    }
    index
}

fn ca_digest(pem: &str) -> Result<(openssl::x509::X509, String), &'static str> {
    use openssl::{asn1::Asn1Time, hash::MessageDigest, x509::X509};

    if pem.matches("-----BEGIN CERTIFICATE-----").count() > 1 {
        return Err("please submit only one certificate at a time");
    }
    let cert = X509::from_pem(pem.as_bytes()).map_err(|_| "expected a PEM certificate")?;
    let now = Asn1Time::days_from_now(0).map_err(|_| "could not read current time")?;
    if cert.not_after() < now.as_ref() {
        return Err("certificate expired, \"Not After\" time is in the past");
    }
    let text = cert
        .to_text()
        .map_err(|_| "invalid certificate extensions")?;
    let text = String::from_utf8_lossy(&text);
    if !text
        .lines()
        .skip_while(|line| !line.trim_start().starts_with("X509v3 Basic Constraints:"))
        .nth(1)
        .is_some_and(|line| line.trim_start().starts_with("CA:TRUE"))
    {
        return Err(
            "certificate does not appear to be a CA because it is missing the \"CA\" basic constraint",
        );
    }
    let digest = cert
        .digest(MessageDigest::sha256())
        .map_err(|_| "cannot create digest value of certificate")?;
    Ok((
        cert,
        digest.iter().map(|byte| format!("{byte:02x}")).collect(),
    ))
}

fn parse_pair(
    fields: &mut Fields<'_>,
    cert: Option<&str>,
    key: Option<&str>,
    cert_field: &str,
    key_field: &str,
) -> Option<CertificatePair> {
    match CertificatePair::from_pem(cert?.as_bytes(), key?.as_bytes()) {
        Ok(pair) => Some(pair),
        Err(error) => {
            fields.error(
                if error.path == "cert" {
                    cert_field
                } else {
                    key_field
                },
                &error.message,
            );
            None
        }
    }
}

pub(super) fn validate_name(name: &str) -> Result<(), &'static str> {
    if let Some(index) = name.find('*') {
        if index != 0 && index != name.len() - 1 {
            return Err("wildcard must be leftmost or rightmost character");
        }
        if name[index + 1..].contains('*') {
            return Err("only one wildcard must be specified");
        }
    }
    let host = name.replace('*', "wildcard");
    if host.matches(':').count() > 1 {
        return Err(if values::valid_host(&host, true) {
            "must not be an IP"
        } else {
            "expected a valid SNI hostname"
        });
    }
    let (hostname, has_port) = host
        .split_once(':')
        .filter(|(_, port)| !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit()))
        .map_or((host.as_str(), false), |(name, _)| (name, true));
    if !values::valid_host(hostname, false) {
        return Err("expected a valid SNI hostname");
    }
    if hostname
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
    {
        return Err("must not be an IP");
    }
    if has_port {
        return Err("must not have a port");
    }
    Ok(())
}
