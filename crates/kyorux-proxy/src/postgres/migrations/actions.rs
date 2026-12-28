use std::borrow::Cow;

use anyhow::{Context, Result, anyhow};
use openssl::{hash::MessageDigest, x509::X509};
use serde_json::{Value, json};
use uuid::Uuid;

use super::database::Database;

#[derive(Clone, Copy)]
pub(super) enum Action {
    UpstreamAlgorithm,
    CertificateDigests,
    RoutePaths,
    AllowDeny,
    HttpLogHeaders,
    TelemetryQueue,
    AiStatistics,
    ServerlessAccess,
    ServerlessFunctions,
}

impl Action {
    pub async fn run(self, db: Database<'_>, subsystem: &str) -> Result<()> {
        match self {
            Self::UpstreamAlgorithm => {
                db.batch(
                    "UPDATE upstreams
                        SET algorithm = CASE WHEN hash_on = 'none' THEN 'round-robin'
                                             ELSE 'consistent-hashing' END
                      WHERE algorithm IS NULL OR algorithm = ''",
                )
                .await
            }
            Self::CertificateDigests => certificate_digests(db).await,
            Self::RoutePaths => route_paths(db).await,
            _ => self.plugin_config(db, subsystem).await,
        }
    }

    async fn plugin_config(self, db: Database<'_>, subsystem: &str) -> Result<()> {
        let mut after: Option<Uuid> = None;
        loop {
            let rows = db.query(
                "SELECT id, config FROM plugins WHERE name = $1 AND ($2::uuid IS NULL OR id > $2)
                  ORDER BY id LIMIT 1000",
                &[&subsystem, &after],
            ).await?;
            if rows.is_empty() {
                return Ok(());
            }
            for row in rows {
                let id: Uuid = row.get(0);
                let mut config: Option<Value> = row.get(1);
                if let Some(config) = &mut config
                    && self.update_config(config)
                {
                    db.execute(
                        "UPDATE plugins SET config = $1 WHERE id = $2",
                        &[config, &id],
                    )
                    .await?;
                }
                after = Some(id);
            }
        }
    }

    fn update_config(self, config: &mut Value) -> bool {
        match self {
            Self::AllowDeny => {
                let Some(config) = config.as_object_mut() else {
                    return false;
                };
                for (old, new) in [("whitelist", "allow"), ("blacklist", "deny")] {
                    if let Some(value) = config.remove(old) {
                        config.insert(new.into(), value);
                    } else {
                        config.remove(new);
                    }
                }
                true
            }
            Self::ServerlessAccess | Self::ServerlessFunctions => {
                let Some(config) = config.as_object_mut() else {
                    return false;
                };
                if let Some(functions) = config.get("functions")
                    && (functions.as_array().is_some_and(|a| !a.is_empty())
                        || functions.as_str().is_some_and(|s| !s.is_empty()))
                {
                    if matches!(self, Self::ServerlessAccess) {
                        config.insert("access".into(), functions.clone());
                    } else {
                        config.remove("functions");
                    }
                }
                true
            }
            Self::HttpLogHeaders => http_log_headers(config),
            Self::TelemetryQueue => {
                if config["queue"]["max_batch_size"].as_f64() == Some(1.0) {
                    config["queue"]["max_batch_size"] = json!(200);
                    return true;
                }
                false
            }
            Self::AiStatistics => {
                if config["logging"]["log_statistics"].as_bool() == Some(true)
                    && config["route_type"] == "llm/v1/completions"
                    && config["model"]["provider"] == "anthropic"
                {
                    config["logging"]["log_statistics"] = json!(false);
                    return true;
                }
                false
            }
            _ => unreachable!("only plugin actions rewrite plugin configuration"),
        }
    }
}

fn http_log_headers(config: &mut Value) -> bool {
    let Some(headers) = config.get_mut("headers").and_then(Value::as_object_mut) else {
        return false;
    };
    let mut updated = false;
    headers.retain(|_, value| {
        if let Some(values) = value.as_array() {
            updated = true;
            if values.is_empty() {
                return false;
            }
            let joined = values
                .iter()
                .map(|value| {
                    value
                        .as_str()
                        .map_or_else(|| Cow::Owned(value.to_string()), Cow::Borrowed)
                })
                .collect::<Vec<_>>()
                .join(", ");
            *value = Value::String(joined);
        } else if let Some(table) = value.as_object() {
            updated = true;
            if table.is_empty() {
                return false;
            }
            *value = Value::String(String::new());
        }
        true
    });
    if headers.is_empty() && updated {
        config["headers"] = Value::Null;
    }
    updated
}

async fn certificate_digests(db: Database<'_>) -> Result<()> {
    let mut after: Option<Uuid> = None;
    loop {
        let rows = db.query(
            "SELECT id, cert, cert_digest FROM ca_certificates WHERE $1::uuid IS NULL OR id > $1
              ORDER BY id LIMIT 1000",
            &[&after],
        ).await?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            let id: Uuid = row.get(0);
            let pem: &str = row.get(1);
            let old: Option<&str> = row.get(2);
            let digest = X509::from_pem(pem.as_bytes())
                .and_then(|cert| cert.digest(MessageDigest::sha256()))
                .with_context(|| {
                    format!("cannot create digest value of certificate with id: {id}")
                })?;
            let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
            if old != Some(digest.as_str()) {
                db.execute(
                    "UPDATE ca_certificates SET cert_digest = $1 WHERE id = $2",
                    &[&digest, &id],
                )
                .await?;
            }
            after = Some(id);
        }
    }
    db.batch(
        "DO $$
         BEGIN
           ALTER TABLE IF EXISTS ONLY ca_certificates ALTER COLUMN cert_digest SET NOT NULL;
         EXCEPTION WHEN undefined_column THEN
           NULL;
         END;
         $$;",
    )
    .await
}

async fn route_paths(db: Database<'_>) -> Result<()> {
    let mut after: Option<Uuid> = None;
    loop {
        let rows = db.query(
            "SELECT id, paths FROM routes WHERE paths IS NOT NULL AND ($1::uuid IS NULL OR id > $1)
              ORDER BY id LIMIT 1000",
            &[&after],
        ).await?;
        if rows.is_empty() {
            return Ok(());
        }
        for row in rows {
            let id: Uuid = row.get(0);
            let paths: Vec<&str> = row.try_get(1)?;
            let migrated: Vec<_> = paths
                .iter()
                .map(|path| {
                    migrate_path(path)
                        .with_context(|| format!("invalid escaped path on route {id}"))
                })
                .collect::<Result<_>>()?;
            if migrated != paths {
                let paths: Vec<_> = migrated.iter().map(|path| path.as_ref()).collect();
                db.execute("UPDATE routes SET paths = $1 WHERE id = $2", &[&paths, &id])
                    .await?;
            }
            after = Some(id);
        }
    }
}

fn migrate_path(path: &str) -> Result<Cow<'_, str>> {
    if path
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || b".-_~/%".contains(&byte))
    {
        return kyorux_router::normalize_uri_path(path).ok_or_else(|| anyhow!("invalid UTF-8"));
    }
    let mut bytes = path.as_bytes();
    let mut output = Vec::with_capacity(path.len() + 1);
    output.push(b'~');
    while let Some((&first, rest)) = bytes.split_first() {
        if let [b'%', high, low, tail @ ..] = bytes
            && let Some(high) = char::from(*high).to_digit(16)
            && let Some(low) = char::from(*low).to_digit(16)
        {
            let decoded = (high * 16 + low) as u8;
            if b"!*'();:@=+$,/?%#[]".contains(&decoded) {
                output.extend([
                    b'%',
                    bytes[1].to_ascii_uppercase(),
                    bytes[2].to_ascii_uppercase(),
                ]);
            } else {
                if b".^-{}\\|".contains(&decoded) {
                    output.extend(b"\\\\");
                }
                output.push(decoded);
                if decoded == b'\\' {
                    output.push(decoded);
                }
            }
            bytes = tail;
        } else {
            output.push(first);
            bytes = rest;
        }
    }
    Ok(String::from_utf8(output)?.into())
}
