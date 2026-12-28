//! Shared Redis transport and nested Kong configuration record.
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use serde_json::{Value, json};
use std::net::Ipv6Addr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use redis::aio::MultiplexedConnection;
use redis::{AsyncConnectionConfig, ProtocolVersion, RedisConnectionInfo};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tokio_openssl::SslStream;

const POOL_SIZE: usize = 100;
const KEEPALIVE: Duration = Duration::from_secs(10);

#[derive(PartialEq, Eq)]
pub(crate) struct RedisConfig {
    pub host: String,
    pub port: u16,
    pub timeout: Duration,
    pub username: Option<String>,
    pub password: Option<String>,
    pub database: i64,
    pub ssl: bool,
    pub ssl_verify: bool,
    pub server_name: Option<String>,
}

pub(crate) type RedisResult<T> = Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub(crate) struct Connection {
    pub redis: MultiplexedConnection,
    driver: JoinHandle<()>,
}

impl Drop for Connection {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

pub(crate) struct RedisPool {
    pub settings: RedisConfig,
    trust: Option<Arc<kyorux_pdk::ClientTrust>>,
    slots: Semaphore,
    idle: Mutex<Vec<(Instant, Connection)>>,
}

impl RedisPool {
    /// Verifies TLS with `lua_ssl_trusted_certificate`, as Kong's cosockets do.
    pub fn new(settings: RedisConfig) -> Self {
        Self {
            settings,
            trust: kyorux_pdk::BuildSettings::current().tls,
            slots: Semaphore::new(POOL_SIZE),
            idle: Mutex::default(),
        }
    }

    pub async fn checkout(&self) -> RedisResult<(SemaphorePermit<'_>, Connection)> {
        let duration = self.settings.timeout;
        let permit = timeout(duration, self.slots.acquire()).await??;
        let cached = {
            let mut idle = self.idle.lock().expect("Redis idle connection lock");
            idle.retain(|(since, conn)| since.elapsed() < KEEPALIVE && !conn.driver.is_finished());
            idle.pop()
        };
        let connection = match cached {
            Some((_, connection)) => connection,
            None => timeout(duration, self.connect())
                .await
                .map_err(Into::into)
                .and_then(|connected| connected)
                .inspect_err(|error| {
                    let config = &self.settings;
                    tracing::error!(
                        "failed to connect to Redis {}:{}: {error}",
                        config.host,
                        config.port
                    );
                })?,
        };
        Ok((permit, connection))
    }

    pub fn put_back(&self, connection: Connection) {
        self.idle
            .lock()
            .expect("Redis idle connection lock")
            .push((Instant::now(), connection));
    }

    async fn connect(&self) -> RedisResult<Connection> {
        let config = &self.settings;
        let tcp = TcpStream::connect((config.host.as_str(), config.port)).await?;
        tcp.set_nodelay(true)?;
        if config.ssl {
            let mut connector = SslConnector::builder(SslMethod::tls_client())?;
            if let Some(policy) = self.trust.as_ref().and_then(|trust| trust.policy.as_ref()) {
                policy.apply(&mut connector)?;
            }
            if !config.ssl_verify {
                connector.set_verify(SslVerifyMode::NONE);
            } else {
                let trust = kyorux_pdk::ClientTrust::resolve(self.trust.as_deref())?;
                connector.set_cert_store(trust.store()?);
                if let Some(depth) = trust.depth {
                    connector.set_verify_depth(depth);
                }
            }
            let mut tls = connector.build().configure()?;
            tls.set_use_server_name_indication(config.server_name.is_some());
            tls.set_verify_hostname(config.ssl_verify && config.server_name.is_some());
            let ssl = tls.into_ssl(config.server_name.as_deref().unwrap_or(&config.host))?;
            let mut stream = SslStream::new(ssl, tcp)?;
            Pin::new(&mut stream).connect().await?;
            self.initialize(stream).await
        } else {
            self.initialize(tcp).await
        }
    }

    async fn initialize(
        &self,
        stream: impl AsyncRead + AsyncWrite + Unpin + Send + 'static,
    ) -> RedisResult<Connection> {
        let config = &self.settings;
        let info = RedisConnectionInfo::default()
            .set_protocol(ProtocolVersion::RESP2)
            .set_skip_set_lib_name();
        let timeouts = AsyncConnectionConfig::new().set_response_timeout(Some(config.timeout));
        let (redis, driver) =
            MultiplexedConnection::new_with_config(&info, stream, timeouts).await?;
        let mut connection = Connection {
            redis,
            driver: tokio::spawn(driver),
        };
        if let Some(password) = &config.password {
            let mut auth = redis::cmd("AUTH");
            if let Some(username) = &config.username {
                auth.arg(username);
            }
            auth.arg(password)
                .query_async::<()>(&mut connection.redis)
                .await?;
        }
        if config.database != 0 {
            redis::cmd("SELECT")
                .arg(config.database)
                .query_async::<()>(&mut connection.redis)
                .await?;
        }
        Ok(connection)
    }
}

pub(crate) fn parse(r: &mut ConfigReader, record: &Value, require_host: bool) -> RedisConfig {
    let mut redis = ConfigReader::new(record);
    let host = redis_host(&mut redis, "host", require_host).unwrap_or_default();
    let port = redis_integer(&mut redis, "port", 6379, 0, u16::MAX as i64) as u16;
    let timeout = redis_integer(&mut redis, "timeout", 2000, 0, i32::MAX as i64 - 1);
    let database = redis_integer(&mut redis, "database", 0, i64::MIN, i64::MAX);
    let username = redis_secret(&mut redis, "username");
    let password = redis_secret(&mut redis, "password");
    let ssl = redis.bool("ssl", Some(false)).unwrap_or(false);
    let ssl_verify = redis.bool("ssl_verify", Some(false)).unwrap_or(false);
    let server_name = redis_host(&mut redis, "server_name", false);
    if let Err(errors) = redis.finish() {
        for error in errors {
            let field = error.path.strip_prefix("config.").expect("Redis subfield");
            r.error(&format!("redis.{field}"), error.message);
        }
    }
    RedisConfig {
        host,
        port,
        // A zero cosocket timeout uses OpenResty's default.
        timeout: Duration::from_millis(if timeout == 0 { 60_000 } else { timeout as u64 }),
        username,
        password,
        database,
        ssl,
        ssl_verify,
        server_name,
    }
}

fn redis_integer(
    r: &mut ConfigReader<'_>,
    field: &'static str,
    default: i64,
    min: i64,
    max: i64,
) -> i64 {
    match r.value(field) {
        None => default,
        Some(Value::Null) => {
            r.error(field, ERR_REQUIRED);
            default
        }
        Some(value) => {
            let int = value.as_i64().or_else(|| {
                let n = value.as_f64()?;
                (n.fract() == 0.0 && n >= i64::MIN as f64 && n < -(i64::MIN as f64))
                    .then_some(n as i64)
            });
            match int {
                Some(n) if (min..=max).contains(&n) => return n,
                Some(_) => r.error(field, format!("expected a value between {min} and {max}")),
                None => r.error(field, "expected an integer"),
            }
            default
        }
    }
}

fn redis_secret(r: &mut ConfigReader<'_>, field: &'static str) -> Option<String> {
    let value = r.referenceable(field)?;
    if value.is_empty() && field == "username" {
        r.error(field, "length must be at least 1");
    }
    (!value.is_empty()).then_some(value)
}

fn redis_host(r: &mut ConfigReader<'_>, field: &'static str, required: bool) -> Option<String> {
    if required && r.value(field).is_none_or(Value::is_null) {
        r.error(field, ERR_REQUIRED);
    }
    let value = r.opt_string(field)?;
    let host = value
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(&value);
    let ip = if host.bytes().all(|b| b.is_ascii_digit() || b == b'.') {
        let parts: Vec<_> = host.split('.').map(str::parse::<u8>).collect();
        if parts.len() != 4
            || parts.iter().any(Result::is_err)
            || host.split('.').any(|p| p.len() > 3)
        {
            r.error(field, "invalid IPv4 address");
            return None;
        }
        Some(
            parts
                .into_iter()
                .map(|p| p.expect("valid IPv4").to_string())
                .collect::<Vec<_>>()
                .join("."),
        )
    } else {
        host.parse::<Ipv6Addr>().ok().map(|ip| ip.to_string())
    };
    if ip.is_some() && field == "server_name" {
        r.error(field, "must not be an IP");
    } else if ip.is_none() {
        if host.contains(':') && host.matches(':').count() == 1 {
            r.error(field, "must not have a port");
        } else if !value
            .strip_suffix('.')
            .unwrap_or(&value)
            .split('.')
            .all(|label| {
                !label.is_empty()
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            })
        {
            r.error(field, "invalid host name");
        }
    }
    Some(ip.unwrap_or(value))
}

pub(crate) fn read_policy_config(r: &mut ConfigReader<'_>, enabled: bool) -> Option<RedisConfig> {
    let mut fields = match r.value("redis") {
        Some(Value::Object(fields)) => fields.clone(),
        Some(Value::Null) | None => Default::default(),
        Some(_) => {
            r.error("redis", "expected a record");
            Default::default()
        }
    };
    let defaults = [
        ("host", "redis_host", Value::Null),
        ("port", "redis_port", json!(6379)),
        ("timeout", "redis_timeout", json!(2000)),
        ("username", "redis_username", Value::Null),
        ("password", "redis_password", Value::Null),
        ("database", "redis_database", json!(0)),
        ("ssl", "redis_ssl", json!(false)),
        ("ssl_verify", "redis_ssl_verify", json!(false)),
        ("server_name", "redis_server_name", Value::Null),
    ];
    let is_default = |value: &Value, default: &Value| {
        value == default || (value.is_number() && value.as_f64() == default.as_f64())
    };
    for (field, shorthand, default) in defaults {
        if let Some(legacy) = r.value(shorthand).filter(|v| !v.is_null()) {
            match default {
                Value::Bool(_) if !legacy.is_boolean() => {
                    r.error(shorthand, "expected a boolean");
                    continue;
                }
                Value::Number(_) if !legacy.is_number() => {
                    r.error(shorthand, "expected an integer");
                    continue;
                }
                Value::Null if !legacy.is_string() => {
                    r.error(shorthand, "expected a string");
                    continue;
                }
                _ => {}
            }
            match fields.get(field) {
                None | Some(Value::Null) => {
                    fields.insert(field.to_owned(), legacy.clone());
                }
                Some(value) if value != &Value::Bool(false) && !is_default(legacy, value) => {
                    r.error(shorthand, format!("conflicts with config.redis.{field}"));
                }
                _ => {}
            }
        }
    }

    let record = Value::Object(fields);
    let config = parse(r, &record, enabled);
    enabled.then_some(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn transport_reuses_a_checked_in_connection() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let record = json!({"host":"127.0.0.1","port":listener.local_addr().unwrap().port()});
        let mut r = ConfigReader::new(&Value::Null);
        let pool = RedisPool::new(parse(&mut r, &record, true));
        r.finish().unwrap();
        let (permit, conn) = pool.checkout().await.unwrap();
        let id = conn.driver.id();
        pool.put_back(conn);
        drop(permit);
        let (_permit, conn) = pool.checkout().await.unwrap();
        assert_eq!(conn.driver.id(), id);
    }

    #[tokio::test]
    async fn tls_verifies_with_lua_ssl_trusted_certificate() {
        use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, ssl, x509};
        let key = PKey::ec_gen("prime256v1").unwrap();
        let mut name = x509::X509NameBuilder::new().unwrap();
        name.append_entry_by_text("CN", "private CA").unwrap();
        let name = name.build();
        let mut cert = x509::X509::builder().unwrap();
        cert.set_version(2).unwrap();
        cert.set_subject_name(&name).unwrap();
        cert.set_issuer_name(&name).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        let san = x509::extension::SubjectAlternativeName::new()
            .dns("redis.test")
            .build(&cert.x509v3_context(None, None))
            .unwrap();
        cert.append_extension(san).unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        let cert = cert.build();
        let mut acceptor =
            ssl::SslAcceptor::mozilla_intermediate_v5(ssl::SslMethod::tls_server()).unwrap();
        acceptor.set_certificate(&cert).unwrap();
        acceptor.set_private_key(&key).unwrap();
        let acceptor = acceptor.build();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut open = Vec::new();
            loop {
                let tcp = listener.accept().await.unwrap().0;
                let mut tls =
                    SslStream::new(ssl::Ssl::new(acceptor.context()).unwrap(), tcp).unwrap();
                if Pin::new(&mut tls).accept().await.is_ok() {
                    open.push(tls);
                }
            }
        });
        let record = json!({"host":"127.0.0.1","port":port,"ssl":true,"ssl_verify":true,"server_name":"redis.test"});
        let settings = || {
            let mut r = ConfigReader::new(&Value::Null);
            let settings = parse(&mut r, &record, false);
            r.finish().unwrap();
            settings
        };
        assert!(RedisPool::new(settings()).checkout().await.is_err());
        let trusted = kyorux_pdk::BuildSettings {
            tls: Some(Arc::new(kyorux_pdk::ClientTrust {
                policy: None,
                roots: vec![cert],
                depth: None,
            })),
            ..Default::default()
        };
        let pool = trusted.scope(|| RedisPool::new(settings()));
        let _connection = pool.checkout().await.unwrap();
    }
}
