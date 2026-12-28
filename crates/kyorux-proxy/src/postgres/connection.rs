use std::sync::Mutex;
use std::time::Duration;

use anyhow::{Context, Result};
use kyorux_pdk::ClientTrust;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout};
use tokio_postgres::config::SslMode;
use tokio_postgres::{Client, Config, NoTls};

use crate::TlsIdentity;

pub struct PostgresEndpoint {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub database: String,
    pub password: Option<String>,
    pub schema: Option<String>,
    pub ssl: bool,
    pub ssl_verify: bool,
    pub ssl_required: bool,
    pub identity: Option<TlsIdentity>,
    pub timeout: Duration,
    pub idle_timeout: Option<Duration>,
    /// `pg_max_concurrent_queries`, unlimited when unset.
    pub max_queries: Option<usize>,
}

pub(super) struct Endpoint {
    config: Config,
    tls: Option<MakeTlsConnector>,
    schema: Option<String>,
    session: Option<Session>,
    pub(super) timeout: Duration,
    last_used: Instant,
    idle_timeout: Option<Duration>,
    pub(super) max_queries: Option<usize>,
    limit_statements: bool,
}

/// Connections opened on demand, outside the serialized configuration reader.
pub(super) struct Pool {
    endpoint: Endpoint,
    idle: Mutex<Vec<Endpoint>>,
    available: Semaphore,
}

impl Pool {
    pub(super) fn new(endpoint: Endpoint, connections: usize) -> Self {
        Self {
            endpoint,
            idle: Mutex::default(),
            available: Semaphore::new(connections),
        }
    }

    pub(super) fn timeout(&self) -> Duration {
        self.endpoint.timeout
    }

    pub(super) async fn run<T>(
        &self,
        operation: impl AsyncFnOnce(&mut Client) -> Result<T>,
    ) -> Result<T> {
        let _slot = timeout(self.endpoint.timeout, self.available.acquire()).await??;
        let mut endpoint = self
            .idle
            .lock()
            .unwrap()
            .pop()
            .unwrap_or_else(|| self.endpoint.disconnected());
        let client = endpoint.client().await?;
        let result = timeout(self.endpoint.timeout, operation(client)).await?;
        endpoint.finish(result.is_ok());
        if result.is_ok() {
            self.idle.lock().unwrap().push(endpoint);
        }
        result
    }
}

struct Session {
    client: Client,
    driver: JoinHandle<()>,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.driver.abort();
    }
}

impl Endpoint {
    pub(super) fn new(
        options: PostgresEndpoint,
        trust: Option<&ClientTrust>,
        prefix: &str,
    ) -> Result<Self> {
        let use_tls = options.ssl || options.ssl_required;
        let mut config = Config::new();
        config
            .port(options.port)
            .user(options.user)
            .dbname(options.database)
            .application_name("kong")
            .options("-c TimeZone=UTC")
            .connect_timeout(options.timeout)
            .ssl_mode(if use_tls {
                SslMode::Require
            } else {
                SslMode::Disable
            });
        if options.host.starts_with('/') {
            config.host_path(options.host);
        } else {
            config.host(options.host);
        }
        if let Some(password) = options.password {
            config.password(password);
        }
        let tls = use_tls
            .then(|| build_tls(options.ssl_verify, options.identity, trust, prefix))
            .transpose()
            .with_context(|| format!("{prefix}_ssl: configuring PostgreSQL TLS"))?;
        Ok(Self {
            config,
            tls,
            schema: options.schema,
            session: None,
            timeout: options.timeout,
            last_used: Instant::now(),
            idle_timeout: options.idle_timeout,
            max_queries: options.max_queries,
            limit_statements: false,
        })
    }

    pub(super) fn disconnected(&self) -> Self {
        Self {
            config: self.config.clone(),
            tls: self.tls.clone(),
            schema: self.schema.clone(),
            session: None,
            timeout: self.timeout,
            last_used: Instant::now(),
            idle_timeout: self.idle_timeout,
            max_queries: self.max_queries,
            limit_statements: self.limit_statements,
        }
    }

    /// Also stop statements on the server at the timeout. Otherwise abandoned
    /// upserts waiting for a locked row would pile up outside the pool.
    pub(super) fn bounded(&self) -> Self {
        Self {
            limit_statements: true,
            ..self.disconnected()
        }
    }

    pub(super) fn idle_deadline(&self) -> Option<Instant> {
        self.session.as_ref()?;
        self.last_used.checked_add(self.idle_timeout?)
    }

    pub(super) fn close_idle(&mut self) {
        if self.idle_deadline().is_some_and(|at| at <= Instant::now()) {
            self.session = None;
        }
    }

    pub(super) fn finish(&mut self, success: bool) {
        self.last_used = Instant::now();
        if !success {
            // A timed-out server statement may still be running.
            self.session = None;
        }
        self.close_idle();
    }

    pub(super) async fn client(&mut self) -> Result<&mut Client> {
        self.close_idle();
        if self.session.as_ref().is_some_and(|s| s.client.is_closed()) {
            self.session = None;
        }
        if self.session.is_none() {
            self.session = Some(timeout(self.timeout, self.connect()).await??);
        }
        Ok(&mut self.session.as_mut().expect("connected session").client)
    }

    async fn connect(&self) -> Result<Session> {
        let session = if let Some(tls) = &self.tls {
            let (client, connection) = self.config.connect(tls.clone()).await?;
            Session {
                client,
                driver: tokio::spawn(async move {
                    let _ = connection.await;
                }),
            }
        } else {
            let (client, connection) = self.config.connect(NoTls).await?;
            Session {
                client,
                driver: tokio::spawn(async move {
                    let _ = connection.await;
                }),
            }
        };
        if let Some(schema) = &self.schema {
            session.client.query_one(
                "SELECT pg_catalog.set_config('search_path', pg_catalog.quote_ident($1), false)",
                &[schema],
            ).await?;
        }
        if self.limit_statements {
            let limit = self.timeout.as_millis().clamp(1, i32::MAX as u128);
            session
                .client
                .batch_execute(&format!("SET statement_timeout = {limit}"))
                .await?;
        }
        Ok(session)
    }

    pub(super) async fn probe(&mut self) -> Result<()> {
        let deadline = self.timeout;
        let result = async {
            let client = self.client().await?;
            timeout(deadline, client.simple_query("SELECT 1")).await??;
            Ok(())
        }
        .await;
        self.finish(result.is_ok());
        result
    }
}

fn build_tls(
    verify: bool,
    identity: Option<TlsIdentity>,
    trust: Option<&ClientTrust>,
    prefix: &str,
) -> Result<MakeTlsConnector> {
    let mut tls = SslConnector::builder(SslMethod::tls_client())?;
    if let Some(policy) = trust.and_then(|trust| trust.policy.as_ref()) {
        policy.apply(&mut tls)?;
    }
    if verify {
        let trust = ClientTrust::resolve(trust).map_err(anyhow::Error::msg)?;
        tls.set_cert_store(trust.store()?);
        if let Some(depth) = trust.depth {
            tls.set_verify_depth(depth);
        }
    } else {
        tls.set_verify(SslVerifyMode::NONE);
    }
    if let Some(identity) = identity {
        let pair = identity.load(&format!("{prefix}_ssl"))?;
        tls.set_certificate(&pair.leaf)?;
        for cert in pair.chain {
            tls.add_extra_chain_cert(cert)?;
        }
        tls.set_private_key(&pair.key)?;
        tls.check_private_key()?;
    }
    let mut connector = MakeTlsConnector::new(tls.build());
    connector.set_callback(move |config, _| {
        config.set_verify_hostname(verify);
        Ok(())
    });
    Ok(connector)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn postgres_tls_is_required_when_enabled() {
        for (ssl, ssl_required, expected) in [
            (false, false, SslMode::Disable),
            (true, false, SslMode::Require),
            (false, true, SslMode::Require),
        ] {
            let endpoint = Endpoint::new(
                PostgresEndpoint {
                    host: "127.0.0.1".into(),
                    port: 5432,
                    user: "kong".into(),
                    database: "kong".into(),
                    password: None,
                    schema: None,
                    ssl,
                    ssl_verify: false,
                    ssl_required,
                    identity: None,
                    timeout: Duration::from_secs(5),
                    idle_timeout: None,
                    max_queries: None,
                },
                None,
                "pg",
            )
            .unwrap();
            assert_eq!(endpoint.config.get_ssl_mode(), expected);
            assert_eq!(endpoint.tls.is_some(), expected == SslMode::Require);
        }
    }
}
