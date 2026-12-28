mod connection;
mod counters;
mod data_planes;
pub mod declarative;
mod entities;
mod events;
pub mod migrations;
mod oauth2;
pub(crate) use counters::CounterStore;
pub(crate) use data_planes::{DataPlanes, Peer};
pub(crate) use oauth2::{
    AccessToken, AuthorizationCode, ClientApp, OAuth2Store, RefreshToken, TokenGrant, TokenSource,
    token_cache_key,
};
mod write;
pub(crate) use write::Write;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, Result};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::{ServiceReadyNotifier, background::BackgroundService};
use tokio::time::{Instant, sleep_until, timeout};

use crate::reload::Reload;

use connection::Endpoint;
use entities::Entities;
pub(crate) use entities::supported;
use events::Events;

pub use connection::PostgresEndpoint;

pub struct PostgresOptions {
    pub primary: PostgresEndpoint,
    pub readiness_timeout: Duration,
    pub replica: Option<PostgresEndpoint>,
    pub frequency: Duration,
    pub propagation: Duration,
    pub cache_ttl: Duration,
}

pub(crate) struct Postgres {
    reader: Mutex<Option<Reader>>,
    reload: Arc<Reload>,
}

// Queue probes on the existing primary reader. This reuses its connection and
// serializes admission with writes and polling, including time spent waiting.
struct Probe {
    deadline: Instant,
    reply: tokio::sync::oneshot::Sender<bool>,
}

pub(crate) struct Readiness {
    budget: Duration,
    probes: tokio::sync::mpsc::Sender<Probe>,
    cached: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

impl Readiness {
    pub(crate) async fn check(&self) -> bool {
        let deadline = Instant::now() + self.budget;
        let Ok(mut cached) = tokio::time::timeout_at(deadline, self.cached.lock()).await else {
            return false;
        };
        if let Some((at, ok)) = *cached
            && at.elapsed() < Duration::from_secs(1)
        {
            return ok;
        }
        let (reply, result) = tokio::sync::oneshot::channel();
        let ok = self.probes.try_send(Probe { deadline, reply }).is_ok()
            && matches!(
                tokio::time::timeout_at(deadline, result).await,
                Ok(Ok(true))
            );
        *cached = Some((Instant::now(), ok));
        ok
    }
}

struct Reader {
    probes: tokio::sync::mpsc::Receiver<Probe>,
    writes: tokio::sync::mpsc::Receiver<Write>,
    primary: Endpoint,
    replica: Option<Endpoint>,
    replica_fence: Option<ReplicaFence>,
    frequency: Duration,
    propagation: Duration,
    cache_ttl: Duration,
}

enum ReplicaFence {
    Capture,
    Replay(String),
}

const TTL_CLEANUP_INTERVAL: Duration = Duration::from_secs(300);

impl Postgres {
    pub(crate) fn new(
        options: PostgresOptions,
        reload: Arc<Reload>,
        cp: Option<&crate::ControlPlaneOptions>,
    ) -> Result<Self> {
        let trust = reload.settings.pdk.tls.as_deref();
        let (sender, writes) = tokio::sync::mpsc::channel(32);
        reload.writes.set(sender).expect("one database writer");
        let primary = Endpoint::new(options.primary, trust, "pg")?;
        if let Some(cp) = cp {
            let peers = DataPlanes::new(primary.disconnected(), cp.purge_delay);
            assert!(
                reload.data_planes.set(peers).is_ok(),
                "one cluster status store"
            );
        }
        if reload.plugin_loaded("oauth2") {
            let store = OAuth2Store::new(
                primary.disconnected(),
                reload.metrics.node_id(),
                options.propagation,
            );
            assert!(
                reload.oauth2.set(Arc::new(store)).is_ok(),
                "one OAuth2 store"
            );
        }
        let replica = options
            .replica
            .map(|options| Endpoint::new(options, trust, "pg_ro"))
            .transpose()?;
        if reload.plugin_loaded("rate-limiting") || reload.plugin_loaded("response-ratelimiting") {
            let store = CounterStore::new(replica.as_ref().unwrap_or(&primary), &primary);
            assert!(
                reload.counters.set(Arc::new(store)).is_ok(),
                "one counter store"
            );
        }
        let (sender, probes) = tokio::sync::mpsc::channel(1);
        if !options.readiness_timeout.is_zero() {
            let readiness = Readiness {
                budget: options.readiness_timeout,
                probes: sender,
                cached: Default::default(),
            };
            assert!(reload.readiness.set(readiness).is_ok());
        }
        let reader = Reader {
            probes,
            writes,
            primary,
            replica,
            replica_fence: None,
            frequency: options.frequency.max(Duration::from_millis(1)),
            propagation: options.propagation,
            cache_ttl: options.cache_ttl,
        };
        Ok(Self {
            reader: Mutex::new(Some(reader)),
            reload,
        })
    }
}

#[async_trait::async_trait]
impl BackgroundService for Postgres {
    async fn start_with_ready_notifier(
        &self,
        mut shutdown: ShutdownWatch,
        ready: ServiceReadyNotifier,
    ) {
        let reader = self
            .reader
            .lock()
            .unwrap()
            .take()
            .expect("one PostgreSQL reader");
        tokio::select! {
            () = reader.run(self.reload.clone(), ready) => {},
            _ = shutdown.changed() => {},
        }
    }
}

impl Reader {
    fn read_endpoint(&mut self) -> &mut Endpoint {
        if self.replica_fence.is_none()
            && let Some(replica) = &mut self.replica
        {
            return replica;
        }
        &mut self.primary
    }

    async fn advance_replica_fence(&mut self) -> Result<()> {
        let Some(replica) = &mut self.replica else {
            return Ok(());
        };
        if matches!(self.replica_fence, Some(ReplicaFence::Capture)) {
            // Sample after COMMIT so a read-only connection cannot publish
            // data from before a successful Admin write.
            let limit = self.primary.timeout;
            let lsn = timeout(
                limit,
                self.primary
                    .client()
                    .await?
                    .query_one_scalar("SELECT pg_catalog.pg_current_wal_insert_lsn()::text", &[]),
            )
            .await??;
            self.replica_fence = Some(ReplicaFence::Replay(lsn));
        }
        if let Some(ReplicaFence::Replay(lsn)) = &self.replica_fence {
            let limit = replica.timeout;
            let result: Result<bool> = async {
                Ok(timeout(
                    limit,
                    replica.client().await?.query_one_scalar(
                        "SELECT COALESCE((CASE WHEN pg_catalog.pg_is_in_recovery()
                            THEN pg_catalog.pg_last_wal_replay_lsn()
                            ELSE pg_catalog.pg_current_wal_insert_lsn()
                        END) >= $1::text::pg_lsn, false)",
                        &[lsn],
                    ),
                )
                .await??)
            }
            .await;
            replica.finish(result.is_ok());
            if result? {
                self.replica_fence = None;
            }
        }
        Ok(())
    }

    async fn poll(&mut self, events: &mut Events, reload: &Reload) -> Result<()> {
        let status = self.primary.probe().await;
        reload.set_database_reachable(status.is_ok());
        if self.replica_fence.is_some() && self.advance_replica_fence().await.is_err() {
            tracing::debug!("could not check PostgreSQL replica replay position");
        }
        if self.replica.is_none() {
            status.context("failed to connect to PostgreSQL")?;
        } else if let Err(error) = status {
            tracing::error!(error = %format_args!("{error:#}"), "failed to connect to PostgreSQL primary");
        }
        let propagation = self.propagation;
        let endpoint = self.read_endpoint();
        let limit = endpoint.timeout;
        let result = async {
            events
                .poll(
                    endpoint.client().await?,
                    limit,
                    propagation,
                    reload.metrics.node_id(),
                )
                .await
        }
        .await;
        endpoint.finish(result.is_ok());
        result.context("failed to retrieve cluster events from PostgreSQL")
    }

    async fn refresh(&mut self, reload: Arc<Reload>) -> Result<Entities> {
        let endpoint = self.read_endpoint();
        let limit = endpoint.timeout;
        let result = async { Entities::read(endpoint.client().await?, limit, &reload).await }.await;
        endpoint.finish(result.is_ok());
        activate(result?, reload).await
    }

    async fn cleanup_expired(&mut self, reload: &Reload) {
        let endpoint = &mut self.primary;
        let limit = endpoint.timeout;
        let result: Result<()> = async {
            let client = endpoint.client().await?;
            if reload.data_planes.get().is_some() {
                timeout(
                    limit,
                    client.execute(
                        "WITH expired AS (
                            SELECT ctid FROM clustering_data_planes WHERE ttl < statement_timestamp()
                            ORDER BY ttl LIMIT 50000 FOR UPDATE SKIP LOCKED
                         )
                         DELETE FROM clustering_data_planes WHERE ctid IN (TABLE expired)",
                        &[],
                    ),
                )
                .await??;
            }
            if reload.plugin_loaded("key-auth") {
                timeout(
                    limit,
                    client.execute(
                        "WITH expired AS (
                         SELECT ctid FROM keyauth_credentials WHERE ttl < statement_timestamp()
                         ORDER BY ttl LIMIT 50000 FOR UPDATE SKIP LOCKED
                     )
                     DELETE FROM keyauth_credentials WHERE ctid IN (TABLE expired)",
                        &[],
                    ),
                )
                .await??;
            }
            if reload.plugin_loaded("oauth2") {
                timeout(
                    limit,
                    client.execute(
                        "WITH codes AS (
                            SELECT ctid FROM oauth2_authorization_codes
                            WHERE ttl < statement_timestamp()
                            ORDER BY ttl LIMIT 50000 FOR UPDATE SKIP LOCKED
                         ), tokens AS (
                            SELECT ctid FROM oauth2_tokens
                            WHERE ttl < statement_timestamp()
                            ORDER BY ttl LIMIT 50000 FOR UPDATE SKIP LOCKED
                         ), deleted_codes AS (
                            DELETE FROM oauth2_authorization_codes WHERE ctid IN (TABLE codes)
                         )
                         DELETE FROM oauth2_tokens WHERE ctid IN (TABLE tokens)",
                        &[],
                    ),
                )
                .await??;
            }
            timeout(
                limit,
                client.execute(
                    "WITH expired AS (
                     SELECT ctid FROM cluster_events WHERE expire_at < statement_timestamp()
                     ORDER BY expire_at LIMIT 50000 FOR UPDATE SKIP LOCKED
                 )
                 DELETE FROM cluster_events WHERE ctid IN (TABLE expired)",
                    &[],
                ),
            )
            .await??;
            Ok(())
        }
        .await;
        endpoint.finish(result.is_ok());
        if result.is_err() {
            tracing::warn!("could not clean up expired PostgreSQL rows");
        }
    }

    async fn run(mut self, reload: Arc<Reload>, ready: ServiceReadyNotifier) {
        let mut ready = Some(ready);
        let mut cached: Option<Entities> = None;
        let mut events = Events::with_capacity(reload.dict_capacity("kong_cluster_events"));
        let mut poll_at = Instant::now();
        let mut refresh_at = None;
        let mut needs_refresh = true;
        let mut can_read = false;
        let mut cleanup_at = reload
            .admin_enabled
            .then(|| Instant::now() + TTL_CLEANUP_INTERVAL);
        loop {
            let wake = [
                Some(poll_at),
                refresh_at,
                events.next(),
                events.next_packet(),
                cleanup_at,
                cached.as_ref().and_then(Entities::next_expiration),
                self.primary.idle_deadline(),
                self.replica.as_ref().and_then(Endpoint::idle_deadline),
            ]
            .into_iter()
            .flatten()
            .min()
            .expect("poll timer");
            // A single owner orders primary writes, local publication and TTL
            // expiration. A refresh cannot publish a pre-write snapshot late.
            tokio::select! {
                biased;
                () = reload.refresh_postgres.notified() => {
                    poll_at = Instant::now();
                    needs_refresh = true;
                }
                () = sleep_until(wake) => {}
                Some(probe) = self.probes.recv() => {
                    if !probe.reply.is_closed() && probe.deadline > Instant::now() {
                        let ok = match tokio::time::timeout_at(probe.deadline, self.primary.probe()).await {
                            Ok(result) => result.is_ok(),
                            Err(_) => {
                                self.primary.finish(false);
                                false
                            }
                        };
                        let _ = probe.reply.send(ok);
                    }
                    continue;
                }
                Some(write) = self.writes.recv() => {
                    let result = write::execute(&mut self.primary, &reload, self.propagation, write).await;
                    if let Some(entities) = result {
                        cached = entities.next_expiration().is_some().then_some(entities);
                        if self.replica.is_some() {
                            self.replica_fence = Some(ReplicaFence::Capture);
                        }
                    }
                    continue;
                }
            }
            self.primary.close_idle();
            if let Some(replica) = &mut self.replica {
                replica.close_idle();
            }
            if poll_at <= Instant::now() {
                can_read = match self.poll(&mut events, &reload).await {
                    Ok(()) => true,
                    Err(error) => {
                        tracing::error!(error = %format_args!("{error:#}"), "PostgreSQL poll failed");
                        needs_refresh = true;
                        false
                    }
                };
                poll_at = Instant::now() + self.frequency;
            }
            let now = Instant::now();
            needs_refresh |= events.take_due(now);
            if refresh_at.is_some_and(|at| at <= now) {
                refresh_at = None;
                needs_refresh = true;
            }
            let expired = cached
                .as_ref()
                .and_then(Entities::next_expiration)
                .is_some_and(|at| at <= now);
            if expired {
                // Expirations already learned from PostgreSQL still take
                // effect during a connection failure or a rejected update.
                let mut old = cached.take().expect("expiring snapshot");
                old.expire(now);
                match activate(old, reload.clone()).await {
                    Ok(old) => cached = Some(old),
                    Err(error) => {
                        tracing::error!(%error, "could not expire PostgreSQL credentials")
                    }
                }
                needs_refresh = true;
            }
            if needs_refresh && can_read {
                match self.refresh(reload.clone()).await {
                    Ok(entities) => {
                        cached = entities.next_expiration().is_some().then_some(entities);
                        needs_refresh = false;
                        refresh_at =
                            (!self.cache_ttl.is_zero()).then(|| Instant::now() + self.cache_ttl);
                    }
                    Err(error) => {
                        can_read = false;
                        tracing::error!(error = %format_args!("{error:#}"), "PostgreSQL configuration refresh failed");
                    }
                }
            }
            for (channel, packet) in events.take_packets(now) {
                if channel == "proxy-cache:purge" {
                    crate::control::proxy_cache::apply_cluster(&reload, &packet).await;
                } else {
                    crate::control::health::apply_cluster(&reload, &packet).await;
                }
            }
            if cleanup_at.is_some_and(|at| at <= now) {
                self.cleanup_expired(&reload).await;
                if reload.plugin_loaded("rate-limiting")
                    && let Some(counters) = reload.counters.get()
                {
                    // A backlog of rows must not hold up this loop.
                    tokio::spawn(counters.clone().cleanup());
                }
                cleanup_at = Some(Instant::now() + TTL_CLEANUP_INTERVAL);
            }
            if let Some(ready) = ready.take() {
                ready.notify_ready();
            }
        }
    }
}

async fn activate(mut entities: Entities, reload: Arc<Reload>) -> Result<Entities> {
    tokio::task::spawn_blocking(move || {
        let _writer = reload.writer.blocking_lock();
        entities.expire(Instant::now());
        if let Some(revision) = entities.prepare(&reload).map_err(|errors| {
            for error in errors {
                tracing::error!(item = %error.path, error = %error.message, "PostgreSQL configuration rejected");
            }
            anyhow::anyhow!("could not build PostgreSQL configuration revision")
        })? {
            reload.publish(revision);
        }
        Ok(entities)
    })
    .await?
}

fn deadline(sampled: Instant, seconds: f64) -> Option<Instant> {
    sampled.checked_add(Duration::try_from_secs_f64(seconds.max(0.0)).ok()?)
}

#[cfg(test)]
mod readiness_tests {
    use super::*;

    #[tokio::test]
    async fn concurrent_callers_share_the_probe_and_cached_result() {
        let (probes, mut rx) = tokio::sync::mpsc::channel(1);
        let readiness = Readiness {
            budget: Duration::from_secs(1),
            probes,
            cached: Default::default(),
        };
        let respond = async {
            let probe = rx.recv().await.unwrap();
            probe.reply.send(true).unwrap();
        };
        let (first, second, ()) = tokio::join!(readiness.check(), readiness.check(), respond);
        assert!(first && second && readiness.check().await);
        assert!(rx.try_recv().is_err());
    }

    #[tokio::test]
    async fn queued_time_counts_against_the_probe_deadline() {
        let (probes, mut rx) = tokio::sync::mpsc::channel(1);
        let readiness = Readiness {
            budget: Duration::from_millis(10),
            probes,
            cached: Default::default(),
        };
        assert!(!readiness.check().await);
        let expired = rx.try_recv().unwrap();
        assert!(expired.reply.is_closed());
        assert!(!readiness.check().await);
        assert!(rx.try_recv().is_err());
    }
}
