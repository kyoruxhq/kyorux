//! Kong's `cluster` rate-limiting policy, shared with Lua nodes through the
//! tables that Kong's migrations create. The pools are separate from the
//! configuration reader, so limited traffic cannot delay it.
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::SystemTime;

use anyhow::Result;
use kyorux_pdk::{ClusterCounter, ClusterCounters, ClusterTable, PdkError, PdkResult};
use tokio::time::timeout;
use tokio_postgres::types::{ToSql, Type};

use super::connection::{Endpoint, Pool};

const READERS: usize = 8;
const WRITERS: usize = 4;
const MAX_PENDING: usize = 4096;
const CLEANUP_ROWS: u64 = 50_000;

const READ: &str = "SELECT coalesce((
        SELECT m.value FROM ratelimiting_metrics m
        WHERE m.identifier = $1 AND m.period = p.period AND m.period_date = to_timestamp(p.starts_at)
          AND m.service_id = $2::uuid AND m.route_id = $3::uuid
          AND (m.ttl IS NULL OR m.ttl >= CURRENT_TIMESTAMP)), 0)
    FROM unnest($4, $5) WITH ORDINALITY AS p(period, starts_at, n) ORDER BY p.n";

const READ_RESPONSE: &str = "SELECT coalesce((
        SELECT m.value FROM response_ratelimiting_metrics m
        WHERE m.identifier = $1 AND m.period = p.period AND m.period_date = to_timestamp(p.starts_at)
          AND m.service_id = $2::uuid AND m.route_id = $3::uuid), 0)
    FROM unnest($4, $5) WITH ORDINALITY AS p(period, starts_at, n) ORDER BY p.n";

// The rows are locked in period order, as in Kong's transaction, so nodes
// cannot deadlock. As in Kong, a conflict keeps the lifetime of the first charge.
const INCREMENT: &str = "INSERT INTO ratelimiting_metrics
        (identifier, period, period_date, service_id, route_id, value, ttl)
    SELECT $1, p.period, to_timestamp(p.starts_at), $2::uuid, $3::uuid, $6::integer,
           CURRENT_TIMESTAMP + p.ttl * interval '1 second'
    FROM unnest($4, $5, $7) AS p(period, starts_at, ttl)
    ON CONFLICT (identifier, period, period_date, service_id, route_id)
    DO UPDATE SET value = ratelimiting_metrics.value + EXCLUDED.value";

const INCREMENT_RESPONSE: &str = "INSERT INTO response_ratelimiting_metrics
        (identifier, period, period_date, service_id, route_id, value)
    SELECT $1, p.period, to_timestamp(p.starts_at), $2::uuid, $3::uuid, $6::integer
    FROM unnest($4, $5) AS p(period, starts_at)
    ON CONFLICT (identifier, period, period_date, service_id, route_id)
    DO UPDATE SET value = response_ratelimiting_metrics.value + EXCLUDED.value";

pub(crate) struct CounterStore {
    reads: Pool,
    writes: Pool,
    writers: usize,
    pending: Mutex<Pending>,
}

#[derive(Default)]
struct Pending {
    charges: BTreeMap<ClusterCounter, f64>,
    writers: usize,
}

impl Pending {
    /// Merges charges for the same rows, so a busy counter needs one upsert at a time.
    fn add(&mut self, counter: ClusterCounter, value: f64) -> bool {
        if self.charges.len() >= MAX_PENDING && !self.charges.contains_key(&counter) {
            return false;
        }
        // Round first. PostgreSQL rounds each of Kong's increments to an integer.
        *self.charges.entry(counter).or_default() += value.round();
        true
    }

    /// Releases the caller's writer slot under the same lock when nothing is left.
    fn next(&mut self) -> Option<(ClusterCounter, f64)> {
        let charge = self.charges.pop_first();
        if charge.is_none() {
            self.writers -= 1;
        }
        charge
    }
}

impl CounterStore {
    /// Kong reads usage from `pg_ro_host` when it is set, and always writes to the primary.
    pub(super) fn new(reader: &Endpoint, primary: &Endpoint) -> Self {
        let pool = |endpoint: &Endpoint, connections: usize| {
            let connections = connections.min(endpoint.max_queries.unwrap_or(connections));
            (Pool::new(endpoint.bounded(), connections), connections)
        };
        let (reads, _) = pool(reader, READERS);
        let (writes, writers) = pool(primary, WRITERS);
        Self {
            reads,
            writes,
            writers,
            pending: Mutex::default(),
        }
    }

    async fn query(&self, counter: &ClusterCounter) -> Result<Vec<i64>> {
        let sql = match counter.table {
            ClusterTable::RateLimiting => READ,
            ClusterTable::ResponseRateLimiting => READ_RESPONSE,
        };
        let names: Vec<_> = counter.periods.iter().map(|p| p.name.as_str()).collect();
        let starts: Vec<_> = counter.periods.iter().map(|p| p.start).collect();
        self.reads
            .run(async |db| {
                let rows = db
                    .query_typed(
                        sql,
                        &[
                            (&counter.identifier, Type::TEXT),
                            (&counter.service_id, Type::TEXT),
                            (&counter.route_id, Type::TEXT),
                            (&names, Type::TEXT_ARRAY),
                            (&starts, Type::INT8_ARRAY),
                        ],
                    )
                    .await?;
                rows.iter()
                    .map(|row| Ok(row.try_get::<_, i32>(0)?.max(0).into()))
                    .collect()
            })
            .await
    }

    async fn write(&self, counter: &ClusterCounter, value: f64) -> Result<()> {
        let names: Vec<_> = counter.periods.iter().map(|p| p.name.as_str()).collect();
        let starts: Vec<_> = counter.periods.iter().map(|p| p.start).collect();
        let ttls: Vec<_> = counter.periods.iter().map(|p| p.ttl).collect();
        self.writes
            .run(async |db| {
                let params: [(&(dyn ToSql + Sync), Type); 7] = [
                    (&counter.identifier, Type::TEXT),
                    (&counter.service_id, Type::TEXT),
                    (&counter.route_id, Type::TEXT),
                    (&names, Type::TEXT_ARRAY),
                    (&starts, Type::INT8_ARRAY),
                    (&value, Type::FLOAT8),
                    (&ttls, Type::INT8_ARRAY),
                ];
                let (sql, used) = match counter.table {
                    ClusterTable::RateLimiting => (INCREMENT, &params[..]),
                    ClusterTable::ResponseRateLimiting => (INCREMENT_RESPONSE, &params[..6]),
                };
                db.execute_typed(sql, used).await?;
                Ok(())
            })
            .await
    }

    async fn drain(self: Arc<Self>) {
        loop {
            let Some((counter, value)) = self.pending.lock().unwrap().next() else {
                return;
            };
            // The statement may have committed before a timeout, so never replay it.
            if let Err(error) = self.write(&counter, value).await {
                tracing::error!(error = %format_args!("{error:#}"), "cluster policy: could not increment postgres counter");
            }
        }
    }

    /// Deletes in batches up to one database timestamp, as Kong's cleanup timer
    /// does. The response-ratelimiting table has no expiry in Kong.
    pub(super) async fn cleanup(self: Arc<Self>) {
        let result: Result<()> = async {
            let now: SystemTime = self
                .writes
                .run(async |db| Ok(db.query_one_scalar("SELECT CURRENT_TIMESTAMP", &[]).await?))
                .await?;
            loop {
                let deleted = self
                    .writes
                    .run(async |db| {
                        Ok(db
                            .execute(
                                "WITH expired AS (
                                    SELECT ctid FROM ratelimiting_metrics WHERE ttl < $1
                                    ORDER BY ttl LIMIT 50000 FOR UPDATE SKIP LOCKED
                                 )
                                 DELETE FROM ratelimiting_metrics WHERE ctid IN (TABLE expired)",
                                &[&now],
                            )
                            .await?)
                    })
                    .await?;
                if deleted < CLEANUP_ROWS {
                    return Ok(());
                }
            }
        }
        .await;
        if let Err(error) = result {
            tracing::warn!(error = %format_args!("{error:#}"), "could not clean up expired rate-limiting counters");
        }
    }
}

#[async_trait::async_trait]
impl ClusterCounters for CounterStore {
    async fn read(&self, counter: &ClusterCounter) -> PdkResult<Vec<i64>> {
        // One budget for the pool, the connection and the query.
        timeout(self.reads.timeout(), self.query(counter))
            .await
            .unwrap_or_else(|elapsed| Err(elapsed.into()))
            .map_err(|error| PdkError::Internal(format!("PostgreSQL counter lookup: {error:#}")))
    }

    fn increment(self: Arc<Self>, counter: ClusterCounter, value: f64) {
        let mut pending = self.pending.lock().unwrap();
        if !pending.add(counter, value) {
            tracing::error!("cluster policy: increment queue is full");
            return;
        }
        if pending.writers < self.writers {
            pending.writers += 1;
            drop(pending);
            tokio::spawn(self.drain());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::postgres::PostgresEndpoint;
    use kyorux_pdk::ClusterPeriod;
    use std::time::Duration;

    fn endpoint(port: u16, max_queries: Option<usize>, timeout: Duration) -> Endpoint {
        Endpoint::new(
            PostgresEndpoint {
                host: "127.0.0.1".into(),
                port,
                user: "kong".into(),
                database: "kong".into(),
                password: Some("test".into()),
                schema: None,
                ssl: false,
                ssl_verify: false,
                ssl_required: false,
                identity: None,
                timeout,
                idle_timeout: None,
                max_queries,
            },
            None,
            "pg",
        )
        .unwrap()
    }

    fn counter(
        table: ClusterTable,
        identifier: &str,
        starts: &[(&str, i64, i64)],
    ) -> ClusterCounter {
        ClusterCounter {
            table,
            periods: starts
                .iter()
                .map(|&(name, start, ttl)| ClusterPeriod {
                    name: name.into(),
                    start,
                    ttl,
                })
                .collect(),
            identifier: identifier.into(),
            service_id: "00000000-0000-0000-0000-000000000000".into(),
            route_id: "11111111-1111-4111-8111-111111111111".into(),
        }
    }

    #[test]
    fn pending_charges_merge_round_and_stay_bounded() {
        let mut pending = Pending {
            writers: 1,
            ..Default::default()
        };
        let hot = |start| counter(ClusterTable::RateLimiting, "hot", &[("second", start, 1)]);
        for value in [1.0, 2.0, 0.4, 0.4, 0.4] {
            assert!(pending.add(hot(10), value));
        }
        assert!(pending.add(hot(9), 1.0));
        assert_eq!(pending.next(), Some((hot(9), 1.0)));
        assert_eq!(pending.next(), Some((hot(10), 3.0)));
        assert_eq!(pending.writers, 1);
        assert_eq!(pending.next(), None);
        assert_eq!(pending.writers, 0);

        for start in 0..MAX_PENDING as i64 {
            assert!(pending.add(hot(start), 1.0));
        }
        assert!(!pending.add(hot(-1), 1.0));
        assert!(pending.add(hot(0), 1.0), "existing keys still merge");
    }

    #[test]
    fn pools_respect_pg_max_concurrent_queries() {
        for (limit, expected) in [(None, WRITERS), (Some(1), 1), (Some(100), WRITERS)] {
            let endpoint = endpoint(1, limit, Duration::from_secs(1));
            assert_eq!(CounterStore::new(&endpoint, &endpoint).writers, expected);
        }
    }

    #[tokio::test]
    async fn an_unreachable_database_fails_the_lookup() {
        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        // The listener accepts through its backlog and never answers.
        let port = socket.local_addr().unwrap().port();
        let endpoint = endpoint(port, None, Duration::from_millis(500));
        let store = Arc::new(CounterStore::new(&endpoint, &endpoint));
        let row = counter(ClusterTable::RateLimiting, "id", &[("hour", 0, 3600)]);
        let began = std::time::Instant::now();
        assert!(store.read(&row).await.is_err());
        assert!(began.elapsed() < Duration::from_secs(2));
    }

    /// The vectors come from `spec/03-plugins/23-rate-limiting/02-policies_spec.lua`.
    #[tokio::test(flavor = "multi_thread")]
    #[ignore = "requires KYORUX_TEST_PG_PORT, a migrated database with user kong and password test"]
    async fn shared_tables_follow_kongs_queries() {
        let port = std::env::var("KYORUX_TEST_PG_PORT")
            .unwrap()
            .parse()
            .unwrap();
        let endpoint = endpoint(port, None, Duration::from_secs(5));
        let store = Arc::new(CounterStore::new(&endpoint, &endpoint));
        store
            .writes
            .run(async |db| {
                Ok(db
                    .batch_execute("TRUNCATE ratelimiting_metrics, response_ratelimiting_metrics")
                    .await?)
            })
            .await
            .unwrap();

        let settled = async |row: &ClusterCounter, expected: &[i64]| {
            let end = std::time::Instant::now() + Duration::from_secs(10);
            loop {
                let values = store.read(row).await.unwrap();
                if values == expected {
                    return;
                }
                assert!(
                    std::time::Instant::now() < end,
                    "{values:?} != {expected:?}"
                );
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        // Live windows, because the row lifetime counts from the insertion.
        for table in [
            ClusterTable::RateLimiting,
            ClusterTable::ResponseRateLimiting,
        ] {
            let first = counter(
                table,
                "it's \\ me",
                &[
                    ("minute", 1_424_217_600, 60),
                    ("year", 1_420_070_400, 31_536_000),
                ],
            );
            let next = counter(
                table,
                "it's \\ me",
                &[
                    ("minute", 1_424_217_660, 60),
                    ("year", 1_420_070_400, 31_536_000),
                ],
            );
            assert_eq!(store.read(&first).await.unwrap(), [0, 0]);
            for _ in 0..200 {
                store.clone().increment(first.clone(), 1.0);
                store.clone().increment(next.clone(), 1.0);
            }
            settled(&first, &[200, 400]).await;
            settled(&next, &[200, 400]).await;
            let other = ClusterCounter {
                route_id: "22222222-2222-4222-8222-222222222222".into(),
                ..first.clone()
            };
            assert_eq!(store.read(&other).await.unwrap(), [0, 0]);
            // Negative response costs lower the counter, and usage never goes below zero.
            store.clone().increment(first.clone(), -500.0);
            settled(&first, &[0, 0]).await;
        }

        // An expired row reads as zero before the cleanup removes it.
        let sql = async |statement: &str| {
            store
                .writes
                .run(async |db| Ok(db.query_one_scalar::<i64, _>(statement, &[]).await?))
                .await
                .unwrap()
        };
        let row = counter(ClusterTable::RateLimiting, "expired", &[("second", 1, 1)]);
        store.clone().increment(row.clone(), 1.0);
        settled(&row, &[1]).await;
        settled(&row, &[0]).await;
        const EXPIRED: &str =
            "SELECT count(*) FROM ratelimiting_metrics WHERE identifier = 'expired'";
        assert_eq!(sql(EXPIRED).await, 1);
        store.clone().cleanup().await;
        assert_eq!(sql(EXPIRED).await, 0);
        assert_eq!(
            sql("SELECT count(*) FROM ratelimiting_metrics").await,
            3,
            "live rows stay"
        );
    }
}
