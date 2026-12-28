use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use anyhow::{Context, Result};
use lru::LruCache;
use tokio::time::{Instant, timeout};
use tokio_postgres::Client;
use uuid::Uuid;

// Manual health and purge events update peer state independently of config revisions.
const POLL: &str = "
    SELECT id, extract(epoch FROM at)::float8, extract(epoch FROM nbf)::float8,
           CASE WHEN channel IN ('balancer:post_health', 'proxy-cache:purge') THEN data END, node_id, channel
      FROM cluster_events
     WHERE channel IN ('invalidations', 'invalidations_kong_core_db_cache',
                       'balancer:upstreams', 'balancer:targets', 'balancer:post_health',
                       'clustering:push_config', 'proxy-cache:purge')
       AND (channel = 'invalidations' AND data LIKE 'oauth2_tokens:%') IS NOT TRUE
       AND at > to_timestamp($1) AND at <= to_timestamp($2)
       AND ($4::uuid IS NULL OR (at, id) > (to_timestamp($3), $4))
     ORDER BY at, id
     LIMIT 1000";

pub(super) struct Events {
    at: Option<f64>,
    seen: LruCache<Uuid, f64>,
    seen_limit: usize,
    pending: BTreeSet<Instant>,
    packets: BTreeMap<Instant, Vec<(String, String)>>,
}

impl Events {
    pub(super) fn with_capacity(bytes: usize) -> Self {
        let entry_bytes = 160 + std::mem::size_of::<(Uuid, f64)>();
        Self {
            at: None,
            seen: LruCache::unbounded(),
            seen_limit: (bytes / entry_bytes).max(1),
            pending: BTreeSet::new(),
            packets: BTreeMap::new(),
        }
    }

    pub(super) async fn poll(
        &mut self,
        client: &Client,
        limit: Duration,
        propagation: Duration,
        local_node: Uuid,
    ) -> Result<()> {
        let now: f64 = timeout(
            limit,
            client.query_one_scalar(
                "SELECT extract(epoch FROM CURRENT_TIMESTAMP(3))::float8",
                &[],
            ),
        )
        .await??;
        let sampled = Instant::now();
        // Kyorux overlaps by at least one second to catch rows that
        // timestamped before the previous poll but committed after it.
        let lower = *self.at.get_or_insert(now) - propagation.as_secs_f64().max(1.0) - 0.001;
        self.seen.retain(|_, at| *at > lower);
        let mut last_time = lower;
        let mut last_id: Option<Uuid> = None;
        let statement = timeout(limit, client.prepare(POLL)).await??;
        loop {
            let rows = timeout(
                limit,
                client.query(&statement, &[&lower, &now, &last_time, &last_id]),
            )
            .await??;
            let count = rows.len();
            for row in rows {
                let id = row.try_get(0)?;
                let at = row.try_get(1)?;
                let nbf: Option<f64> = row.try_get(2)?;
                if self.seen.put(id, at).is_none() {
                    if self.seen.len() > self.seen_limit {
                        self.seen.pop_lru();
                    }
                    let due = super::deadline(sampled, nbf.unwrap_or(now) - now)
                        .context("cluster_events.nbf: timestamp outside the supported range")?;
                    if let Some(packet) = row.try_get::<_, Option<String>>(3)? {
                        if row.try_get::<_, Uuid>(4)? != local_node {
                            self.packets
                                .entry(due)
                                .or_default()
                                .push((row.try_get(5)?, packet));
                        }
                    } else {
                        self.pending.insert(due);
                    }
                }
                last_time = at;
                last_id = Some(id);
            }
            if count < 1000 {
                break;
            }
        }
        // Like Kong, leave the cursor in place if nothing was returned.
        if last_id.is_some() {
            self.at = Some(now);
        }
        Ok(())
    }

    pub(super) fn next(&self) -> Option<Instant> {
        self.pending.first().copied()
    }

    pub(super) fn take_due(&mut self, now: Instant) -> bool {
        let mut due = false;
        while self.next().is_some_and(|at| at <= now) {
            self.pending.pop_first();
            due = true;
        }
        due
    }

    pub(super) fn next_packet(&self) -> Option<Instant> {
        self.packets.first_key_value().map(|(due, _)| *due)
    }

    pub(super) fn take_packets(&mut self, now: Instant) -> Vec<(String, String)> {
        let mut packets = Vec::new();
        while self.next_packet().is_some_and(|due| due <= now) {
            packets.extend(self.packets.pop_first().expect("due event").1);
        }
        packets
    }
}
