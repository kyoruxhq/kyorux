//! Heartbeats are operational state. Never emit CRUD events or rebuild the
//! declarative revision for these writes.
use anyhow::Result;
use serde_json::{Value, json};
use tokio::sync::Mutex;
use tokio::time::timeout;
use uuid::Uuid;

use super::Endpoint;

pub(crate) struct Peer {
    pub id: Uuid,
    pub hostname: String,
    pub version: String,
    pub ip: String,
    pub expiry: i64,
    pub labels: Option<Value>,
}

pub(crate) struct DataPlanes {
    primary: Mutex<Endpoint>,
    purge_delay: f64,
}

impl DataPlanes {
    pub(super) fn new(primary: Endpoint, purge_delay: f64) -> Self {
        Self {
            primary: Mutex::new(primary),
            purge_delay,
        }
    }

    pub(crate) async fn record(
        &self,
        peer: &Peer,
        hash: &str,
        status: &str,
        last_seen: i64,
    ) -> Result<()> {
        let mut endpoint = self.primary.lock().await;
        let limit = endpoint.timeout;
        let client = endpoint.client().await?;
        let result = timeout(
            limit,
            client.execute(
                "INSERT INTO clustering_data_planes
              (id, hostname, ip, version, cert_details, labels, rpc_capabilities,
               config_hash, sync_status, last_seen, updated_at, ttl)
             VALUES ($1,$2,$3,$4,$5,$6,'{}',$7,$8,to_timestamp($9::bigint),
                     date_trunc('second', now()), now() + $10 * interval '1 second')
             ON CONFLICT (id) DO UPDATE SET
               hostname = excluded.hostname, ip = excluded.ip, version = excluded.version,
               cert_details = excluded.cert_details, labels = excluded.labels,
               rpc_capabilities = excluded.rpc_capabilities, config_hash = excluded.config_hash,
               sync_status = excluded.sync_status, last_seen = excluded.last_seen,
               updated_at = excluded.updated_at, ttl = excluded.ttl",
                &[
                    &peer.id,
                    &peer.hostname,
                    &peer.ip,
                    &peer.version,
                    &json!({"expiry_timestamp": peer.expiry}),
                    &peer.labels,
                    &hash,
                    &status,
                    &last_seen,
                    &self.purge_delay,
                ],
            ),
        )
        .await;
        endpoint.finish(matches!(result, Ok(Ok(_))));
        result??;
        Ok(())
    }

    pub(crate) async fn list(&self) -> Result<Vec<Value>> {
        let mut endpoint = self.primary.lock().await;
        let limit = endpoint.timeout;
        let result = timeout(
            limit,
            endpoint.client().await?.query(
                "SELECT (to_jsonb(dp) - 'ttl') || jsonb_build_object(
               'ttl', floor(extract(epoch FROM ttl - now()))::bigint,
               'last_seen', floor(extract(epoch FROM last_seen))::bigint,
               'updated_at', floor(extract(epoch FROM updated_at))::bigint)
             FROM clustering_data_planes dp
             WHERE ttl IS NULL OR ttl >= statement_timestamp() ORDER BY id",
                &[],
            ),
        )
        .await;
        endpoint.finish(matches!(result, Ok(Ok(_))));
        Ok(result??
            .iter()
            .map(|row| row.try_get(0))
            .collect::<Result<_, _>>()?)
    }
}
