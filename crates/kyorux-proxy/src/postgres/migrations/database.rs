use std::time::Duration;

use anyhow::{Context, Result};
use tokio::time::{Instant, sleep, timeout};
use tokio_postgres::error::SqlState;
use tokio_postgres::types::ToSql;
use tokio_postgres::{Client, Row};
use uuid::Uuid;

const SCHEMA_SETUP: &str = "
DO $$
BEGIN
    EXECUTE format('CREATE SCHEMA IF NOT EXISTS %s AUTHORIZATION CURRENT_USER',
                   current_setting('search_path'));
    EXECUTE format('GRANT ALL ON SCHEMA %s TO CURRENT_USER', current_setting('search_path'));
EXCEPTION WHEN insufficient_privilege THEN
    -- The schema may already have been created by an administrator.
END;
$$;

CREATE TABLE IF NOT EXISTS schema_meta (
    key TEXT,
    subsystem TEXT,
    last_executed TEXT,
    executed TEXT[],
    pending TEXT[],
    PRIMARY KEY (key, subsystem)
);
CREATE TABLE IF NOT EXISTS locks (
    key TEXT PRIMARY KEY,
    owner TEXT,
    ttl TIMESTAMP WITH TIME ZONE
);
CREATE INDEX IF NOT EXISTS locks_ttl_idx ON locks (ttl);
";

const SCHEMA_RESET: &str = "
DO $$
DECLARE
    schema_name TEXT := current_setting('search_path');
    tables TEXT;
BEGIN
    EXECUTE format('DROP SCHEMA IF EXISTS %s CASCADE', schema_name);
    EXECUTE format('CREATE SCHEMA IF NOT EXISTS %s AUTHORIZATION CURRENT_USER', schema_name);
    EXECUTE format('GRANT ALL ON SCHEMA %s TO CURRENT_USER', schema_name);
EXCEPTION WHEN insufficient_privilege THEN
    SELECT string_agg(format('%I.%I', table_schema, table_name), ', ')
      INTO tables
      FROM information_schema.tables
     WHERE table_schema = current_schema();
    IF tables IS NOT NULL THEN
        EXECUTE 'DROP TABLE IF EXISTS ' || tables || ' CASCADE';
    END IF;
END;
$$;
";

#[derive(Clone, Copy)]
pub(super) struct Database<'a> {
    client: &'a Client,
    timeout: Duration,
}

impl<'a> Database<'a> {
    pub(super) async fn new(client: &'a Client, timeout: Duration, schema: &str) -> Result<Self> {
        let db = Self { client, timeout };
        let milliseconds = timeout.as_millis().clamp(1, i32::MAX as u128).to_string();
        db.query(
            "SELECT set_config('search_path', quote_ident($1), false),
                    set_config('statement_timeout', $2, false)",
            &[&schema, &milliseconds],
        )
        .await?;
        Ok(db)
    }

    pub(super) async fn query(self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<Vec<Row>> {
        Ok(timeout(self.timeout, self.client.query(sql, params)).await??)
    }

    pub(super) async fn execute(self, sql: &str, params: &[&(dyn ToSql + Sync)]) -> Result<u64> {
        Ok(timeout(self.timeout, self.client.execute(sql, params)).await??)
    }

    pub(super) async fn batch(self, sql: &str) -> Result<()> {
        Ok(timeout(self.timeout, self.client.batch_execute(sql)).await??)
    }

    pub(super) async fn begin(self) -> Result<()> {
        self.batch("BEGIN").await
    }

    pub(super) async fn end(self, commit: bool) -> Result<()> {
        self.batch(if commit { "COMMIT" } else { "ROLLBACK" }).await
    }

    pub(super) async fn exists(self, name: &str) -> Result<bool> {
        // Kong checks information_schema in the configured schema. Exclude temp
        // tables and relations found through implicit search path entries.
        Ok(self
            .query(
                "SELECT EXISTS(SELECT 1 FROM information_schema.tables
                           WHERE table_schema = current_schema() AND table_name = $1)",
                &[&name],
            )
            .await?[0]
            .get(0))
    }

    async fn setup(self) -> Result<()> {
        self.batch(SCHEMA_SETUP).await
    }

    pub(super) async fn reset(self) -> Result<()> {
        self.batch(SCHEMA_RESET).await
    }

    pub(super) async fn bootstrap_mutex(self, schema: &str) -> Result<bool> {
        // Kong's row mutex is created by bootstrap. Serialize concurrent Rust
        // attempts before it exists, scoped to this database and schema.
        Ok(self
            .query(
                "SELECT pg_try_advisory_lock(hashtextextended($1, 2378475978926222621))",
                &[&schema],
            )
            .await?[0]
            .get(0))
    }

    async fn insert_lock(self, owner: &str, ttl: Duration) -> Result<bool> {
        self.batch(
            "DELETE FROM locks
              WHERE key IN (SELECT key FROM locks WHERE ttl < CURRENT_TIMESTAMP
                            FOR UPDATE SKIP LOCKED)",
        )
        .await?;
        let n = self.execute(
            "INSERT INTO locks (key, owner, ttl)
             VALUES ('migrations', $1, clock_timestamp() + $2::double precision * INTERVAL '1 second')
             ON CONFLICT DO NOTHING",
            &[&owner, &ttl.as_secs_f64()],
        ).await?;
        Ok(n == 1)
    }

    async fn pin_lock(self, owner: &str) -> Result<bool> {
        // Keep the committed row locked for the whole run. An expired TTL
        // must never let a Lua or Rust process overtake a live migration.
        Ok(!self
            .query(
                "SELECT 1 FROM locks WHERE key = 'migrations' AND owner = $1 FOR UPDATE",
                &[&owner],
            )
            .await?
            .is_empty())
    }

    pub(super) async fn release_lock(self, owner: &str) -> Result<()> {
        self.execute(
            "DELETE FROM locks WHERE key = 'migrations' AND owner = $1",
            &[&owner],
        )
        .await?;
        Ok(())
    }

    pub(super) async fn wait_for_lock(self, ttl: Duration) -> Result<()> {
        let start = Instant::now();
        let mut step = Duration::from_millis(100);
        loop {
            let remaining = ttl.saturating_sub(start.elapsed());
            if step >= remaining {
                sleep(remaining).await;
                anyhow::bail!("[PostgreSQL error] timeout");
            }
            sleep(step).await;
            let rows = self
                .query(
                    "SELECT 1 FROM locks WHERE key = 'migrations' AND ttl >= CURRENT_TIMESTAMP",
                    &[],
                )
                .await?;
            if rows.is_empty() {
                return Ok(());
            }
            step = (step * 3).min(Duration::from_secs(2));
        }
    }

    pub(super) async fn acquire(
        self,
        ttl: Duration,
        wait: bool,
        bootstrap: bool,
    ) -> Result<Option<String>> {
        let owner = Uuid::new_v4().to_string();
        self.begin().await?;
        let inserted = async {
            if bootstrap {
                self.setup().await.context("failed to bootstrap database")?;
            }
            self.insert_lock(&owner, ttl)
                .await
                .context("failed to insert cluster lock")
        }
        .await;
        let end = self.end(inserted.is_ok()).await;
        let inserted = inserted?;
        end?;
        if inserted {
            self.begin().await?;
            if self.pin_lock(&owner).await? {
                return Ok(Some(owner));
            }
            self.end(false).await?;
        }
        if wait {
            self.wait_for_lock(ttl).await?;
        }
        Ok(None)
    }
}

pub(super) fn missing_table(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<tokio_postgres::Error>()
        .and_then(tokio_postgres::Error::code)
        == Some(&SqlState::UNDEFINED_TABLE)
}
