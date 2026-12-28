//! Kong PostgreSQL migration commands and schema metadata.

mod actions;
mod catalog;
mod database;
mod status;

use std::collections::BTreeSet;
use std::io::{self, IsTerminal, Write};
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use serde::ser::Serializer;
use tokio::time::timeout;
use uuid::Uuid;

use self::actions::Action;
use self::catalog::SUBSYSTEMS;
use self::database::{Database, missing_table};
use self::status::{Groups, State};
use super::connection::{Endpoint, PostgresEndpoint};
use kyorux_pdk::ClientTrust;

const NOT_LEADER: &str = "aborted: another node is performing database changes";
const NEEDS_BOOTSTRAP: &str = "Database needs bootstrapping or is older than Kong 1.0.\n\n\
    To start a new installation from scratch, run 'kong migrations bootstrap'.\n\n\
    To migrate from a version older than 1.0, migrated to Kong 1.5.0 first. \n\
    If you still have 'apis' entities, you can convert them to Routes and Services\n\
    using the 'kong migrations migrate-apis' command in Kong 1.5.0.\n\n";
const RUN_UP: &str = "New migrations available; run 'kong migrations up' to proceed";
const RUN_FINISH: &str = "Database has pending migrations; run 'kong migrations finish'";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Command {
    Bootstrap,
    Up,
    Finish,
    List,
    Status,
    Reset,
    CheckStart { run_migrations: bool },
}

pub struct Options {
    pub command: Command,
    pub plugins: BTreeSet<String>,
    pub force: bool,
    pub yes: bool,
    pub quiet: bool,
    pub lock_timeout: Duration,
    pub verbose: bool,
    pub debug: bool,
}

struct Subsystem {
    name: &'static str,
    namespace: &'static str,
    migrations: &'static [Migration],
}

struct Migration {
    name: &'static str,
    up: Step,
    teardown: Option<Step>,
}

impl Serialize for Migration {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.name)
    }
}

struct Step {
    sql: &'static str,
    action: Option<Action>,
}

impl Step {
    async fn run(&self, db: Database<'_>, subsystem: &str) -> Result<()> {
        if self.sql.contains("RUST_WORKSPACE_UUID") || self.sql.contains("RUST_CLUSTER_UUID") {
            let sql = self
                .sql
                .replace("RUST_WORKSPACE_UUID", &Uuid::new_v4().to_string())
                .replace("RUST_CLUSTER_UUID", &Uuid::new_v4().to_string());
            db.batch(&sql).await?;
        } else if !self.sql.is_empty() {
            db.batch(self.sql).await?;
        }
        if let Some(action) = self.action {
            action.run(db, subsystem).await?;
        }
        Ok(())
    }
}

pub fn run(
    options: Options,
    primary: Option<PostgresEndpoint>,
    trust: Option<&ClientTrust>,
) -> Result<u8> {
    let subsystems: Vec<_> = SUBSYSTEMS
        .iter()
        .filter(|subsystem| subsystem.name == "core" || options.plugins.contains(subsystem.name))
        .collect();
    let Some(primary) = primary else {
        return options.off(State::off(&subsystems));
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime
        .block_on(options.postgres(primary, trust, &subsystems))
        .map_err(describe)
}

pub(super) fn describe(error: anyhow::Error) -> anyhow::Error {
    if let Some(pg) = error.downcast_ref::<tokio_postgres::Error>() {
        if let Some(pg) = pg.as_db_error() {
            return anyhow::anyhow!("[PostgreSQL error] {error:#}: {}", pg.message());
        }
        return anyhow::anyhow!("[PostgreSQL error] {error:#}");
    }
    error
}

impl Options {
    fn log(&self, message: impl std::fmt::Display) {
        if !self.quiet {
            println!("{message}");
        }
    }

    fn detail(&self, message: impl std::fmt::Display) {
        if self.verbose || self.debug {
            self.log(message);
        }
    }

    fn confirm_reset(&self, needs_bootstrap: bool) -> Result<bool> {
        if self.yes {
            return Ok(true);
        }
        let stdin = io::stdin();
        if !stdin.is_terminal() {
            bail!("not a tty: invoke 'reset' non-interactively with the --yes flag");
        }
        if needs_bootstrap {
            return Ok(true);
        }
        for _ in 0..3 {
            print!("> Are you sure? This operation is irreversible. [y/n] ");
            io::stdout().flush()?;
            let mut answer = String::new();
            if stdin.read_line(&mut answer)? == 0 {
                break;
            }
            match answer.trim_end_matches(['\r', '\n']) {
                "y" | "Y" | "yes" | "YES" => return Ok(true),
                "n" | "N" | "no" | "NO" => break,
                _ => {}
            }
        }
        self.log("cancelled");
        Ok(false)
    }

    fn list(&self, state: &State) -> u8 {
        if state.needs_bootstrap {
            self.log(NEEDS_BOOTSTRAP);
            return 3;
        }
        let mut separator = "";
        for (header, group) in [
            ("Executed migrations", &state.executed_migrations),
            ("Pending migrations", &state.pending_migrations),
            ("New migrations available", &state.new_migrations),
        ] {
            if !group.is_empty() {
                self.log(format_args!("{separator}{header}:\n{group}"));
                separator = "\n";
            }
        }
        if !state.pending_migrations.is_empty() {
            if state.new_migrations.is_empty() {
                self.log("\nRun 'kong migrations finish' when ready");
            } else {
                self.log("");
                if !self.quiet {
                    eprintln!(
                        "Database has pending migrations from a previous upgrade, and new migrations from this upgrade (version 3.9.4)"
                    );
                }
                self.log("\nRun 'kong migrations finish' when ready to complete pending migrations (postgres database will be incompatible with the previous Kong version)");
            }
            return 4;
        }
        if !state.new_migrations.is_empty() {
            self.log("\nRun 'kong migrations up' to proceed");
            return 5;
        }
        0
    }

    fn off(&self, state: State) -> Result<u8> {
        match self.command {
            Command::CheckStart { .. } => {}
            Command::List => return Ok(self.list(&state)),
            Command::Status => println!("{}", serde_json::to_string(&state)?),
            Command::Bootstrap => {
                if self.force {
                    self.log("Resetting database...");
                    self.log("Database successfully reset");
                }
                self.log("Database already bootstrapped");
            }
            Command::Up | Command::Finish if self.force => {
                bail!("[off error] missing off strategy for migration '000_base'");
            }
            Command::Up => self.log("Database is already up-to-date"),
            Command::Finish => self.log("No pending migrations to finish"),
            Command::Reset => {
                if self.confirm_reset(false)? {
                    self.log("Resetting database...");
                    self.log("Database successfully reset");
                }
            }
        }
        Ok(0)
    }

    async fn postgres(
        &self,
        mut primary: PostgresEndpoint,
        trust: Option<&ClientTrust>,
        subsystems: &[&Subsystem],
    ) -> Result<u8> {
        let name = primary.database.clone();
        let db_timeout = primary.timeout;
        let schema = primary.schema.clone();
        primary.idle_timeout = None;
        let mut endpoint = Endpoint::new(primary, trust, "pg")?;
        let mut worker = endpoint.disconnected();
        let client = endpoint
            .client()
            .await
            .context("failed to connect to PostgreSQL")?;
        let schema = match schema {
            Some(schema) => schema,
            None => timeout(
                db_timeout,
                client.query_one("SELECT COALESCE(current_schema()::text, 'public')", &[]),
            )
            .await??
            .get(0),
        };
        let db = Database::new(client, db_timeout, &schema).await?;
        self.detail("retrieving database schema state...");
        let state = State::load(db, subsystems).await?;
        let command = match self.command {
            Command::CheckStart { run_migrations } => {
                if state.needs_bootstrap {
                    bail!("{NEEDS_BOOTSTRAP}");
                }
                if state.new_migrations.is_empty() {
                    return Ok(0);
                }
                if !run_migrations {
                    bail!("{RUN_UP}");
                }
                Command::Up
            }
            command => command,
        };
        match command {
            Command::List => return Ok(self.list(&state)),
            Command::Status => {
                println!("{}", serde_json::to_string(&state)?);
                return Ok(0);
            }
            Command::Reset => {
                if !self.confirm_reset(state.needs_bootstrap)? {
                    return Ok(0);
                }
                return Ok(u8::from(!self.reset(db, &state).await?));
            }
            Command::Up | Command::Finish if state.needs_bootstrap => {
                bail!("Cannot run migrations: {NEEDS_BOOTSTRAP}");
            }
            Command::Up if !self.force && !state.pending_migrations.is_empty() => {
                bail!("{RUN_FINISH}");
            }
            _ => {}
        }

        let owner = if command == Command::Bootstrap {
            if !db.bootstrap_mutex(&schema).await? {
                self.log(NOT_LEADER);
                return Ok(0);
            }
            let mut state = State::load(db, subsystems).await?;
            if self.force && self.reset(db, &state).await? {
                state = State::load(db, subsystems).await?;
            }
            if !state.needs_bootstrap {
                self.log("Database already bootstrapped");
                return Ok(0);
            }
            self.log("Bootstrapping database...");
            db.acquire(self.lock_timeout, false, true).await?
        } else {
            db.acquire(self.lock_timeout, self.command == Command::Up, false)
                .await?
        };

        let Some(owner) = owner else {
            self.log(NOT_LEADER);
            return Ok(0);
        };
        let result = async {
            let client = worker.client().await?;
            let worker = Database::new(client, db_timeout, &schema).await?;
            let state = State::load(worker, subsystems).await?;
            match command {
                Command::Bootstrap => {
                    self.migrate(worker, &name, &state.new_migrations, Phase::Both)
                        .await?;
                    self.log("Database is up-to-date");
                    Ok(())
                }
                Command::Up => self.up(worker, &name, state, subsystems).await,
                Command::Finish => self.finish(worker, &name, state, subsystems).await,
                _ => unreachable!(),
            }
        }
        .await;
        drop(worker);

        let release = async {
            db.release_lock(&owner).await?;
            db.end(true).await
        }
        .await;
        result.and(release)?;
        Ok(0)
    }

    async fn reset(&self, db: Database<'_>, state: &State) -> Result<bool> {
        if state.needs_bootstrap {
            self.log("Database not bootstrapped, nothing to reset");
            return Ok(false);
        }
        match db.acquire(self.lock_timeout, false, false).await {
            Ok(Some(_)) => {}
            Ok(None) => {
                self.log(NOT_LEADER);
                return Ok(false);
            }
            Err(error) if missing_table(&error) => {
                if !self.quiet {
                    eprintln!(
                        "[PostgreSQL error] failed to insert cluster lock: relation \"locks\" does not exist - retrying without cluster lock"
                    );
                }
                db.begin().await?;
            }
            Err(error) => return Err(error),
        }
        self.log("Resetting database...");
        let result = db.reset().await;
        db.end(result.is_ok()).await?;
        result?;
        self.log("Database successfully reset");
        Ok(true)
    }

    async fn up(
        &self,
        db: Database<'_>,
        name: &str,
        mut state: State,
        subsystems: &[&Subsystem],
    ) -> Result<()> {
        if !self.force && !state.pending_migrations.is_empty() {
            bail!("{RUN_FINISH}");
        }
        if self.force && !state.executed_migrations.is_empty() {
            if self.debug {
                self.log(format_args!(
                    "forcing re-execution of these migrations:\n{}",
                    state.executed_migrations
                ));
            }
            self.migrate(
                db,
                name,
                &state.executed_migrations,
                Phase::Replay(&state.pending_migrations),
            )
            .await?;
            state = State::load(db, subsystems).await?;
            if !state.pending_migrations.is_empty() {
                self.log(format_args!("\n{RUN_FINISH} when ready"));
                return Ok(());
            }
        }
        if state.new_migrations.is_empty() {
            if !self.force {
                self.log("Database is already up-to-date");
            }
        } else {
            self.migrate(db, name, &state.new_migrations, Phase::Up)
                .await?;
            if !State::load(db, subsystems)
                .await?
                .pending_migrations
                .is_empty()
            {
                self.log(format_args!("\n{RUN_FINISH} when ready"));
            }
        }
        Ok(())
    }

    async fn finish(
        &self,
        db: Database<'_>,
        name: &str,
        mut state: State,
        subsystems: &[&Subsystem],
    ) -> Result<()> {
        if self.force && !state.executed_migrations.is_empty() {
            self.migrate(db, name, &state.executed_migrations, Phase::Both)
                .await?;
            state = State::load(db, subsystems).await?;
        }
        if !state.pending_migrations.is_empty() {
            self.migrate(db, name, &state.pending_migrations, Phase::Finish)
                .await?;
            state = State::load(db, subsystems).await?;
        }
        if !state.new_migrations.is_empty() {
            self.log(format_args!("\n{RUN_UP}"));
        } else if !self.force && state.pending_migrations.is_empty() {
            self.log("No pending migrations to finish");
        }
        Ok(())
    }

    async fn migrate(
        &self,
        db: Database<'_>,
        name: &str,
        groups: &Groups,
        phase: Phase<'_>,
    ) -> Result<()> {
        let mut processed = 0;
        let mut pending = 0usize;
        for group in &groups.0 {
            self.log(format_args!(
                "migrating {} on database '{name}'...",
                group.subsystem
            ));
            for migration in &group.migrations {
                if self.debug {
                    self.log(format_args!("running migration: {}", migration.name));
                }
                if !matches!(phase, Phase::Finish) {
                    pending += usize::from(migration.teardown.is_some());
                    apply(
                        db,
                        group.subsystem,
                        migration.name,
                        &migration.up,
                        if migration.teardown.is_some() {
                            Record::Pending
                        } else {
                            Record::Executed
                        },
                    )
                    .await?;
                }
                if let Some(teardown) = &migration.teardown
                    && phase.tears_down(group.subsystem, migration.name)
                {
                    apply(
                        db,
                        group.subsystem,
                        migration.name,
                        teardown,
                        Record::Teardown,
                    )
                    .await?;
                    pending = pending.saturating_sub(1);
                }
                let state = if migration.teardown.is_some() && matches!(phase, Phase::Up) {
                    "pending"
                } else {
                    "executed"
                };
                self.log(format_args!(
                    "{} migrated up to: {} ({state})",
                    group.subsystem, migration.name
                ));
                processed += 1;
            }
        }
        let plural = if processed > 1 { "s" } else { "" };
        self.log(format_args!("{processed} migration{plural} processed"));
        if processed > pending {
            self.log(format_args!("{} executed", processed - pending));
        }
        if pending > 0 {
            self.log(format_args!("{pending} pending"));
        }
        Ok(())
    }
}

enum Phase<'a> {
    Up,
    Finish,
    Both,
    Replay(&'a Groups),
}

impl Phase<'_> {
    fn tears_down(&self, subsystem: &str, name: &str) -> bool {
        match self {
            Self::Up => false,
            Self::Finish | Self::Both => true,
            Self::Replay(pending) => !pending.0.iter().any(|group| {
                group.subsystem == subsystem
                    && group
                        .migrations
                        .iter()
                        .any(|migration| migration.name == name)
            }),
        }
    }
}

enum Record {
    Executed,
    Pending,
    Teardown,
}

async fn apply(
    db: Database<'_>,
    subsystem: &str,
    name: &str,
    step: &Step,
    state: Record,
) -> Result<()> {
    let (phase, sql) = match state {
        Record::Pending => ("up", "
            INSERT INTO schema_meta (key, subsystem, pending)
            VALUES ('schema_meta', $1, ARRAY[$2::text])
            ON CONFLICT (key, subsystem) DO UPDATE SET pending = array_append(schema_meta.pending, $2)"),
        Record::Executed => ("up", "
            INSERT INTO schema_meta (key, subsystem, last_executed, executed)
            VALUES ('schema_meta', $1, $2, ARRAY[$2::text])
            ON CONFLICT (key, subsystem) DO UPDATE
                SET last_executed = EXCLUDED.last_executed, executed = array_append(schema_meta.executed, $2)"),
        Record::Teardown => ("teardown", "
            INSERT INTO schema_meta (key, subsystem, last_executed, executed)
            VALUES ('schema_meta', $1, $2, ARRAY[$2::text])
            ON CONFLICT (key, subsystem) DO UPDATE
                SET last_executed = EXCLUDED.last_executed, executed = array_append(schema_meta.executed, $2),
                    pending = array_remove(COALESCE(schema_meta.pending, ARRAY[]::text[]), $2)"),
    };
    db.begin().await?;
    let result = async {
        step.run(db, subsystem)
            .await
            .with_context(|| format!("failed to run migration '{name}' {phase}"))?;
        db.execute(sql, &[&subsystem, &name])
            .await
            .with_context(|| format!("failed to record migration '{name}'"))?;
        Ok::<(), anyhow::Error>(())
    }
    .await;
    let end = db.end(result.is_ok()).await;
    result.and(end)
}
