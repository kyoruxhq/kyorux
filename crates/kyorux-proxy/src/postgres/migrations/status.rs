use std::collections::BTreeMap;
use std::fmt;

use anyhow::{Context, Result};
use serde::Serialize;

use super::database::Database;
use super::{Migration, Subsystem};

#[derive(Default, Serialize)]
pub(super) struct State {
    pub needs_bootstrap: bool,
    #[serde(skip_serializing_if = "Groups::is_empty")]
    pub executed_migrations: Groups,
    #[serde(skip_serializing_if = "Groups::is_empty")]
    pub pending_migrations: Groups,
    #[serde(skip_serializing_if = "Groups::is_empty")]
    pub new_migrations: Groups,
    #[serde(skip_serializing_if = "Groups::is_empty")]
    pub missing_migrations: Groups,
}

#[derive(Default, Serialize)]
#[serde(transparent)]
pub(super) struct Groups(pub Vec<Group>);

#[derive(Serialize)]
pub(super) struct Group {
    pub subsystem: &'static str,
    namespace: &'static str,
    pub migrations: Vec<&'static Migration>,
}

impl Groups {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn add(&mut self, subsystem: &Subsystem, migration: &'static Migration) {
        if let Some(group) = self
            .0
            .last_mut()
            .filter(|group| group.subsystem == subsystem.name)
        {
            group.migrations.push(migration);
        } else {
            self.0.push(Group {
                subsystem: subsystem.name,
                namespace: subsystem.namespace,
                migrations: vec![migration],
            });
        }
    }
}

impl fmt::Display for Groups {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        let width = self
            .0
            .iter()
            .map(|g| g.subsystem.len())
            .max()
            .unwrap_or_default();
        for (i, group) in self.0.iter().enumerate() {
            if i != 0 {
                writeln!(out)?;
            }
            write!(out, "{:>width$}: ", group.subsystem)?;
            for (j, migration) in group.migrations.iter().enumerate() {
                if j != 0 {
                    write!(out, ", ")?;
                }
                write!(out, "{}", migration.name)?;
            }
        }
        Ok(())
    }
}

impl State {
    pub fn off(subsystems: &[&Subsystem]) -> Self {
        let mut state = Self::default();
        for subsystem in subsystems {
            for migration in subsystem.migrations {
                state.executed_migrations.add(subsystem, migration);
            }
        }
        state
    }

    pub async fn load(db: Database<'_>, subsystems: &[&Subsystem]) -> Result<Self> {
        let needs_bootstrap = !db
            .exists("schema_meta")
            .await
            .context("failed to check schema state")?;
        let rows = if needs_bootstrap {
            Vec::new()
        } else {
            db.query(
                "SELECT subsystem, last_executed, executed, pending FROM schema_meta
                  WHERE key = 'schema_meta'",
                &[],
            )
            .await
            .context("failed to check schema state")?
        };
        let rows: BTreeMap<_, _> = rows
            .iter()
            .map(|row| (row.get::<_, &str>(0), row))
            .collect();
        let mut state = Self {
            needs_bootstrap,
            ..Self::default()
        };
        for subsystem in subsystems {
            let row = rows.get(subsystem.name);
            let last: Option<&str> = row.and_then(|row| row.get(1));
            let executed: Vec<Option<&str>> = row.and_then(|row| row.get(2)).unwrap_or_default();
            let pending: Vec<Option<&str>> = row.and_then(|row| row.get(3)).unwrap_or_default();
            for migration in subsystem.migrations {
                let name = Some(migration.name);
                let group = if executed.contains(&name) {
                    &mut state.executed_migrations
                } else if pending.contains(&name) {
                    &mut state.pending_migrations
                } else if last == name {
                    &mut state.missing_migrations
                } else {
                    &mut state.new_migrations
                };
                group.add(subsystem, migration);
            }
        }
        Ok(state)
    }
}
