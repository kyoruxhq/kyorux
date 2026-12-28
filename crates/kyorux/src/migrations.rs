use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::Args;
use kyorux_proxy::migrations::{self, Command, Options};

use crate::node_config::{self, Redactions};

#[derive(Args)]
#[command(after_help = "Commands: bootstrap, up, finish, list, status, reset")]
pub struct MigrationArgs {
    /// Migration command.
    command: String,
    /// Confirm reset without an interactive prompt.
    #[arg(short, long)]
    yes: bool,
    /// Suppress migration logs.
    #[arg(short, long)]
    quiet: bool,
    /// Re-run migrations already recorded in the database.
    #[arg(short, long)]
    force: bool,
    /// Database operation timeout in seconds.
    #[arg(long, value_parser = seconds)]
    db_timeout: Option<Duration>,
    /// Migration lock timeout in seconds.
    #[arg(long, default_value = "60", value_parser = seconds)]
    lock_timeout: Duration,
    /// Kong node configuration file.
    #[arg(short, long, value_name = "KONG.CONF")]
    conf: Option<PathBuf>,
    /// Kong installation prefix.
    #[arg(short, long)]
    prefix: Option<PathBuf>,
}

impl MigrationArgs {
    pub fn run(
        self,
        verbosity: crate::Verbosity,
        redactions: &mut Redactions,
    ) -> Result<u8, String> {
        let command = match self.command.as_str() {
            "bootstrap" => Command::Bootstrap,
            "up" => Command::Up,
            "finish" => Command::Finish,
            "list" => Command::List,
            "status" => Command::Status,
            "reset" => Command::Reset,
            _ => return Err(format!("No such command for migrations: {}", self.command)),
        };
        self.run_command(command, verbosity, redactions, None)
    }

    pub fn check_start(
        paths: super::kong::NodePaths,
        db_timeout: Option<Duration>,
        lock_timeout: Duration,
        run_migrations: bool,
        loaded: &kyorux_proxy::PluginSet,
        verbosity: crate::Verbosity,
        redactions: &mut Redactions,
    ) -> Result<u8, String> {
        Self {
            command: String::new(),
            yes: false,
            quiet: !run_migrations,
            force: false,
            db_timeout,
            lock_timeout,
            conf: paths.conf,
            prefix: paths.prefix,
        }
        .run_command(
            Command::CheckStart { run_migrations },
            verbosity,
            redactions,
            Some(loaded),
        )
    }

    fn run_command(
        self,
        command: Command,
        verbosity: crate::Verbosity,
        redactions: &mut Redactions,
        loaded: Option<&kyorux_proxy::PluginSet>,
    ) -> Result<u8, String> {
        let (primary, trust, plugins) = node_config::migration_settings(
            self.conf.as_deref(),
            self.prefix.as_deref(),
            self.db_timeout,
            redactions,
            loaded,
        )?;
        let options = Options {
            command,
            plugins,
            force: self.force,
            yes: self.yes,
            quiet: self.quiet,
            lock_timeout: self.lock_timeout,
            verbose: verbosity.verbose,
            debug: verbosity.debug,
        };
        migrations::run(options, primary, Some(&trust)).map_err(|error| format!("{error:#}"))
    }
}

pub fn seconds(value: &str) -> Result<Duration, String> {
    value
        .parse::<f64>()
        .ok()
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .filter(|value| Instant::now().checked_add(*value).is_some())
        .ok_or_else(|| "expected a non-negative number of seconds".to_owned())
}
