//! Kong CLI entry points used by container images and charts.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command as ChildCommand, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use kyorux_proxy::process::{self, MAX_DRAIN_TTL, ProcessCommand, ProcessControl};
use kyorux_proxy::{ConfigSource, declarative};

use crate::migrations::{MigrationArgs, seconds};
use crate::node_config::{self, Redactions};
use crate::{NodeArgs, Verbosity, check, check_node, serve_node};

#[derive(Parser)]
#[command(name = "kong", about = "Kong-compatible Kyorux Rust gateway commands")]
struct Cli {
    #[command(flatten)]
    verbosity: Verbosity,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    DockerStart(Start),
    Start(Start),
    Restart(Start),
    Prepare {
        #[command(flatten)]
        paths: NodePaths,
        #[arg(long)]
        nginx_conf: Option<PathBuf>,
    },
    Migrations(MigrationArgs),
    Config(ConfigArgs),
    Vault(VaultArgs),
    Hybrid(HybridArgs),
    Check {
        #[arg(default_value = "/etc/kong/kong.conf")]
        conf: PathBuf,
    },
    Health(Prefix),
    Reload {
        #[command(flatten)]
        paths: NodePaths,
        #[command(flatten)]
        nginx: NginxTemplate,
    },
    Quit {
        #[command(flatten)]
        prefix: Prefix,
        #[arg(short, long, default_value = "0", allow_negative_numbers = true, value_parser = shutdown_delay)]
        wait: Duration,
        #[arg(short, long, default_value = "10", allow_negative_numbers = true, value_parser = shutdown_delay)]
        timeout: Duration,
    },
    Stop(Prefix),
    Drain {
        #[command(flatten)]
        paths: NodePaths,
        #[arg(long, default_value = "3600", value_parser = clap::value_parser!(u64).range(0..=MAX_DRAIN_TTL))]
        ttl: u64,
        #[arg(long)]
        resume: bool,
    },
    Version {
        #[arg(short, long)]
        all: bool,
    },
    Kyorux {
        #[command(subcommand)]
        command: KyoruxCommand,
    },
    Roar,
    #[command(external_subcommand)]
    Unknown(Vec<OsString>),
}

#[derive(Args)]
#[command(after_help = "Commands: init, db_import, db_export, parse")]
struct ConfigArgs {
    /// Declarative configuration command.
    command: String,
    /// Declarative file. init and db_export default to ./kong.yml.
    file: Option<PathBuf>,
    #[command(flatten)]
    paths: NodePaths,
}

#[derive(Args)]
#[command(after_help = "Commands: get")]
struct VaultArgs {
    /// Vault command.
    command: String,
    /// Reference such as env/test or {vault://env/test}.
    reference: Option<String>,
    #[command(flatten)]
    paths: NodePaths,
}

#[derive(Args)]
#[command(after_help = "Commands: gen_cert")]
struct HybridArgs {
    /// Hybrid mode command.
    command: String,
    /// Certificate and key files. Defaults to ./cluster.crt and ./cluster.key.
    files: Vec<PathBuf>,
    /// Override certificate validity duration. Defaults to 1095 days (3 years).
    #[arg(short, long, allow_negative_numbers = true)]
    days: Option<f64>,
}

#[derive(Subcommand)]
enum KyoruxCommand {
    AdminToken(AdminToken),
}

#[derive(Args)]
pub(crate) struct AdminToken {
    /// Token name shown in the audit log.
    #[arg(long, default_value = "admin")]
    name: String,
    /// Token role (ro or rw).
    #[arg(long, default_value = "rw")]
    role: String,
}

impl AdminToken {
    fn output(&self) -> Result<String, String> {
        let (token, line) = kyorux_proxy::AdminAuth::generate_token(&self.name, &self.role)?;
        Ok(format!(
            "Token (shown only once, store it in your secrets manager):\n\n  {token}\n\n\
             Add this line to kyorux_admin_auth_tokens or kyorux_admin_auth_tokens_file:\n\n  {line}\n\n\
             Use it with:  -H 'Kong-Admin-Token: <token>'\n\
             \x20       or:   deck ... --headers 'Kong-Admin-Token:<token>'"
        ))
    }

    pub(crate) fn print(&self) -> Result<u8, String> {
        println!("{}", self.output()?);
        Ok(0)
    }
}

#[derive(Args, Clone, Default)]
pub(crate) struct NodePaths {
    #[arg(short, long)]
    pub(crate) conf: Option<PathBuf>,
    #[arg(short, long)]
    pub(crate) prefix: Option<PathBuf>,
}

#[derive(Args)]
struct Prefix {
    #[arg(short, long)]
    prefix: Option<PathBuf>,
}

impl From<Prefix> for NodePaths {
    fn from(value: Prefix) -> Self {
        Self {
            prefix: value.prefix,
            ..Self::default()
        }
    }
}

#[derive(Args)]
struct NginxTemplate {
    #[arg(long)]
    nginx_conf: Option<PathBuf>,
    #[arg(long)]
    nginx_conf_flags: Option<String>,
}

impl NginxTemplate {
    fn validate(&self) -> Result<(), String> {
        if self.nginx_conf.is_some() {
            return Err("--nginx-conf is unsupported by the Rust gateway. It has no nginx: move the template's settings to kong.conf properties.".into());
        }
        if self.nginx_conf_flags.is_some() {
            return Err("--nginx-conf-flags is unsupported by the Rust gateway. It has no nginx templates: remove the option.".into());
        }
        Ok(())
    }
}

#[derive(Args)]
struct Start {
    #[command(flatten)]
    paths: NodePaths,
    #[command(flatten)]
    nginx: NginxTemplate,
    #[arg(long)]
    run_migrations: bool,
    #[arg(long, value_parser = seconds)]
    db_timeout: Option<Duration>,
    #[arg(long, default_value = "60", value_parser = seconds)]
    lock_timeout: Duration,
    #[arg(long, hide = true)]
    daemon_start_error: Option<PathBuf>,
}

pub(crate) fn run() -> Result<u8, String> {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error) => {
            error.print().map_err(|error| error.to_string())?;
            return Ok(u8::from(error.use_stderr()));
        }
    };
    let mut redactions = Redactions::default();
    cli.run(&mut redactions)
        .map_err(|error| format!("Error: {}", redactions.redact(&error)))
}

impl Cli {
    fn run(self, redactions: &mut Redactions) -> Result<u8, String> {
        match self.command {
            Command::DockerStart(start) => start.run(true, self.verbosity, redactions)?,
            Command::Start(start) => start.run(false, self.verbosity, redactions)?,
            Command::Restart(start) => {
                // A background start runs this command again in the child.
                if start.daemon_start_error.is_none() {
                    start.stop_running(redactions)?;
                }
                start.run(false, self.verbosity, redactions)?;
            }
            Command::Prepare { paths, nginx_conf } => prepare(paths, nginx_conf, redactions)?,
            Command::Migrations(args) => return args.run(self.verbosity, redactions),
            Command::Config(args) => args.run(redactions)?,
            Command::Vault(args) => args.run(redactions)?,
            Command::Hybrid(args) => args.run()?,
            Command::Check { conf } => {
                let message = format!("configuration at {} is valid", conf.display());
                let node = node_config::resolve(
                    NodeArgs {
                        conf: Some(conf),
                        ..NodeArgs::default()
                    },
                    None,
                    true,
                    redactions,
                )?;
                check_node(node, &message, true, redactions)?;
            }
            Command::Health(prefix) => control(prefix.into(), ProcessCommand::Health)?,
            Command::Reload { paths, nginx } => {
                nginx.validate()?;
                let conf = paths.conf.as_deref().map(absolute).transpose()?;
                control(paths, ProcessCommand::Reload { conf })?;
            }
            Command::Quit {
                prefix,
                wait,
                timeout,
            } => control(
                prefix.into(),
                ProcessCommand::Quit {
                    wait,
                    timeout: timeout.max(Duration::from_secs(1)),
                },
            )?,
            Command::Stop(prefix) => control(prefix.into(), ProcessCommand::Stop)?,
            Command::Drain { paths, ttl, resume } => {
                control(paths, ProcessCommand::Drain { ttl, resume })?
            }
            Command::Version { all } => {
                if all {
                    println!(
                        "Kong: {}\nKyorux Rust: {}",
                        kyorux_proxy::KONG_VERSION,
                        env!("CARGO_PKG_VERSION")
                    );
                } else {
                    println!("{}", kyorux_proxy::KONG_VERSION);
                }
            }
            Command::Kyorux {
                command: KyoruxCommand::AdminToken(args),
            } => return args.print(),
            Command::Roar => println!("{}", include_str!("kong/roar.txt")),
            Command::Unknown(args) => {
                return Err(format!("No such command: {}", args[0].to_string_lossy()));
            }
        }
        Ok(0)
    }
}

impl ConfigArgs {
    fn run(self, redactions: &mut Redactions) -> Result<(), String> {
        let Self {
            command,
            file,
            paths,
        } = self;
        let output = || absolute(file.as_deref().unwrap_or(Path::new("./kong.yml")));
        match command.as_str() {
            "init" => {
                let file = output()?;
                create(&file, 0o666, include_bytes!("kong/kong.yml"), "\n")
            }
            "parse" => {
                let file = file.ok_or(MISSING_FILE)?;
                let node = node_config::resolve(paths.args(), Some(file), true, redactions)
                    .map_err(|error| format!("Failed parsing:\n{error}"))?;
                check_node(node, "parse successful", true, redactions)
                    .map_err(|error| format!("Failed parsing:\n{error}"))
            }
            "db_export" => {
                let options =
                    node_config::resolve(paths.running()?.args(), None, true, redactions)?.options;
                if options.postgres.is_none() {
                    return Err("'kong config db_export' only works with a database.".into());
                }
                let file = output()?;
                // Fail before reading the database. The write below checks again.
                if file.exists() {
                    return Err(exists(&file, " "));
                }
                let document =
                    declarative::export(options).map_err(|error| format!("{error:#}"))?;
                // Kong leaves the mode to the umask.
                create(&file, 0o600, document.as_bytes(), " ")?;
                eprintln!(
                    "Warning: {} contains credentials in cleartext. Only its owner can read it.",
                    file.display()
                );
                Ok(())
            }
            "db_import" => {
                let options =
                    node_config::resolve(paths.running()?.args(), None, true, redactions)?.options;
                if options.postgres.is_none() {
                    return Err("'kong config db_import' only works with a database.\n\
                         When using database=off, reload your declarative configuration\n\
                         using the /config endpoint."
                        .into());
                }
                let file = ConfigSource::File(absolute(&file.ok_or(MISSING_FILE)?)?);
                declarative::import(options, &file).map_err(|error| format!("{error:#}"))
            }
            _ => Err(format!("No such command for config: {command}")),
        }
    }
}

const MISSING_FILE: &str = "expected a declarative configuration file; see `kong config --help`";

fn exists(path: &Path, separator: &str) -> String {
    format!(
        "{} already exists.{separator}Will not overwrite it.",
        path.display()
    )
}

/// Writes a new file. `mode` is subject to the umask, and an existing file,
/// including a dangling link, stays as it is.
fn create(path: &Path, mode: u32, contents: &[u8], separator: &str) -> Result<(), String> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::AlreadyExists => exists(path, separator),
            _ => format!("{}: {error}", path.display()),
        })?;
    file.write_all(contents).map_err(|error| {
        // A partial file would block the next attempt.
        let _ = fs::remove_file(path);
        format!("{}: {error}", path.display())
    })
}

impl VaultArgs {
    fn run(self, redactions: &mut Redactions) -> Result<(), String> {
        if self.command != "get" {
            return Err(format!("No such command for vault: {}", self.command));
        }
        let reference = self
            .reference
            .ok_or("the 'get' command needs a <reference> argument \nkong vault get <reference>")?;
        let reference = if reference.starts_with("{vault://") && reference.ends_with('}') {
            reference
        } else {
            format!("{{vault://{reference}}}")
        };
        let options =
            node_config::resolve(self.paths.running()?.args(), None, true, redactions)?.options;
        let settings = options.revision.clone();
        let name = reference["{vault://".len()..]
            .split_once('/')
            .map_or("", |(name, _)| name)
            .to_owned();
        let built_in = name == "env"
            || settings
                .pdk
                .custom_vaults
                .as_ref()
                .is_some_and(|vaults| vaults.contains(&name));
        let aliases: BTreeMap<String, Option<String>> = if built_in || name.is_empty() {
            Default::default()
        } else if options.postgres.is_some() {
            declarative::env_vault(options, &name)
                .map_err(|error| format!("{error:#}"))?
                .map(|prefix| (name, prefix))
                .into_iter()
                .collect()
        } else {
            match options.config {
                Some(source) => source
                    .parse(options.router_flavor, false)?
                    .env_vaults()
                    .clone(),
                None => Default::default(),
            }
        };
        let value = kyorux_pdk::vault::with_env_vaults(aliases.into(), || {
            settings.pdk.resolve_reference(reference)
        })
        .map_err(|error| {
            if error.starts_with("env vault ") {
                format!("could not get value from external vault ({error})")
            } else {
                error
            }
        })?;
        println!("{value}");
        Ok(())
    }
}

impl HybridArgs {
    fn run(self) -> Result<(), String> {
        if self.command != "gen_cert" {
            return Err(format!("No such command for hybrid: {}", self.command));
        }
        let (cert, key) = match self.files.as_slice() {
            [] => (Path::new("./cluster.crt"), Path::new("./cluster.key")),
            [cert, key] => (cert.as_path(), key.as_path()),
            _ => return Err("both cert and key path needs to be provided".into()),
        };
        let (cert, key) = (absolute(cert)?, absolute(key)?);
        if let Some(path) = [&cert, &key].into_iter().find(|path| path.exists()) {
            return Err(exists(path, "\n"));
        }
        let seconds = self.days.unwrap_or(1095.0) * 86400.0;
        let (cert_pem, key_pem) = kyorux_proxy::cluster_certificate(seconds as i64)
            .map_err(|error| format!("{error:#}"))?;
        create(&cert, 0o644, &cert_pem, "\n")?;
        let written = create(&key, 0o600, &key_pem, "\n").and_then(|()| {
            // Kong sets these modes whatever the umask is.
            [(&cert, 0o644), (&key, 0o600)]
                .into_iter()
                .try_for_each(|(path, mode)| {
                    fs::set_permissions(path, fs::Permissions::from_mode(mode))
                        .map_err(|error| format!("{}: {error}", path.display()))
                })
        });
        if written.is_err() {
            let _ = fs::remove_file(&cert);
        }
        written?;
        println!(
            "Successfully generated certificate/key pairs, they have been written to: '{}' and '{}'.",
            cert.display(),
            key.display()
        );
        eprintln!(
            "Warning: {} contains a private key. Only its owner can read it.",
            key.display()
        );
        Ok(())
    }
}

fn prepare(
    paths: NodePaths,
    nginx_conf: Option<PathBuf>,
    redactions: &mut Redactions,
) -> Result<(), String> {
    NginxTemplate {
        nginx_conf,
        nginx_conf_flags: None,
    }
    .validate()?;
    let (prefix, _) =
        node_config::kong_process_settings(paths.conf.as_deref(), paths.prefix.as_deref())?;
    // Reject an invalid configuration before touching the file system.
    node_config::resolve(paths.clone().args(), None, true, redactions)?;
    let run = || {
        if !prefix.exists() {
            println!(
                "prefix directory {} not found, trying to create it",
                prefix.display()
            );
            fs::create_dir_all(&prefix).map_err(|error| error.to_string())?;
        } else if !prefix.is_dir() {
            return Err(format!("{} is not a directory", prefix.display()));
        }
        // Like a start, this applies the Admin exposure rules and opens the
        // audit and node logs. It leaves the files of a running node alone.
        let node = node_config::resolve(paths.args(), None, false, redactions)?;
        let options = &node.options;
        kyorux_proxy::node_log::Logs::open(
            node.logs,
            [
                !options.proxy.is_empty(),
                !options.stream.is_empty(),
                !options.admin.is_empty(),
                !options.status.is_empty(),
            ],
            1,
        )
        .map(|_| ())
        .map_err(|error| format!("{error:#}"))
    };
    run().map_err(|error| {
        format!(
            "could not prepare Kong prefix at {}: {error}",
            prefix.display()
        )
    })?;
    eprintln!(
        "Warning: the Rust gateway has no nginx, so 'kong prepare' writes no nginx.conf and 'nginx -p {0} -c {0}/nginx.conf' cannot start it. Run 'kong start' instead.",
        prefix.display()
    );
    Ok(())
}

impl NodePaths {
    /// Without --conf, use the file of the node that runs in the prefix. Kong
    /// reads that node's settings from its prefix too.
    fn running(mut self) -> Result<Self, String> {
        if self.conf.is_none() {
            let (prefix, _) = node_config::kong_process_settings(None, self.prefix.as_deref())?;
            self.conf = ProcessCommand::Conf
                .send(&prefix)
                .ok()
                .filter(|conf| !conf.is_empty())
                .map(PathBuf::from);
        }
        Ok(self)
    }

    fn args(self) -> NodeArgs {
        NodeArgs {
            conf: self.conf,
            prefix: self.prefix,
            ..NodeArgs::default()
        }
    }
}

fn absolute(path: &Path) -> Result<PathBuf, String> {
    std::path::absolute(path).map_err(|error| format!("{}: {error}", path.display()))
}

fn shutdown_delay(value: &str) -> Result<Duration, String> {
    if value
        .parse::<f64>()
        .is_ok_and(|seconds| seconds.is_finite() && seconds < 0.0)
    {
        return Ok(Duration::ZERO);
    }
    seconds(value)
}

impl Start {
    /// Stops the node in the prefix, if any, once the new configuration is
    /// known to be valid.
    fn stop_running(&self, redactions: &mut Redactions) -> Result<(), String> {
        self.nginx.validate()?;
        let (prefix, daemon) = node_config::kong_process_settings(
            self.paths.conf.as_deref(),
            self.paths.prefix.as_deref(),
        )?;
        if !process::is_running(&prefix) {
            return Ok(());
        }
        let mut args = self.paths.clone().args();
        args.prefix = Some(prefix.clone());
        args.kong_daemon = Some(daemon);
        args.db_timeout = self.db_timeout;
        check(
            node_config::resolve(args, None, false, redactions)?.options,
            false,
        )?;
        let _ = ProcessCommand::Stop.send(&prefix);
        let deadline = Instant::now() + Duration::from_secs(5);
        while process::is_running(&prefix) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(100));
        }
        Ok(())
    }

    fn run(
        self,
        docker: bool,
        verbosity: Verbosity,
        redactions: &mut Redactions,
    ) -> Result<(), String> {
        let report_error = self.daemon_start_error.clone();
        let result = self.start(docker, verbosity, redactions);
        if let (Some(path), Err(error)) = (report_error, &result) {
            let _ = fs::File::create_new(path)
                .and_then(|mut file| writeln!(file, "{}", redactions.redact(error)));
        }
        result
    }

    fn start(
        self,
        docker: bool,
        verbosity: Verbosity,
        redactions: &mut Redactions,
    ) -> Result<(), String> {
        self.nginx.validate()?;
        let (prefix, configured_daemon) = node_config::kong_process_settings(
            self.paths.conf.as_deref(),
            self.paths.prefix.as_deref(),
        )?;
        let daemon = configured_daemon && !docker;
        if daemon && self.daemon_start_error.is_none() {
            return daemonize(&prefix, self.lock_timeout, self.db_timeout);
        }

        let conf = node_config::conf_path(self.paths.conf.as_deref())
            .map(absolute)
            .transpose()?;
        let control = ProcessControl::bind(&prefix, conf)
            .map_err(|error| format!("{}: {error:#}", prefix.display()))?;
        let mut args = self.paths.clone().args();
        args.prefix = Some(prefix);
        args.kong_daemon = Some(daemon);
        args.docker_logs = docker;
        args.db_timeout = self.db_timeout;
        let node = node_config::resolve(args, None, false, redactions)?;
        if node.options.postgres.is_some() {
            MigrationArgs::check_start(
                self.paths,
                self.db_timeout,
                self.lock_timeout,
                self.run_migrations,
                &node.options.revision.folder_plugins,
                verbosity,
                redactions,
            )?;
        }
        serve_node(node, redactions, Some(&control))?;
        if !docker && !daemon {
            println!("Kong started");
        }
        Ok(())
    }
}

fn daemonize(
    prefix: &Path,
    lock_timeout: Duration,
    db_timeout: Option<Duration>,
) -> Result<(), String> {
    let run = || -> std::io::Result<()> {
        fs::create_dir_all(prefix)?;
        let startup = tempfile::tempdir_in(prefix)?;
        let errors = startup.path().join("startup-error");
        let mut child = ChildCommand::new(std::env::current_exe()?)
            .arg0("kong")
            .args(std::env::args_os().skip(1))
            .arg("--daemon-start-error")
            .arg(&errors)
            .process_group(0)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()?;
        let pid = child.id().to_string();
        let startup_timeout = lock_timeout
            .saturating_add(db_timeout.unwrap_or_default())
            .saturating_add(Duration::from_secs(10))
            .max(Duration::from_secs(60));
        let started = Instant::now();
        loop {
            if let Some(status) = child.try_wait()? {
                let message = fs::read_to_string(&errors).unwrap_or_default();
                let message = message.trim();
                return Err(std::io::Error::other(if message.is_empty() {
                    format!("failed to start Kong ({status})")
                } else {
                    message.to_owned()
                }));
            }
            if ProcessCommand::Health
                .send(prefix)
                .is_ok_and(|ready| ready == pid)
            {
                println!("Kong started");
                return Ok(());
            }
            if started.elapsed() >= startup_timeout {
                if child.kill().is_ok() {
                    child.wait()?;
                }
                return Err(std::io::Error::other("timed out waiting for Kong to start"));
            }
            thread::sleep(Duration::from_millis(100));
        }
    };
    run().map_err(|error| error.to_string())
}

fn control(paths: NodePaths, command: ProcessCommand) -> Result<(), String> {
    let (prefix, _) =
        node_config::kong_process_settings(paths.conf.as_deref(), paths.prefix.as_deref())?;
    if !prefix.exists() {
        return Err(format!("no such prefix: {}", prefix.display()));
    }
    let reply = command.send(&prefix).map_err(|error| {
        match error
            .downcast_ref::<std::io::Error>()
            .map(std::io::Error::kind)
        {
            Some(std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused) => {
                format!("Kong is not running at {}", prefix.display())
            }
            _ => format!("{error:#}"),
        }
    })?;
    if matches!(command, ProcessCommand::Health) {
        println!(
            "nginx.......running\n\nKong is healthy at {}",
            prefix.display()
        );
    } else {
        println!("{reply}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_container_start_and_prestop_arguments() {
        let cli = Cli::try_parse_from([
            "/usr/local/bin/kong",
            "docker-start",
            "-p",
            "/pod-prefix",
            "--conf=/etc/kong/kong.conf",
            "--run-migrations",
            "--db-timeout=2.5",
            "--lock-timeout",
            "12",
        ])
        .unwrap();
        let Command::DockerStart(start) = cli.command else {
            panic!("expected docker-start");
        };
        assert_eq!(
            start.paths.prefix.as_deref(),
            Some(Path::new("/pod-prefix"))
        );
        assert_eq!(
            start.paths.conf.as_deref(),
            Some(Path::new("/etc/kong/kong.conf"))
        );
        assert!(start.run_migrations);
        assert_eq!(start.db_timeout, Some(Duration::from_millis(2500)));
        assert_eq!(start.lock_timeout, Duration::from_secs(12));
        assert!(start.daemon_start_error.is_none());

        let cli = Cli::try_parse_from(["kong", "quit", "--wait=15", "-t", "8"]).unwrap();
        let Command::Quit { wait, timeout, .. } = cli.command else {
            panic!("expected quit");
        };
        assert_eq!(wait, Duration::from_secs(15));
        assert_eq!(timeout, Duration::from_secs(8));
    }

    #[test]
    fn preserves_migration_flags_and_drain_arguments() {
        for action in ["bootstrap", "up", "finish", "list", "reset"] {
            let cli = Cli::try_parse_from([
                "kong",
                "migrations",
                action,
                "-y",
                "-q",
                "-f",
                "-c",
                "/etc/kong.conf",
                "--prefix=/pod-prefix",
                "--db-timeout=3",
                "--lock-timeout=4",
                "--vv",
            ])
            .unwrap();
            assert!(matches!(cli.command, Command::Migrations(_)));
            assert!(cli.verbosity.debug);
        }
        let cli = Cli::try_parse_from(["kong", "drain", "--ttl=0", "--resume"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Drain {
                ttl: 0,
                resume: true,
                ..
            }
        ));
    }

    #[test]
    fn options_of_grouped_commands_can_precede_the_subcommand() {
        for args in [
            ["kong", "config", "-c", "a.conf", "db_export", "out.yml"],
            ["kong", "config", "db_export", "out.yml", "-c", "a.conf"],
        ] {
            let Command::Config(config) = Cli::try_parse_from(args).unwrap().command else {
                panic!("expected config");
            };
            assert_eq!(config.command, "db_export");
            assert_eq!(config.file.as_deref(), Some(Path::new("out.yml")));
            assert_eq!(config.paths.conf.as_deref(), Some(Path::new("a.conf")));
        }
        let cli = Cli::try_parse_from(["kong", "hybrid", "gen_cert", "-d", "1", "a", "b"]).unwrap();
        let Command::Hybrid(hybrid) = cli.command else {
            panic!("expected hybrid");
        };
        assert_eq!(hybrid.days, Some(1.0));
        assert_eq!(hybrid.files, [Path::new("a"), Path::new("b")]);
    }

    #[test]
    fn restart_accepts_the_start_options() {
        let cli = Cli::try_parse_from([
            "kong",
            "restart",
            "-c",
            "a.conf",
            "-p",
            "/prefix",
            "--run-migrations",
            "--db-timeout=3",
            "--lock-timeout=4",
        ])
        .unwrap();
        let Command::Restart(start) = cli.command else {
            panic!("expected restart");
        };
        assert!(start.run_migrations);
        assert_eq!(start.lock_timeout, Duration::from_secs(4));
    }

    #[test]
    fn token_output_contains_random_bytes_and_an_entry_accepted_by_admin_auth() {
        let cli = Cli::try_parse_from([
            "kong",
            "kyorux",
            "admin-token",
            "--name",
            "smoke-test",
            "--role",
            "ro",
        ])
        .unwrap();
        let Command::Kyorux {
            command: KyoruxCommand::AdminToken(args),
        } = cli.command
        else {
            panic!("expected admin-token");
        };
        let output = args.output().unwrap();
        let lines: Vec<_> = output.lines().collect();
        assert_eq!(
            lines[0],
            "Token (shown only once, store it in your secrets manager):"
        );
        let token = lines[2].strip_prefix("  ").unwrap();
        assert_eq!(token.len(), 43);
        assert!(
            token
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_".contains(&byte))
        );
        let standard = token.replace('-', "+").replace('_', "/") + "=";
        assert_eq!(openssl::base64::decode_block(&standard).unwrap().len(), 32);
        let hash: String = openssl::sha::sha256(token.as_bytes())
            .into_iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let entry = lines[6].strip_prefix("  ").unwrap();
        assert_eq!(entry, format!("smoke-test:ro:{hash}"));
        assert!(
            kyorux_proxy::AdminAuth::load(
                true,
                [entry].into_iter(),
                None,
                None,
                std::iter::empty(),
            )
            .unwrap()
            .enabled()
        );
        assert_eq!(
            lines[9],
            "        or:   deck ... --headers 'Kong-Admin-Token:<token>'"
        );
        assert_ne!(args.output().unwrap(), output);
        assert!(
            AdminToken {
                name: "bad:name".into(),
                role: "ro".into()
            }
            .output()
            .is_err()
        );
        assert!(
            AdminToken {
                name: "valid".into(),
                role: "invalid".into()
            }
            .output()
            .is_err()
        );
    }
}
