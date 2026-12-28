//! Kyorux gateway CLI. The thin `main.rs` binary calls [`main`].

mod kong;
mod migrations;
mod node_config;

use std::io::{self, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Args, Parser, Subcommand};
use kyorux_pdk::SharedDicts;
use kyorux_proxy::node_log::{ListenerLog, Logs, Sink};
use kyorux_proxy::{LuaSidecar, Revision, ServeOptions};

#[derive(Parser)]
#[command(
    name = "kyorux",
    version,
    about = "Kyorux gateway (Rust engine, experimental)"
)]
struct Cli {
    #[command(flatten)]
    verbosity: Verbosity,
    #[command(subcommand)]
    command: Command,
}

#[derive(Args, Clone, Copy, Default)]
struct Verbosity {
    /// Verbose output.
    #[arg(long = "v", global = true)]
    verbose: bool,
    /// Debug output.
    #[arg(long = "vv", global = true)]
    debug: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Print the version and exit.
    Version,
    /// Generate an Admin API token.
    AdminToken(kong::AdminToken),
    /// Manage database schema migrations.
    Migrations(migrations::MigrationArgs),
    /// Work with node and declarative configuration.
    Config {
        #[command(subcommand)]
        command: ConfigCommand,
    },
    /// Serve local or control-plane configuration.
    Serve {
        /// Local configuration or optional bootstrap file for a data plane.
        #[arg(long)]
        config: Option<PathBuf>,
        #[command(flatten)]
        args: Box<NodeArgs>,
    },
}

#[derive(Subcommand)]
enum ConfigCommand {
    /// Check Kong node settings and any selected declarative YAML or JSON file.
    Check {
        /// Declarative YAML or JSON file.
        #[arg(long)]
        file: Option<PathBuf>,
        #[command(flatten)]
        args: Box<NodeArgs>,
    },
}

#[derive(Args, Default)]
struct NodeArgs {
    /// Kong node configuration file.
    #[arg(short = 'c', long, value_name = "KONG.CONF")]
    conf: Option<PathBuf>,
    /// Kong HTTP router flavor.
    #[arg(long, value_parser = ["traditional", "traditional_compatible", "expressions"])]
    router_flavor: Option<String>,
    /// Directory for the last activated configuration.
    #[arg(long)]
    state_dir: Option<PathBuf>,
    /// Replace the cleartext proxy listeners. Accepts Kong listen flags such as http2, or off.
    #[arg(long)]
    listen: Option<String>,
    /// Kong TCP, TLS and UDP listeners. Use off to disable stream listeners.
    #[arg(long)]
    stream_listen: Option<String>,
    /// Replace the TLS proxy listeners. Accepts Kong listen flags such as http2, or off.
    #[arg(long)]
    listen_ssl: Option<String>,
    /// Default proxy certificate chain in PEM format.
    #[arg(long)]
    ssl_cert: Option<PathBuf>,
    /// Default proxy private key in PEM format.
    #[arg(long)]
    ssl_cert_key: Option<PathBuf>,
    /// Admin listen addresses. Configure access with kyorux_admin_auth in kong.conf.
    #[arg(long)]
    admin_listen: Option<String>,
    /// Status listen addresses. They serve only status and metrics endpoints.
    #[arg(long)]
    status_listen: Option<String>,
    /// HTTP address of a DB-less Kyorux sidecar for unsupported plugins.
    #[arg(long, value_name = "HOST:PORT")]
    lua_sidecar: Option<LuaSidecar>,
    /// Defaults applied to plugin configuration.
    #[arg(long, value_parser = ["kyorux", "kong"])]
    plugin_defaults: Option<String>,
    /// Kong headers setting for downstream responses.
    #[arg(long)]
    headers: Option<String>,
    /// Worker threads (defaults to the number of CPUs).
    #[arg(long)]
    threads: Option<usize>,
    /// Mode of operation.
    #[arg(long, value_parser = ["traditional", "data_plane", "control_plane"])]
    role: Option<String>,
    #[arg(long, value_name = "HOST:PORT")]
    cluster_control_plane: Option<String>,
    #[arg(long)]
    cluster_listen: Option<String>,
    #[arg(long)]
    cluster_cert: Option<PathBuf>,
    #[arg(long)]
    cluster_cert_key: Option<PathBuf>,
    #[arg(long, value_parser = ["shared", "pki", "pki_check_cn"])]
    cluster_mtls: Option<String>,
    #[arg(long)]
    cluster_ca_cert: Option<PathBuf>,
    #[arg(long)]
    cluster_server_name: Option<String>,
    /// Kong installation prefix.
    #[arg(short = 'p', long)]
    prefix: Option<PathBuf>,
    /// Kong log severity.
    #[arg(long)]
    log_level: Option<String>,
    #[arg(skip)]
    kong_daemon: Option<bool>,
    #[arg(skip)]
    docker_logs: bool,
    #[arg(skip)]
    db_timeout: Option<Duration>,
}

/// `offline` accepts secrets that are missing here and only in the gateways.
fn check(options: ServeOptions, offline: bool) -> Result<Vec<String>, String> {
    for (property, identities) in [
        ("ssl", options.proxy_identity),
        ("admin_ssl", options.admin_identity),
        ("status_ssl", options.status_identity),
    ] {
        for identity in identities {
            identity
                .validate(property)
                .map_err(|error| error.to_string())?;
        }
    }
    if let Some(identity) = options.client_ssl {
        identity
            .validate("client_ssl")
            .map_err(|error| error.to_string())?;
    }
    let Some(source) = options.config else {
        return Ok(vec![]);
    };
    let config = source.parse(
        options.router_flavor,
        options.revision.key_auth_encryption.is_some(),
    )?;
    let revision = match Revision::build_configured(
        &config,
        options.defaults,
        Arc::new(SharedDicts::new()),
        options.lua_sidecar.is_some(),
        &options.revision,
    ) {
        Ok(revision) => revision,
        Err(errors) if offline => {
            kyorux_proxy::declarative::without_secrets(errors, true)
                .map_err(|error| error.to_string())?;
            return Ok(vec![]);
        }
        Err(errors) => return Err(errors.join("\n")),
    };
    let mut routes: Vec<_> = revision.delegated_routes().map(str::to_owned).collect();
    routes.sort_unstable();
    Ok(routes)
}

struct Diagnostics {
    logs: Logs,
    redactions: Arc<node_config::Redactions>,
}

struct LogWriter<'a> {
    sink: &'a Sink,
    redactions: &'a node_config::Redactions,
    bytes: Vec<u8>,
}

impl Write for LogWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.sink.enabled() {
            self.bytes.extend_from_slice(buf);
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Drop for LogWriter<'_> {
    fn drop(&mut self) {
        if !self.bytes.is_empty() {
            let message = String::from_utf8_lossy(&self.bytes);
            self.sink
                .submit(self.redactions.redact(&message).as_bytes().to_vec());
        }
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Diagnostics {
    type Writer = LogWriter<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        self.writer(ListenerLog::Proxy)
    }

    fn make_writer_for(&'a self, metadata: &tracing::Metadata<'_>) -> Self::Writer {
        self.writer(match metadata.target() {
            "kyorux::node_log::stream" => ListenerLog::Stream,
            "kyorux::node_log::admin" => ListenerLog::Admin,
            "kyorux::node_log::status" => ListenerLog::Status,
            _ => ListenerLog::Proxy,
        })
    }
}

impl Diagnostics {
    fn writer(&self, listener: ListenerLog) -> LogWriter<'_> {
        LogWriter {
            sink: self.logs.error(listener),
            redactions: &self.redactions,
            bytes: Vec::new(),
        }
    }
}

struct OtelLogs(Arc<node_config::Redactions>);

impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for OtelLogs {
    fn on_event(&self, event: &tracing::Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
        use kyorux_proxy::otel_logs;
        let meta = event.metadata();
        let target = meta.target();
        if !otel_logs::enabled()
            || !target.starts_with("kyorux")
            || target.starts_with("kyorux_plugins::lua_function")
            || target.starts_with("kyorux_plugins::traces")
            || target.starts_with("kyorux_pdk::queue")
        {
            return;
        }
        // Forward the diagnostic message without structured fields that may contain credentials.
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if field.name() == "message" {
                    otel_logs::diagnostic(meta, &self.0.redact(&format!("{value:?}")));
                }
            },
        );
    }
}

fn init_logging(level: &str, explicit: bool, diagnostics: Diagnostics) {
    use tracing_subscriber::prelude::*;
    let filter = if explicit {
        level.into()
    } else {
        tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| level.into())
    };
    // These HTTP and WebSocket diagnostics can include credentials.
    tracing_subscriber::registry()
        .with(filter)
        .with(tracing_subscriber::filter::filter_fn(|meta| {
            !meta.target().starts_with("tungstenite")
                && !meta.target().starts_with("pingora_proxy")
                && !meta.target().starts_with("pingora_core::protocols::http")
                && !meta.target().starts_with("pingora_core::apps::http")
        }))
        .with(OtelLogs(diagnostics.redactions.clone()))
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(diagnostics),
        )
        .init();
}

fn run() -> Result<u8, String> {
    let mut args = std::env::args_os();
    if args.next().is_some_and(|program| {
        std::path::Path::new(&program).file_name() == Some(std::ffi::OsStr::new("kong"))
    }) {
        return kong::run();
    }
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(error)
            if std::env::args_os()
                .nth(1)
                .is_some_and(|arg| arg == "migrations") =>
        {
            error.print().map_err(|error| error.to_string())?;
            return Ok(u8::from(error.use_stderr()));
        }
        Err(error) => error.exit(),
    };
    let mut redactions = node_config::Redactions::default();
    let (args, file, checking) = match cli.command {
        Command::Migrations(args) => {
            return args
                .run(cli.verbosity, &mut redactions)
                .map_err(|error| format!("Error: {}", redactions.redact(&error)));
        }
        Command::Version => {
            println!("kyorux {}", env!("CARGO_PKG_VERSION"));
            return Ok(0);
        }
        Command::AdminToken(args) => return args.print(),
        Command::Config {
            command: ConfigCommand::Check { args, file },
        } => (args, file, true),
        Command::Serve { args, config } => (args, config, false),
    };
    run_node(*args, file, checking, &mut redactions)
        .map(|()| 0)
        .map_err(|error| redactions.redact(&error).into_owned())
}

fn run_node(
    args: NodeArgs,
    file: Option<PathBuf>,
    checking: bool,
    redactions: &mut node_config::Redactions,
) -> Result<(), String> {
    let node = node_config::resolve(args, file, checking, redactions)?;
    if checking {
        check_node(node, "OK", false, redactions)
    } else {
        serve_node(node, redactions, None)
    }
}

fn check_node(
    node: node_config::Node,
    message: &str,
    offline: bool,
    redactions: &node_config::Redactions,
) -> Result<(), String> {
    let routes = check(node.options, offline)?;
    println!("{message}");
    for route in routes {
        println!("Delegated to Lua sidecar: {}", redactions.redact(&route));
    }
    for message in node_config::diagnostics::messages(&node.unsupported)
        .into_iter()
        .chain(node.warnings)
    {
        println!("{}", redactions.redact(&message));
    }
    Ok(())
}

fn serve_node(
    mut node: node_config::Node,
    redactions: &node_config::Redactions,
    control: Option<&kyorux_proxy::process::ProcessControl>,
) -> Result<(), String> {
    let options = &mut node.options;
    options.logs = Logs::open(
        node.logs,
        [
            !options.proxy.is_empty(),
            !options.stream.is_empty(),
            !options.admin.is_empty(),
            !options.status.is_empty(),
        ],
        options.threads,
    )
    .map_err(|error| format!("{error:#}"))?;
    if let Some(level) = options.admin_configuration.get("log_level") {
        kyorux_proxy::otel_logs::set_level(level);
    }
    init_logging(
        node.level,
        node.explicit_level,
        Diagnostics {
            logs: options.logs.clone(),
            redactions: Arc::new(redactions.clone()),
        },
    );
    if node.missing_system_bundle {
        tracing::info!(
            "lua_ssl_trusted_certificate: unable to locate system bundle: \
                 Could not find trusted certs file in any of the `system`-predefined locations. \
                 Please install a certs file there or set `lua_ssl_trusted_certificate` to a \
                 specific file path instead of `system`. If you are using TLS connections, \
                 consider specifying \"lua_ssl_trusted_certificate\" manually"
        );
    }
    for message in node_config::diagnostics::messages(&node.unsupported)
        .into_iter()
        .chain(node.warnings)
    {
        eprintln!("{}", redactions.redact(&message));
    }
    kyorux_proxy::serve_with_control(node.options, control).map_err(|error| format!("{error:#}"))
}

pub fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(code),
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

/// Runs the node settings pipeline on kong.conf text for fuzzing.
#[cfg(fuzzing)]
pub fn fuzz_kong_conf(input: &str) {
    node_config::fuzz_kong_conf(input);
}
