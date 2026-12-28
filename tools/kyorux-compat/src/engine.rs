use std::{
    fs,
    net::{SocketAddr, TcpListener, UdpSocket},
    path::{Path, PathBuf},
    process::{Output, Stdio},
    time::Duration,
};

use anyhow::{Context, Result, bail, ensure};
use clap::ValueEnum;
use hyper::http::{Uri, uri::Authority};
use serde_json::Value;
use tokio::{
    net::TcpStream,
    process::{Child, Command},
    time::{Instant, sleep, timeout},
};

use crate::{
    case::{Case, Downstream, Profile, Request},
    stream::Transport,
    wire,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, ValueEnum)]
pub enum Engine {
    Kyorux,
    Rust,
}

impl Engine {
    pub fn name(self) -> &'static str {
        match self {
            Self::Kyorux => "kyorux",
            Self::Rust => "rust",
        }
    }

    pub fn supports(self, capability: &str) -> bool {
        matches!(
            capability,
            "http"
                | "kyorux-oidc"
                | "router"
                | "key-auth"
                | "rate-limiting-local"
                | "kyorux-plugin-defaults"
        )
    }
}

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub engine: Engine,
    pub address: Authority,
}

impl std::str::FromStr for Endpoint {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        let (engine, url) = value
            .split_once('=')
            .context("expected name=http://host:port")?;
        let engine = Engine::from_str(engine, false).map_err(anyhow::Error::msg)?;
        let uri: Uri = url.parse().context("invalid engine URL")?;
        ensure!(
            uri.scheme_str() == Some("http")
                && uri.path() == "/"
                && uri.query().is_none()
                && !url.contains('#'),
            "engine URL must be an HTTP origin"
        );
        let address = uri.authority().context("missing engine URL host")?;
        ensure!(
            !address.as_str().contains('@'),
            "credentials in engine URL are unsupported"
        );
        ensure!(
            !address.host().is_empty()
                && (address.as_str() == address.host()
                    || address.port_u16().is_some_and(|port| port > 0)),
            "invalid engine URL host or port"
        );
        Ok(Self {
            engine,
            address: address.clone(),
        })
    }
}

pub struct Options {
    pub image: String,
    /// Kong `headers` setting applied to both engines.
    pub headers: String,
    pub rust_bin: PathBuf,
    pub echo_host: Option<String>,
}

fn listener_from_file(case: &Case, property: &str) -> bool {
    case.kong_conf.as_deref().is_some_and(|conf| {
        conf.lines().any(|line| {
            line.split_once('=')
                .is_some_and(|(key, _)| key.trim() == property)
        })
    })
}

const ERROR_TEMPLATE_DIR: &str = "${ERROR_TEMPLATE_DIR}";
const ERROR_TEMPLATE_FIXTURES: &str = "compat/fixtures/error-templates";

fn downstream(case: &Case) -> Downstream {
    case.grpc
        .as_ref()
        .map_or(Downstream::Http1, |grpc| grpc.downstream)
}

fn proxy_flags(case: &Case) -> &'static str {
    match downstream(case) {
        Downstream::Http1 => "",
        Downstream::H2c => " http2",
        Downstream::H2 => " ssl http2",
    }
}

impl Options {
    pub fn host(&self, engine: Engine) -> &str {
        self.echo_host.as_deref().unwrap_or(match engine {
            Engine::Kyorux => "host.docker.internal",
            Engine::Rust => "127.0.0.1",
        })
    }
    pub async fn check(&self, engine: Engine) -> Result<()> {
        match engine {
            Engine::Kyorux => {
                docker(&["info", "--format", "{{.ServerVersion}}"])
                    .await
                    .context("Docker unavailable")?;
                if docker(&["image", "inspect", &self.image]).await.is_err() {
                    docker(&["pull", &self.image])
                        .await
                        .context("oracle image unavailable")?;
                }
            }
            Engine::Rust => {
                let binary = self
                    .rust_bin
                    .canonicalize()
                    .with_context(|| format!("locating {}", self.rust_bin.display()))?;
                let probe = run(Command::new(binary).args(["serve", "--help"]))
                    .await
                    .with_context(|| format!("checking {}", self.rust_bin.display()))?;
                ensure!(
                    probe.status.success(),
                    "{} serve --help failed ({}): {}",
                    self.rust_bin.display(),
                    probe.status,
                    output_details(&probe)
                );
            }
        }
        Ok(())
    }

    pub async fn start(&self, engine: Engine, case: &Case, echo_port: u16) -> Result<Instance> {
        self.start_managed(engine, case, echo_port, &[]).await
    }

    pub(crate) async fn start_stream(
        &self,
        engine: Engine,
        case: &Case,
        echo_port: u16,
        backends: &[u16],
    ) -> Result<Instance> {
        self.start_managed(engine, case, echo_port, backends).await
    }

    async fn start_managed(
        &self,
        engine: Engine,
        case: &Case,
        echo_port: u16,
        backends: &[u16],
    ) -> Result<Instance> {
        let stream = case
            .stream
            .as_ref()
            .map(|stream| stream.listen)
            .map(|transport| {
                let port = match (engine, transport) {
                    (Engine::Kyorux, _) => 19000,
                    (Engine::Rust, Transport::Udp) => {
                        UdpSocket::bind("127.0.0.1:0")?.local_addr()?.port()
                    }
                    (Engine::Rust, _) => free_port_except(&[])?,
                };
                Ok::<_, anyhow::Error>((transport, port))
            })
            .transpose()?;
        let proxy_port = match engine {
            Engine::Kyorux => 8000,
            Engine::Rust => free_port_except(&[stream.map_or(0, |(_, port)| port)])?,
        };
        let directory = tempfile::Builder::new()
            .prefix("kyorux-compat-")
            .tempdir_in(".")?;
        let path = directory.path().canonicalize()?.join("kong.yml");
        let echo_host = self.host(engine);
        let mut config = case.config.clone();
        substitute(&mut config, echo_host, echo_port);
        if case.grpc.is_some() {
            let fixtures = Path::new("compat/fixtures/grpc").canonicalize()?;
            let proto_dir = match engine {
                Engine::Kyorux => "/compat/grpc",
                Engine::Rust => fixtures.to_str().context("non-UTF-8 fixture path")?,
            };
            substitute_proto_dir(&mut config, proto_dir);
        }
        if let Some((_, port)) = stream {
            substitute_stream(&mut config, port, backends);
        }
        let mut yaml = serde_norway::to_string(&config)?;
        // A loopback service lets a case exercise the local-only Status API
        // inside either managed gateway, including the Docker namespace.
        let mut status = None;
        if yaml.contains("${STATUS_PORT}") {
            let port = match engine {
                Engine::Kyorux => 8100,
                Engine::Rust => {
                    free_port_except(&[proxy_port, stream.map_or(0, |(_, port)| port)])?
                }
            };
            yaml = yaml.replace("${STATUS_PORT}", &port.to_string());
            status = Some(localhost(port));
        }
        fs::write(&path, yaml)?;
        let mut dns = None;
        if let Some(conf) = &case.kong_conf {
            let mut conf = conf.replace("${PROXY_PORT}", &proxy_port.to_string());
            if let Some((_, port)) = stream {
                conf = conf.replace("${STREAM_PORT}", &port.to_string());
            }
            if conf.contains("${DNS_FIXTURE}") {
                let port = match engine {
                    Engine::Kyorux => 19553,
                    Engine::Rust => {
                        let (port, task) =
                            crate::dns::start(std::net::Ipv4Addr::LOCALHOST, echo_port).await?;
                        dns = Some(task);
                        port
                    }
                };
                conf = conf.replace("${DNS_FIXTURE}", &format!("127.0.0.1:{port}"));
            }
            if conf.contains("${VAULT_DIR}") {
                let root = Path::new("compat/fixtures/vaults").canonicalize()?;
                let directory = match engine {
                    Engine::Kyorux => "/compat/vaults",
                    Engine::Rust => root.to_str().context("non-UTF-8 vault fixture path")?,
                };
                conf = conf.replace("${VAULT_DIR}", directory);
            }
            if conf.contains(ERROR_TEMPLATE_DIR) {
                let root = Path::new(ERROR_TEMPLATE_FIXTURES).canonicalize()?;
                let directory = match engine {
                    Engine::Kyorux => "/compat/error-templates",
                    Engine::Rust => root
                        .to_str()
                        .context("non-UTF-8 error template fixture path")?,
                };
                conf = conf.replace(ERROR_TEMPLATE_DIR, directory);
            }
            fs::write(path.with_file_name("kong.conf"), conf)?;
        }

        let (process, address, proxy, stream_address) = match engine {
            Engine::Kyorux => self.start_docker(&path, case, stream, echo_port).await?,
            Engine::Rust => {
                self.start_rust(&path, case, stream, proxy_port, status)
                    .await?
            }
        };
        Ok(Instance {
            address,
            proxy,
            stream_address,
            process,
            _directory: directory,
            _dns: dns,
        })
    }

    async fn start_docker(
        &self,
        config: &Path,
        case: &Case,
        stream: Option<(Transport, u16)>,
        echo_port: u16,
    ) -> Result<(Process, Authority, Option<Authority>, Option<SocketAddr>)> {
        let id = config
            .parent()
            .and_then(Path::file_name)
            .and_then(|name| name.to_str())
            .context("invalid container name")?;
        let mount = format!("{}:/compat/kong.yml:ro", config.display());
        let plugin_defaults = format!("KONG_KYORUX_PLUGIN_DEFAULTS={}", case.profile.as_str());
        let headers = format!("KONG_HEADERS={}", self.headers);
        let router_flavor = format!("KONG_ROUTER_FLAVOR={}", case.router_flavor.as_str());
        let proxy_listen = format!("KONG_PROXY_LISTEN=0.0.0.0:8000{}", proxy_flags(case));
        let mut args = vec![
            "run",
            "--detach",
            "--name",
            id,
            "--env",
            "KONG_DATABASE=off",
            "--env",
            "KONG_DECLARATIVE_CONFIG=/compat/kong.yml",
            "--env",
            &router_flavor,
            "--env",
            &plugin_defaults,
            "--env",
            &headers,
            "--env",
            "KONG_NGINX_MAIN_WORKER_PROCESSES=1",
            "--env",
            if case.admin {
                "KONG_ADMIN_LISTEN=0.0.0.0:8001"
            } else {
                "KONG_ADMIN_LISTEN=off"
            },
            "--env",
            "KONG_STATUS_LISTEN=0.0.0.0:8100",
            "--volume",
            &mount,
            "--add-host",
            "host.docker.internal:host-gateway",
            "--publish",
            "127.0.0.1::8000",
            "--publish",
            "127.0.0.1::8100",
        ];
        if case.admin {
            args.extend(["--publish", "127.0.0.1::8001"]);
        }
        if !listener_from_file(case, "proxy_listen") {
            args.extend(["--env", &proxy_listen]);
        }
        let fixture_mount;
        if case.grpc.is_some() {
            fixture_mount = format!(
                "{}:/compat/grpc:ro",
                Path::new("compat/fixtures/grpc").canonicalize()?.display()
            );
            args.extend(["--volume", &fixture_mount]);
        }
        let vault_mount;
        if case
            .kong_conf
            .as_deref()
            .is_some_and(|conf| conf.contains("${VAULT_DIR}"))
        {
            vault_mount = format!(
                "{}:/compat/vaults:ro",
                Path::new("compat/fixtures/vaults")
                    .canonicalize()?
                    .display()
            );
            args.extend(["--volume", &vault_mount]);
        }
        let stream_env;
        let stream_publish;
        if let Some((transport, port)) = stream {
            stream_env = format!("KONG_STREAM_LISTEN=0.0.0.0:{port}{}", transport.flag());
            stream_publish = format!("127.0.0.1::{port}/{}", transport.publication());
            if !listener_from_file(case, "stream_listen") {
                args.extend(["--env", &stream_env]);
            }
            // The stream worker-events broker shares the Nginx connection budget.
            args.extend([
                "--env",
                "KONG_NGINX_EVENTS_WORKER_CONNECTIONS=16384",
                "--env",
                "KONG_LOG_LEVEL=warn",
                "--publish",
                &stream_publish,
            ]);
        }
        let conf_mount = format!(
            "{}:/compat/kong.conf:ro",
            config.with_file_name("kong.conf").display()
        );
        if case.kong_conf.is_some() {
            args.extend(["--volume", &conf_mount]);
        }
        let error_template_mount;
        if case
            .kong_conf
            .as_deref()
            .is_some_and(|conf| conf.contains(ERROR_TEMPLATE_DIR))
        {
            error_template_mount = format!(
                "{}:/compat/error-templates:ro",
                Path::new(ERROR_TEMPLATE_FIXTURES).canonicalize()?.display(),
            );
            args.extend(["--volume", &error_template_mount]);
        }
        for key in case.admin_env.keys() {
            args.extend(["--env", key]);
        }
        let dns_mount;
        let dns_port;
        let dns_fixture = case
            .kong_conf
            .as_deref()
            .is_some_and(|conf| conf.contains("${DNS_FIXTURE}"));
        if dns_fixture {
            dns_mount = format!(
                "{}:/compat/srv.pl:ro",
                Path::new("compat/fixtures/dns/srv.pl")
                    .canonicalize()?
                    .display(),
            );
            args.extend(["--entrypoint", "sh", "--volume", &dns_mount]);
        }
        args.push(&self.image);
        if dns_fixture {
            // Keep fixture UDP on loopback, including on Docker Desktop.
            dns_port = echo_port.to_string();
            args.extend([
                "-c",
                r#"perl /compat/srv.pl "$1" "$2" & shift 2; exec /entrypoint.sh "$@""#,
                "dns-fixture",
                self.host(Engine::Kyorux),
                &dns_port,
            ]);
        }
        if case.kong_conf.is_some() {
            args.extend(["kong", "docker-start", "-c", "/compat/kong.conf"]);
        }
        let process = Process::Docker(id.to_owned());
        let started = run(Command::new("docker").args(&args).envs(&case.admin_env)).await?;
        ensure!(
            started.status.success(),
            "docker run failed: {}",
            output_details(&started)
        );
        let address = async {
            let address = published_port(id, if case.admin { 8001 } else { 8000 }, "tcp").await?;
            let (ready_address, ready_path) = if case.admin {
                (address.clone(), "/status")
            } else {
                (published_port(id, 8100, "tcp").await?, "/status/ready")
            };
            // Admin remains available on an empty DB-less node, even when /status/ready is 503.
            let expected = match case
                .admin_env
                .get("KONG_KYORUX_ADMIN_AUTH")
                .map(String::as_str)
            {
                Some("on" | "true") => 401,
                _ => 200,
            };
            timeout(
                Duration::from_secs(30),
                wait_docker(id, &ready_address, ready_path, expected),
            )
            .await
            .with_context(|| {
                format!("oracle {ready_path} did not become ready at {ready_address}")
            })??;
            Ok::<_, anyhow::Error>(address)
        }
        .await;
        let address = match address {
            Ok(address) => address,
            Err(error) => {
                let tail = if case.config_error.is_some() {
                    "120"
                } else {
                    "30"
                };
                let logs = run(Command::new("docker").args(["logs", "--tail", tail, id])).await;
                let logs = logs
                    .map(|output| output_details(&output))
                    .unwrap_or_default();
                bail!("{error:#}\n{logs}");
            }
        };
        let stream_address = if let Some((transport, port)) = stream {
            Some(
                published_port(id, port, transport.publication())
                    .await?
                    .as_str()
                    .parse()?,
            )
        } else {
            None
        };
        let proxy = if case.steps.iter().any(|step| step.proxy) {
            Some(published_port(id, 8000, "tcp").await?)
        } else {
            None
        };
        Ok((process, address, proxy, stream_address))
    }

    async fn start_rust(
        &self,
        config: &Path,
        case: &Case,
        stream: Option<(Transport, u16)>,
        port: u16,
        status: Option<Authority>,
    ) -> Result<(Process, Authority, Option<Authority>, Option<SocketAddr>)> {
        let proxy_from_file = listener_from_file(case, "proxy_listen");
        let log = config.with_file_name("rust.log");
        let stderr = fs::File::create(&log)?;
        let address = localhost(port);
        let admin = case
            .admin
            .then(|| {
                free_port_except(&[
                    port,
                    stream.map_or(0, |(_, port)| port),
                    status
                        .as_ref()
                        .and_then(Authority::port_u16)
                        .unwrap_or_default(),
                ])
            })
            .transpose()?
            .map(localhost);
        let mut command = Command::new(self.rust_bin.canonicalize()?);
        command
            .arg("serve")
            .arg("--config")
            .arg(config)
            .args([
                "--admin-listen",
                admin.as_ref().map_or("off", Authority::as_str),
                "--status-listen",
                status.as_ref().map_or("off", Authority::as_str),
            ])
            .args(["--headers", &self.headers])
            .args(["--router-flavor", case.router_flavor.as_str()]);
        if proxy_from_file {
            command.env_remove("KONG_PROXY_LISTEN");
        } else if downstream(case) == Downstream::H2 {
            let (cert, key) = crate::grpc::certificate()?;
            let cert_path = config.with_file_name("cert.pem");
            let key_path = config.with_file_name("key.pem");
            fs::write(&cert_path, cert.to_pem()?)?;
            fs::write(&key_path, key.private_key_to_pem_pkcs8()?)?;
            command
                .args([
                    "--listen",
                    "off",
                    "--listen-ssl",
                    &format!("{address} http2"),
                ])
                .arg("--ssl-cert")
                .arg(cert_path)
                .arg("--ssl-cert-key")
                .arg(key_path);
        } else {
            command.args([
                "--listen",
                &format!("{address}{}", proxy_flags(case)),
                "--listen-ssl",
                "off",
            ]);
        }
        if listener_from_file(case, "stream_listen") {
            command.env_remove("KONG_STREAM_LISTEN");
        } else {
            let stream_listen = match stream {
                Some((transport, port)) => format!("127.0.0.1:{port}{}", transport.flag()),
                None => "off".into(),
            };
            command.args(["--stream-listen", &stream_listen]);
        }
        command.envs(&case.admin_env);
        if !listener_from_file(case, "prefix") && !case.admin_env.contains_key("KONG_PREFIX") {
            command
                .arg("--prefix")
                .arg(config.parent().context("missing case directory")?);
        }
        if case.kong_conf.is_some() || !case.admin_env.is_empty() {
            command.env("KONG_DATABASE", "off");
        }
        if case.kong_conf.is_some() {
            command
                .arg("--conf")
                .arg(config.with_file_name("kong.conf"));
        }
        if case.kong_conf.is_some() || stream.is_some() || case.admin {
            command.args(["--threads", "1"]);
        }
        if case.profile == Profile::Kong {
            command.args(["--plugin-defaults", case.profile.as_str()]);
        }
        let stdout = if case.config_error.is_some() {
            Stdio::from(stderr.try_clone()?)
        } else {
            Stdio::null()
        };
        let mut process = command
            .stdout(stdout)
            .stderr(stderr)
            .kill_on_drop(true)
            .spawn()?;
        let until = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = process.try_wait()? {
                bail!(
                    "Rust engine exited during startup ({status}): {}",
                    fs::read_to_string(log)?.trim()
                );
            }
            let endpoint = admin.as_ref().unwrap_or(&address);
            if TcpStream::connect((endpoint.host(), endpoint.port_u16().unwrap()))
                .await
                .is_ok()
            {
                let stream_address =
                    stream.map(|(_, port)| SocketAddr::from(([127, 0, 0, 1], port)));
                return Ok((
                    Process::Rust(process),
                    admin.unwrap_or_else(|| address.clone()),
                    Some(address),
                    stream_address,
                ));
            }
            ensure!(
                Instant::now() < until,
                "Rust engine did not listen on {address}"
            );
            sleep(Duration::from_millis(100)).await;
        }
    }
}

pub struct Instance {
    pub address: Authority,
    pub proxy: Option<Authority>,
    pub(crate) stream_address: Option<SocketAddr>,
    process: Process,
    _directory: tempfile::TempDir,
    _dns: Option<crate::dns::Fixture>,
}

impl Instance {
    pub(crate) async fn diagnostics(&self) -> String {
        match &self.process {
            Process::Docker(id) => run(Command::new("docker").args(["logs", "--tail", "20", id]))
                .await
                .map(|output| output_details(&output))
                .unwrap_or_default(),
            Process::Rust(_) => ["rust.log", "logs/error.log"]
                .iter()
                .filter_map(|path| fs::read_to_string(self._directory.path().join(path)).ok())
                .collect::<Vec<_>>()
                .join("\n"),
        }
    }

    pub(crate) async fn check_access_log(
        &self,
        expected: Option<&crate::case::AccessLog>,
    ) -> Result<()> {
        let Some(expected) = expected else {
            return Ok(());
        };
        ensure!(
            Path::new(&expected.file)
                .components()
                .all(|part| matches!(part, std::path::Component::Normal(_)))
                && !expected.file.is_empty(),
            "access_log.file must be relative to the gateway prefix"
        );
        ensure!(!expected.lines.is_empty(), "access_log.lines is empty");
        let patterns = expected
            .lines
            .iter()
            .map(|line| {
                let pattern = regex::escape(line)
                    .replace("@client@", r"[0-9A-Fa-f:.]+")
                    .replace(
                        "@time@",
                        r"[0-9]{2}/[A-Z][a-z]{2}/[0-9]{4}:[0-9]{2}:[0-9]{2}:[0-9]{2} [+-][0-9]{4}",
                    )
                    .replace("@id@", r"[0-9a-f]{32}")
                    .replace("@latency@", r"[0-9]+\.[0-9]{3}");
                regex::Regex::new(&format!("^{pattern}$"))
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let end = Instant::now() + Duration::from_secs(2);
        loop {
            let log = match &self.process {
                Process::Docker(id) => {
                    docker(&[
                        "exec",
                        id,
                        "cat",
                        &format!("/usr/local/kong/{}", expected.file),
                    ])
                    .await?
                }
                Process::Rust(_) => {
                    fs::read_to_string(self._directory.path().join(&expected.file))?
                }
            };
            let lines = log.lines().collect::<Vec<_>>();
            if lines.len() >= patterns.len()
                && lines[lines.len() - patterns.len()..]
                    .iter()
                    .zip(&patterns)
                    .all(|(line, pattern)| pattern.is_match(line))
            {
                return Ok(());
            }
            ensure!(
                Instant::now() < end,
                "access log mismatch in {}\nexpected: {:?}\nobserved: {}",
                expected.file,
                expected.lines,
                log
            );
            sleep(Duration::from_millis(20)).await;
        }
    }

    pub async fn stop(&mut self) -> Result<()> {
        match &mut self.process {
            Process::Docker(id) => {
                docker(&["rm", "--force", id])
                    .await
                    .context("removing oracle container")?;
                id.clear();
            }
            Process::Rust(child) => {
                child.kill().await.context("stopping Rust engine")?;
            }
        }
        Ok(())
    }
}

enum Process {
    Docker(String),
    Rust(Child),
}

impl Drop for Process {
    fn drop(&mut self) {
        if let Self::Docker(id) = self
            && !id.is_empty()
        {
            let _ = std::process::Command::new("docker")
                .args(["rm", "--force", id])
                .output();
        }
    }
}

async fn wait_docker(id: &str, address: &Authority, path: &str, expected: u16) -> Result<()> {
    let request = Request {
        method: "GET".into(),
        chunks: None,
        target: path.into(),
        body: String::new(),
        body_base64: None,
        connection_prefix_base64: None,
        headers: Vec::new(),
    };
    loop {
        if timeout(Duration::from_secs(1), wire::send(address, &request))
            .await
            .is_ok_and(|response| response.is_ok_and(|response| response.status == expected))
        {
            return Ok(());
        }
        let running = docker(&["inspect", "--format", "{{.State.Running}}", id]).await?;
        ensure!(running == "true", "oracle container exited during startup");
        sleep(Duration::from_millis(150)).await;
    }
}

async fn published_port(id: &str, port: u16, transport: &str) -> Result<Authority> {
    let address = docker(&["port", id, &format!("{port}/{transport}")]).await?;
    address
        .parse()
        .with_context(|| format!("invalid Docker port mapping {address:?}"))
}

async fn docker(args: &[&str]) -> Result<String> {
    let output = run(Command::new("docker").args(args))
        .await
        .with_context(|| format!("docker {}", args[0]))?;
    ensure!(
        output.status.success(),
        "docker {} failed: {}",
        args[0],
        output_details(&output)
    );
    Ok(String::from_utf8(output.stdout)?.trim().to_owned())
}

async fn run(command: &mut Command) -> Result<Output> {
    timeout(
        Duration::from_secs(120),
        command.kill_on_drop(true).output(),
    )
    .await
    .context("command timed out")?
    .context("running command")
}

fn output_details(output: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
    .trim()
    .to_owned()
}

// Do not reuse a released ephemeral port for two listeners of the same
// gateway. With SO_REUSEPORT this can send Admin requests to the proxy.
fn free_port_except(reserved: &[u16]) -> Result<u16> {
    loop {
        let port = TcpListener::bind("127.0.0.1:0")?.local_addr()?.port();
        if !reserved.contains(&port) {
            return Ok(port);
        }
    }
}

fn localhost(port: u16) -> Authority {
    format!("127.0.0.1:{port}").parse().unwrap()
}

fn substitute_stream(value: &mut Value, listen: u16, backends: &[u16]) {
    match value {
        Value::String(text) => {
            if text == "${STREAM_PORT}" {
                *value = Value::from(listen);
                return;
            }
            *text = text.replace("${STREAM_PORT}", &listen.to_string());
            for (index, port) in backends.iter().enumerate() {
                let token = format!("${{STREAM_BACKEND_{}_PORT}}", index + 1);
                if *text == token {
                    *value = Value::from(*port);
                    return;
                }
                *text = text.replace(&token, &port.to_string());
            }
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| substitute_stream(value, listen, backends)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|value| substitute_stream(value, listen, backends)),
        _ => {}
    }
}

fn substitute(value: &mut Value, host: &str, port: u16) {
    match value {
        Value::String(text) if text == "${ECHO_PORT}" => *value = Value::from(port),
        Value::String(text) => {
            let (app, domain) = host.split_once('.').unwrap_or((host, ""));
            *text = text
                .replace("${ECHO_HOST}", host)
                .replace("${ECHO_HOST_APP}", app)
                .replace("${ECHO_HOST_DOMAIN}", domain)
                .replace("${ECHO_PORT}", &port.to_string())
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| substitute(value, host, port)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|value| substitute(value, host, port)),
        _ => {}
    }
}

fn substitute_proto_dir(value: &mut Value, dir: &str) {
    match value {
        Value::String(text) if text.contains("${PROTO_DIR}") => {
            *text = text.replace("${PROTO_DIR}", dir);
        }
        Value::Array(values) => values.iter_mut().for_each(|v| substitute_proto_dir(v, dir)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|v| substitute_proto_dir(v, dir)),
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn validates_external_origins_and_renders_config_values() {
        let entry: Endpoint = "kyorux=http://localhost:9000".parse().unwrap();
        assert_eq!(entry.engine, Engine::Kyorux);
        assert_eq!(entry.address.port_u16(), Some(9000));
        for url in [
            "rust=https://localhost",
            "rust=http://localhost/foo",
            "wrong=http://localhost",
            "rust=http://user@localhost",
            "rust=http://localhost:65536",
            "rust=http://localhost/#fragment",
        ] {
            assert!(url.parse::<Endpoint>().is_err(), "{url}");
        }
        let mut config = json!({"port": "${ECHO_PORT}", "services": [{"url": "http://${ECHO_HOST}:${ECHO_PORT}/base"}]});
        substitute(&mut config, "echo.test", 5678);
        assert_eq!(
            config,
            json!({"port": 5678, "services": [{"url": "http://echo.test:5678/base"}]})
        );
    }
}
