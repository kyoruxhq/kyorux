use std::io;
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::process::{Child, Command};
use std::time::{Duration, Instant};
use std::{fs, thread};

const REPORT_FILE: &str = "KYORUX_TEST_LISTENERS_FILE";
const STARTUP_TIMEOUT: Duration = Duration::from_secs(15);
pub const EPHEMERAL: &str = "127.0.0.1:0";
// Node config rejects duplicate proxy addresses, including port-zero entries.
pub const EPHEMERAL_V6: &str = "[::1]:0";

pub fn command(binary: &str) -> Command {
    let mut command = Command::new(binary);
    for (name, _) in std::env::vars_os() {
        if name.to_string_lossy().starts_with("KONG_") {
            command.env_remove(name);
        }
    }
    command.env_remove("SSL_CERT_FILE").env_remove(REPORT_FILE);
    command
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Listen {
    Http,
    Https,
    Stream,
    Admin,
    Status,
}

pub fn serve_command(binary: &str, enabled: &[Listen]) -> Command {
    let mut command = command(binary);
    command.arg("serve");
    for (listener, flag) in [
        (Listen::Http, "--listen"),
        (Listen::Https, "--listen-ssl"),
        (Listen::Stream, "--stream-listen"),
        (Listen::Admin, "--admin-listen"),
        (Listen::Status, "--status-listen"),
    ] {
        if !enabled.contains(&listener) {
            command.args([flag, "off"]);
        }
    }
    command
}

pub struct Gateway {
    child: Child,
    dir: tempfile::TempDir,
    addresses: Vec<(String, SocketAddr)>,
    error_log: std::path::PathBuf,
}

impl Gateway {
    pub fn start(command: &mut Command) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let report = dir.path().join("listeners");
        let prefix = command
            .get_args()
            .collect::<Vec<_>>()
            .windows(2)
            .find_map(|args| {
                (args[0] == "--prefix").then(|| std::path::Path::new(args[1]).to_owned())
            })
            .or_else(|| {
                command.get_envs().find_map(|(name, value)| {
                    (name == "KONG_PREFIX")
                        .then_some(value)
                        .flatten()
                        .map(std::path::PathBuf::from)
                })
            });
        let prefix = match prefix {
            Some(path) => command
                .get_current_dir()
                .unwrap_or(std::path::Path::new("."))
                .join(path),
            None if command.get_args().next().is_some_and(|arg| arg == "serve") => {
                // The default Kong prefix may be owned by another user.
                command.args([std::ffi::OsStr::new("--prefix"), dir.path().as_os_str()]);
                dir.path().to_owned()
            }
            None => dir.path().to_owned(),
        };
        let child = command
            .env(REPORT_FILE, &report)
            .stdout(fs::File::create(dir.path().join("stdout")).unwrap())
            .stderr(fs::File::create(dir.path().join("stderr")).unwrap())
            .spawn()
            .unwrap_or_else(|error| {
                panic!("could not launch {:?}: {error}", command.get_program())
            });
        let mut gateway = Self {
            child,
            dir,
            addresses: Vec::new(),
            error_log: prefix.join("logs/error.log"),
        };
        let deadline = Instant::now() + STARTUP_TIMEOUT;
        loop {
            if let Some(status) = gateway.child.try_wait().unwrap() {
                panic!(
                    "gateway exited during startup ({status})\n{}",
                    gateway.logs()
                );
            }
            match fs::read_to_string(&report) {
                Ok(contents) => {
                    if let Some(listeners) = contents.strip_suffix("ready\n") {
                        gateway.addresses = listeners
                            .lines()
                            .map(|line| {
                                let (kind, addr) = line.split_once(' ').expect("listener report");
                                (kind.to_owned(), addr.parse().expect("bound address"))
                            })
                            .collect();
                        return gateway;
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => panic!("could not read listener report: {error}"),
            }
            assert!(
                Instant::now() < deadline,
                "gateway startup timed out\n{}",
                gateway.logs()
            );
            thread::sleep(Duration::from_millis(5));
        }
    }

    pub fn addr(&self, kind: &str) -> SocketAddr {
        let mut matches = self.addresses.iter().filter(|(name, _)| name == kind);
        let (_, address) = matches.next().unwrap_or_else(|| {
            panic!(
                "missing {kind} listener in {:?}\n{}",
                self.addresses,
                self.logs()
            )
        });
        assert!(matches.next().is_none(), "multiple {kind} listeners");
        *address
    }

    pub fn hup(&self) {
        self.signal("-HUP");
    }

    pub fn reopen_logs(&self) {
        self.signal("-USR1");
    }

    fn signal(&self, name: &str) {
        assert!(
            Command::new("kill")
                .args([name, &self.child.id().to_string()])
                .status()
                .unwrap()
                .success()
        );
    }

    pub fn stdout(&self) -> String {
        self.read_log("stdout")
    }

    pub fn stderr(&self) -> String {
        self.read_log("stderr")
    }

    pub fn logs(&self) -> String {
        format!(
            "{}{}{}",
            self.stdout(),
            self.stderr(),
            fs::read_to_string(&self.error_log).unwrap_or_default()
        )
    }

    pub fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }

    fn read_log(&self, name: &str) -> String {
        String::from_utf8_lossy(&fs::read(self.dir.path().join(name)).unwrap()).into_owned()
    }
}

impl Drop for Gateway {
    fn drop(&mut self) {
        self.stop();
    }
}

pub fn listen_tcp(host: &str) -> TcpListener {
    TcpListener::bind((host, 0)).unwrap()
}

pub fn listen_tcp_async(host: &str) -> tokio::net::TcpListener {
    let listener = listen_tcp(host);
    listener.set_nonblocking(true).unwrap();
    tokio::net::TcpListener::from_std(listener).unwrap()
}

pub fn listen_udp() -> UdpSocket {
    UdpSocket::bind(EPHEMERAL).unwrap()
}

pub fn connect(addr: SocketAddr, timeout: Duration) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, timeout).unwrap();
    stream.set_read_timeout(Some(timeout)).unwrap();
    stream.set_write_timeout(Some(timeout)).unwrap();
    stream
}
