use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::process::Command;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
pub const IMAGE: &str = "ghcr.io/kyoruxhq/kyorux-gateway:1.0.2";
pub fn docker(args: &[&str]) -> String {
    let output = Command::new("docker").args(args).output().unwrap();
    assert!(
        output.status.success(),
        "docker {}: {}",
        args[0],
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_owned()
}

pub struct Docker {
    network: String,
    containers: Vec<String>,
}

impl Docker {
    pub fn new() -> Self {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let network = format!("kyorux-test-{}-{stamp}", std::process::id());
        docker(&["network", "create", &network]);
        Self {
            network,
            containers: Vec::new(),
        }
    }

    pub fn run(&mut self, arguments: &[&str]) -> String {
        let mut args = vec!["run", "--rm", "--network", &self.network];
        args.extend_from_slice(arguments);
        let id = docker(&args);
        if arguments.contains(&"-d") {
            self.containers.push(id.clone());
        }
        id
    }

    pub fn gateway(&self) -> std::net::IpAddr {
        let networks: Value =
            serde_json::from_str(&docker(&["network", "inspect", &self.network])).unwrap();
        let address = networks[0]["IPAM"]["Config"][0]["Gateway"]
            .as_str()
            .expect("Docker bridge gateway");
        address.parse().expect("Docker gateway IP address")
    }
}

impl Drop for Docker {
    fn drop(&mut self) {
        for id in self.containers.iter().rev() {
            let _ = Command::new("docker")
                .args(["stop", "-t", "1", id])
                .output();
        }
        let _ = Command::new("docker")
            .args(["network", "rm", &self.network])
            .output();
    }
}

pub fn published(container: &str, port: &str) -> SocketAddr {
    docker(&["port", container, port]).parse().unwrap()
}

pub fn wait(what: &str, mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(22);
    loop {
        if check() {
            return;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        thread::sleep(Duration::from_millis(100));
    }
}

pub struct Response {
    pub status: u16,
    pub headers: BTreeMap<String, String>,
    pub body: Value,
}

impl Response {
    pub fn expect(self, status: u16) -> Value {
        assert_eq!(self.status, status, "response: {}", self.body);
        self.body
    }
}

pub fn request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    content: Option<(&str, String)>,
    headers: &[(&str, &str)],
) -> Response {
    let mut curl = Command::new("curl");
    curl.args([
        "--silent",
        "--show-error",
        "--include",
        "--max-time",
        "5",
        "--request",
        method,
    ]);
    if let Some((kind, body)) = content {
        curl.args([
            "--header",
            &format!("content-type: {kind}"),
            "--data-binary",
            &body,
        ]);
    }
    for (name, value) in headers {
        curl.args(["--header", &format!("{name}: {value}")]);
    }
    let output = curl.arg(format!("http://{addr}{path}")).output().unwrap();
    if !output.status.success() {
        return Response {
            status: 0,
            headers: BTreeMap::new(),
            body: Value::Null,
        };
    }
    let output = String::from_utf8(output.stdout).unwrap();
    let (headers, body) = output.split_once("\r\n\r\n").expect("response headers");
    let mut headers = headers.lines();
    let status = headers
        .next()
        .unwrap()
        .split_ascii_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    Response {
        status,
        headers: headers
            .map(|line| {
                let (name, value) = line.split_once(':').unwrap();
                (name.to_ascii_lowercase(), value.trim().to_owned())
            })
            .collect(),
        body: if body.is_empty() {
            Value::Null
        } else {
            serde_json::from_str(body).unwrap_or_else(|_| json!(body))
        },
    }
}

pub fn admin(addr: SocketAddr, method: &str, path: &str, body: Value) -> Response {
    request(
        addr,
        method,
        path,
        (!body.is_null()).then(|| ("application/json", body.to_string())),
        &[],
    )
}

pub const PG: [&str; 6] = [
    "-e",
    "KONG_DATABASE=postgres",
    "-e",
    "KONG_PG_HOST=db",
    "-e",
    "KONG_PG_PASSWORD=test",
];
pub fn database(docker_net: &mut Docker) -> (String, SocketAddr) {
    let postgres = docker_net.run(&[
        "-d",
        "--network-alias",
        "db",
        "-p",
        "127.0.0.1::5432",
        "-e",
        "POSTGRES_USER=kong",
        "-e",
        "POSTGRES_PASSWORD=test",
        "postgres:16-alpine",
    ]);
    wait("PostgreSQL", || {
        docker(&[
            "exec",
            &postgres,
            "sh",
            "-c",
            "pg_isready -h 127.0.0.1 -U kong || true",
        ])
        .contains("accepting connections")
    });
    let db = published(&postgres, "5432/tcp");
    let mut bootstrap = PG.to_vec();
    bootstrap.extend([IMAGE, "kong", "migrations", "bootstrap"]);
    docker_net.run(&bootstrap);
    (postgres, db)
}
