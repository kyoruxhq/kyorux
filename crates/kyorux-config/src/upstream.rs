use std::collections::BTreeMap;
use std::time::Duration;

use crate::Uuid;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Algorithm {
    #[default]
    RoundRobin,
    ConsistentHashing,
    LeastConnections,
    Latency,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum HashInput {
    #[default]
    None,
    Consumer,
    Ip,
    Header(String),
    Cookie {
        name: String,
        path: String,
    },
    Path,
    QueryArg(String),
    UriCapture(String),
}

#[derive(Clone, Debug)]
pub struct Upstream {
    pub id: Uuid,
    pub name: String,
    pub algorithm: Algorithm,
    pub hash_on: HashInput,
    pub hash_fallback: HashInput,
    pub slots: usize,
    pub healthchecks: Healthchecks,
    pub host_header: Option<String>,
    pub client_certificate: Option<Uuid>,
    pub use_srv_name: bool,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone, Debug)]
pub struct Target {
    pub id: Uuid,
    pub upstream: Uuid,
    pub host: String,
    pub port: u16,
    pub weight: u16,
    pub tags: Option<Vec<String>>,
    pub created_at: f64,
    pub updated_at: f64,
}

#[derive(Clone, Debug)]
pub struct Healthchecks {
    pub threshold: f64,
    pub active: ActiveHealthcheck,
    pub passive: CheckThresholds,
    pub passive_type: String,
}

#[derive(Clone, Debug)]
pub struct ActiveHealthcheck {
    pub kind: String,
    pub https_sni: Option<String>,
    pub https_verify_certificate: bool,
    pub timeout: Duration,
    pub concurrency: usize,
    pub http_path: String,
    pub headers: BTreeMap<String, Vec<String>>,
    pub healthy_interval: Duration,
    pub unhealthy_interval: Duration,
    pub thresholds: CheckThresholds,
}

#[derive(Clone, Debug)]
pub struct CheckThresholds {
    pub healthy_statuses: Vec<u16>,
    pub unhealthy_statuses: Vec<u16>,
    pub successes: u8,
    pub tcp_failures: u8,
    pub timeouts: u8,
    pub http_failures: u8,
}
