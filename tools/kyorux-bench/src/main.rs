use std::net::{SocketAddr, ToSocketAddrs};
use std::num::{NonZeroU16, NonZeroU32, NonZeroUsize};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use clap::Parser;
use http::{
    HeaderValue, Request, StatusCode, Uri,
    header::{AUTHORIZATION, HOST},
};
use http_body_util::{BodyExt, Full};
use hyper::client::conn::http1::{self, SendRequest};
use hyper_util::rt::TokioIo;
use serde::Serialize;
use tokio::{net::TcpStream, sync::mpsc, time::timeout_at};

const REQUEST_BUDGET: Duration = Duration::from_secs(2);

#[derive(Parser)]
#[command(about = "Benchmark a static HTTP/1.1 endpoint")]
struct Args {
    url: Uri,
    #[arg(long, default_value = "20")]
    seconds: NonZeroU32,
    /// Persistent connections (default: 64 for capacity, 256 for fixed rate).
    #[arg(long)]
    connections: Option<NonZeroU16>,
    #[arg(long, default_value = "3")]
    threads: NonZeroUsize,
    /// Requests per second on an independent schedule. Omit for closed-loop load.
    #[arg(long)]
    rate: Option<NonZeroU32>,
    /// Send apikey headers, cycling through this file's credentials.
    #[arg(long)]
    keys: Option<PathBuf>,
    /// Send a GET body of this many bytes on every request.
    #[arg(long, default_value_t = 0)]
    body_bytes: usize,
    /// Send an Authorization: Bearer header using the token in this file.
    #[arg(long)]
    bearer_file: Option<PathBuf>,
    /// Cycle through /open, /key and /full on the supplied authority.
    #[arg(long, requires = "keys", conflicts_with = "bearer_file")]
    mixed: bool,
    /// Stream 30s mixed samples at 60% of this RPS, bursting for the last minute of each 10.
    #[arg(long, requires = "mixed", conflicts_with = "rate")]
    soak_capacity: Option<NonZeroU32>,
}

#[derive(Default, Serialize)]
struct Errors {
    http: usize,
    io: usize,
    timeout: usize,
    dropped: usize,
}

#[derive(Default)]
struct Sample {
    latency: Vec<Duration>,
    completed_in_window: usize,
    started_in_window: usize,
    start_delays: Vec<Duration>,
    errors: Errors,
    non_2xx: usize,
    first_error_unix_us: Option<u128>,
    last_error_unix_us: Option<u128>,
}

struct Connection {
    address: SocketAddr,
    sender: Option<SendRequest<Full<Bytes>>>,
    request: Request<Full<Bytes>>,
}

fn unix_us() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_micros()
}

impl Sample {
    fn record_error(&mut self) {
        let now = unix_us();
        self.first_error_unix_us.get_or_insert(now);
        self.last_error_unix_us = Some(now);
    }
}

impl Connection {
    fn prepare<'a>(
        &mut self,
        ordinal: u64,
        mixed: bool,
        keys: &'a [HeaderValue],
    ) -> Option<&'a HeaderValue> {
        if mixed {
            let path = ["/open", "/key", "/full"][(ordinal % 3) as usize];
            *self.request.uri_mut() = Uri::from_static(path);
            if path == "/open" {
                return None;
            }
        }
        (!keys.is_empty()).then(|| &keys[(ordinal % keys.len() as u64) as usize])
    }

    async fn get(
        &mut self,
        key: Option<&HeaderValue>,
        on_send: impl FnOnce(),
    ) -> Result<StatusCode> {
        let sender = match &mut self.sender {
            Some(sender) if !sender.is_closed() => sender,
            _ => {
                let stream = TcpStream::connect(self.address).await?;
                stream.set_nodelay(true)?;
                let (sender, connection) = http1::handshake(TokioIo::new(stream)).await?;
                tokio::spawn(connection);
                self.sender.insert(sender)
            }
        };
        let mut request = self.request.clone();
        if let Some(key) = key {
            request.headers_mut().insert("apikey", key.clone());
        }
        sender.ready().await?;
        on_send();
        let response = sender.send_request(request).await?;
        let status = response.status();
        response.into_body().collect().await?;
        Ok(status)
    }

    async fn measure(
        &mut self,
        key: Option<&HeaderValue>,
        scheduled: Instant,
        deadline: Instant,
        fixed: bool,
        sample: &mut Sample,
    ) {
        let expires = scheduled + REQUEST_BUDGET;
        if fixed && Instant::now() >= expires {
            sample.errors.dropped += 1;
            sample.record_error();
            return;
        }
        let on_send = || {
            if fixed {
                let now = Instant::now();
                sample.started_in_window += usize::from(now < deadline);
                sample.start_delays.push(now - scheduled);
            }
        };
        match timeout_at(expires.into(), self.get(key, on_send)).await {
            Ok(Ok(StatusCode::OK)) => {
                let now = Instant::now();
                if fixed && now > expires {
                    sample.errors.timeout += 1;
                    sample.record_error();
                    return;
                }
                sample.completed_in_window += usize::from(now <= deadline);
                sample.latency.push(now - scheduled);
                return;
            }
            Ok(Ok(status)) => {
                sample.errors.http += 1;
                sample.non_2xx += usize::from(!status.is_success());
            }
            Ok(Err(_)) => {
                self.sender = None;
                sample.errors.io += 1;
            }
            Err(_) => {
                self.sender = None;
                sample.errors.timeout += 1;
            }
        }
        sample.record_error();
    }
}

/// Slot ordinals are interleaved among connections, with no fractional period drift.
fn arrival_offset(ordinal: u64, rate: u64) -> Duration {
    Duration::new(
        ordinal / rate,
        (ordinal % rate * 1_000_000_000 / rate) as u32,
    )
}

fn connection_schedule(
    worker: u64,
    connections: usize,
    offered: u64,
    rate: u64,
) -> impl Iterator<Item = (u64, Duration)> {
    (worker..offered)
        .step_by(connections)
        .map(move |ordinal| (ordinal, arrival_offset(ordinal, rate)))
}

#[derive(Serialize)]
struct Summary {
    start_unix_us: u128,
    rps: f64,
    responses: usize,
    offered: Option<u64>,
    started_in_window: Option<usize>,
    completed_in_window: usize,
    p99_start_delay_ms: Option<f64>,
    max_start_delay_ms: Option<f64>,
    p50_ms: Option<f64>,
    p95_ms: Option<f64>,
    p99_ms: Option<f64>,
    max_ms: Option<f64>,
    errors: Errors,
    non_2xx: usize,
    first_error_unix_us: Option<u128>,
    last_error_unix_us: Option<u128>,
}

fn percentile(sorted: &[Duration], percent: usize) -> Option<f64> {
    let rank = (sorted.len() * percent).div_ceil(100);
    sorted
        .get(rank.saturating_sub(1))
        .map(|d| d.as_secs_f64() * 1_000.0)
}

const INTERVAL: u64 = 30;

fn soak_rate(capacity: u64, window: u64) -> u64 {
    if window % 20 >= 18 {
        capacity
    } else {
        (capacity * 3 / 5).max(1)
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    ensure!(
        args.url.scheme_str() == Some("http"),
        "expected an http URL"
    );
    let authority = args.url.authority().context("missing URL authority")?;
    let host = authority.host().trim_matches(['[', ']']);
    let address = (host, authority.port_u16().unwrap_or(80))
        .to_socket_addrs()?
        .next()
        .context("URL did not resolve to an address")?;
    let mut request = Request::get(args.url.path_and_query().map_or("/", |path| path.as_str()))
        .header(HOST, authority.as_str());
    if let Some(path) = args.bearer_file {
        let token = std::fs::read_to_string(path)?;
        let token = token.trim();
        ensure!(!token.is_empty(), "expected a nonempty bearer token");
        request = request.header(AUTHORIZATION, format!("Bearer {token}"));
    }
    if args.body_bytes > 0 {
        request = request.header(http::header::CONTENT_LENGTH, args.body_bytes);
    }
    let request = request.body(Full::new(Bytes::from(vec![b'x'; args.body_bytes])))?;
    let keys: Vec<HeaderValue> = match args.keys {
        Some(path) => {
            let contents = std::fs::read_to_string(path)?;
            let keys = contents
                .lines()
                .map(HeaderValue::from_str)
                .collect::<Result<Vec<_>, _>>()?;
            ensure!(
                !keys.is_empty() && keys.iter().all(|key| !key.is_empty()),
                "expected nonempty keys"
            );
            keys
        }
        None => Vec::new(),
    };

    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(args.threads.get())
        .enable_all()
        .build()?;
    let rate = args.rate.map(|rate| u64::from(rate.get()));
    let capacity = args.soak_capacity.map(|n| u64::from(n.get()));
    let fixed = rate.is_some() || capacity.is_some();
    let connections = args
        .connections
        .map_or(if fixed { 256 } else { 64 }, |n| u64::from(n.get()));
    let keys: Arc<[_]> = keys.into();
    let seconds = u64::from(args.seconds.get());
    ensure!(
        capacity.is_none() || seconds.is_multiple_of(INTERVAL),
        "soak duration must be a multiple of 30 seconds"
    );
    let width = if capacity.is_some() {
        INTERVAL
    } else {
        seconds
    };
    let duration = Duration::from_secs(width);
    let delay = Duration::from_millis(100);
    let start_unix_us = unix_us() + delay.as_micros();
    let start = Instant::now() + delay;
    if capacity.is_some() {
        println!("{{\"start_unix_us\":{start_unix_us}}}");
    }
    let mut workers = Vec::new();
    let mut samples = Vec::new();
    for worker in 0..connections {
        let keys = Arc::clone(&keys);
        let mut connection = Connection {
            address,
            sender: None,
            request: request.clone(),
        };
        // One FIFO per connection keeps adjacent samples separate while the
        // main thread sorts the previous interval off the load runtime.
        let (tx, rx) = mpsc::channel(1);
        samples.push(rx);
        workers.push(runtime.spawn(async move {
            for window in 0..seconds / width {
                let mut sample = Sample::default();
                let begin = start + Duration::from_secs(window * width);
                let deadline = begin + duration;
                if let Some(rate) = capacity.map(|n| soak_rate(n, window)).or(rate) {
                    for (ordinal, offset) in
                        connection_schedule(worker, connections as usize, width * rate, rate)
                    {
                        let scheduled = begin + offset;
                        if scheduled > Instant::now() {
                            tokio::time::sleep_until(scheduled.into()).await;
                        }
                        let key = connection.prepare(ordinal, args.mixed, &keys);
                        connection
                            .measure(key, scheduled, deadline, true, &mut sample)
                            .await;
                    }
                } else {
                    let mut ordinal = worker;
                    tokio::time::sleep_until(begin.into()).await;
                    loop {
                        let now = Instant::now();
                        if now >= deadline {
                            break;
                        }
                        let key = connection.prepare(ordinal, args.mixed, &keys);
                        connection
                            .measure(key, now, deadline, false, &mut sample)
                            .await;
                        ordinal += connections;
                    }
                }
                if tx.send(sample).await.is_err() {
                    break;
                }
            }
        }));
    }
    for window in 0..seconds / width {
        let offered = capacity
            .map(|n| soak_rate(n, window))
            .or(rate)
            .map(|r| r * width);
        let timestamp = start_unix_us + u128::from(window) * duration.as_micros();
        let summary = summarize(&mut samples, timestamp, duration, offered)?;
        println!("{}", serde_json::to_string(&summary)?);
    }
    for worker in workers {
        runtime.block_on(worker)?;
    }
    Ok(())
}

fn summarize(
    samples: &mut [mpsc::Receiver<Sample>],
    start_unix_us: u128,
    duration: Duration,
    offered: Option<u64>,
) -> Result<Summary> {
    let mut all = Sample::default();
    for rx in samples {
        let sample = rx.blocking_recv().context("load worker stopped")?;
        all.non_2xx += sample.non_2xx;
        all.first_error_unix_us = all
            .first_error_unix_us
            .into_iter()
            .chain(sample.first_error_unix_us)
            .min();
        all.last_error_unix_us = all.last_error_unix_us.max(sample.last_error_unix_us);
        all.latency.extend(sample.latency);
        all.completed_in_window += sample.completed_in_window;
        all.started_in_window += sample.started_in_window;
        all.start_delays.extend(sample.start_delays);
        all.errors.dropped += sample.errors.dropped;
        all.errors.http += sample.errors.http;
        all.errors.io += sample.errors.io;
        all.errors.timeout += sample.errors.timeout;
    }
    all.latency.sort_unstable();
    all.start_delays.sort_unstable();
    let responses = all.latency.len();
    let completed = if offered.is_some() {
        responses
    } else {
        all.completed_in_window
    };
    Ok(Summary {
        start_unix_us,
        rps: completed as f64 / duration.as_secs_f64(),
        responses,
        offered,
        started_in_window: offered.map(|_| all.started_in_window),
        completed_in_window: all.completed_in_window,
        p99_start_delay_ms: percentile(&all.start_delays, 99),
        max_start_delay_ms: percentile(&all.start_delays, 100),
        p50_ms: percentile(&all.latency, 50),
        p95_ms: percentile(&all.latency, 95),
        p99_ms: percentile(&all.latency, 99),
        max_ms: percentile(&all.latency, 100),
        errors: all.errors,
        non_2xx: all.non_2xx,
        first_error_unix_us: all.first_error_unix_us,
        last_error_unix_us: all.last_error_unix_us,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mixed_connections_rotate_paths_without_sending_open_credentials() {
        let mut connection = Connection {
            address: "127.0.0.1:8000".parse().unwrap(),
            sender: None,
            request: Request::new(Full::default()),
        };
        let keys = [HeaderValue::from_static("a"), HeaderValue::from_static("b")];
        for (n, path, key) in [
            (0, "/open", None),
            (1, "/key", Some(&keys[1])),
            (2, "/full", Some(&keys[0])),
            (3, "/open", None),
        ] {
            assert_eq!(connection.prepare(n, true, &keys), key);
            assert_eq!(connection.request.uri().path(), path);
        }
    }

    #[test]
    fn soak_bursts_for_two_intervals_per_ten_minutes() {
        let bursts: Vec<_> = (0..60).filter(|&n| soak_rate(100, n) == 100).collect();
        assert_eq!(bursts, [18, 19, 38, 39, 58, 59]);
        assert_eq!(soak_rate(100, 20), 60);
    }

    #[test]
    fn arrival_offsets_do_not_drift_at_fractional_periods() {
        assert_eq!(arrival_offset(0, 30_000), Duration::ZERO);
        assert_eq!(arrival_offset(1, 30_000), Duration::from_nanos(33_333));
        assert_eq!(arrival_offset(3, 30_000), Duration::from_micros(100));
        assert_eq!(arrival_offset(30_000, 30_000), Duration::from_secs(1));
        assert_eq!(
            arrival_offset(30_001, 30_000),
            Duration::from_nanos(1_000_033_333)
        );
        assert_eq!(
            arrival_offset(u64::from(u32::MAX) * 20, u64::from(u32::MAX)),
            Duration::from_secs(20)
        );
    }

    #[test]
    fn connection_ordinals_cover_the_half_open_window() {
        for (rate, connections) in [(25_001, 256), (29, 64)] {
            let offered = 2 * rate;
            let mut ordinals = (0..connections as u64)
                .flat_map(|worker| connection_schedule(worker, connections, offered, rate))
                .map(|(ordinal, offset)| {
                    assert!(offset < Duration::from_secs(2));
                    ordinal
                })
                .collect::<Vec<_>>();
            ordinals.sort_unstable();
            assert!(ordinals.into_iter().eq(0..offered));
            assert!(arrival_offset(offered - 1, rate) < Duration::from_secs(2));
            assert_eq!(arrival_offset(offered, rate), Duration::from_secs(2));
        }
    }

    #[test]
    fn nearest_rank_percentiles_and_empty_samples() {
        let values = [1, 2, 3, 4].map(Duration::from_millis);
        assert_eq!(percentile(&values, 50), Some(2.0));
        assert_eq!(percentile(&values, 95), Some(4.0));
        assert_eq!(percentile(&values, 99), Some(4.0));
        assert_eq!(percentile(&values, 100), Some(4.0));
        assert_eq!(percentile(&[], 50), None);
    }
}
