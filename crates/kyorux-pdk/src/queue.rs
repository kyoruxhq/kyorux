//! Per-revision, named, drop-oldest delivery queues (kong/tools/queue.lua).
use crate::{ConfigError, RevisionTasks, schema::ConfigReader};
use async_trait::async_trait;
use bytes::Bytes;
use std::{
    collections::VecDeque,
    sync::{Arc, Mutex},
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::JoinSet,
    time::{Instant, sleep, timeout_at},
};

#[derive(Debug, Clone)]
pub struct QueueConfig {
    pub max_batch_size: usize,
    pub max_coalescing_delay: Duration,
    pub max_entries: usize,
    pub max_bytes: Option<usize>,
    pub max_retry_time: Option<Duration>,
    pub initial_retry_delay: Duration,
    pub max_retry_delay: Duration,
    pub concurrency_limit: i32,
}
impl Default for QueueConfig {
    fn default() -> Self {
        Self {
            max_batch_size: 1,
            max_coalescing_delay: Duration::from_secs(1),
            max_entries: 10000,
            max_bytes: Some(64 * 1024 * 1024),
            max_retry_time: Some(Duration::from_secs(60)),
            initial_retry_delay: Duration::from_millis(10),
            max_retry_delay: Duration::from_secs(60),
            concurrency_limit: 1,
        }
    }
}

impl QueueConfig {
    pub fn parse(config: &serde_json::Value) -> Result<Self, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let mut q = Self::default();
        for (name, field) in [
            ("max_batch_size", &mut q.max_batch_size),
            ("max_entries", &mut q.max_entries),
        ] {
            if let Some(n) = r.opt_number(name) {
                if n.fract() != 0.0 || !(1.0..=1_000_000.0).contains(&n) {
                    r.error(name, "expected an integer between 1 and 1000000");
                } else {
                    *field = n as usize;
                }
            }
        }
        for (name, field, min, max) in [
            (
                "max_coalescing_delay",
                &mut q.max_coalescing_delay,
                0.,
                3600.,
            ),
            (
                "initial_retry_delay",
                &mut q.initial_retry_delay,
                0.001,
                1_000_000.,
            ),
            ("max_retry_delay", &mut q.max_retry_delay, 0.001, 1_000_000.),
        ] {
            if let Some(n) = r.opt_number(name) {
                if !(min..=max).contains(&n) {
                    r.error(name, format!("value must be between {min} and {max}"));
                } else {
                    *field = Duration::from_secs_f64(n);
                }
            }
        }
        if let Some(n) = r.opt_number("max_retry_time") {
            if n < 0. {
                q.max_retry_time = None;
            } else if let Ok(t) = Duration::try_from_secs_f64(n) {
                q.max_retry_time = Some(t);
            } else {
                r.error("max_retry_time", "invalid duration");
            }
        }
        if let Some(v) = r.value("max_bytes").filter(|v| !v.is_null()) {
            q.max_bytes = v
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .filter(|&n| n > 0);
            if q.max_bytes.is_none() && v.as_str() != Some("unlimited") {
                r.error("max_bytes", "expected a positive integer or 'unlimited'");
            }
        }
        if let Some(n) = r.opt_number("concurrency_limit") {
            if n.abs() != 1. {
                r.error("concurrency_limit", "expected one of: -1, 1");
            } else {
                q.concurrency_limit = n as i32;
            }
        }
        r.finish()?;
        Ok(q)
    }
}

#[async_trait]
pub trait BatchHandler: Send + Sync {
    /// Return false to request a retry. Avoid exposing payloads in diagnostics.
    async fn send(&self, batch: &[Bytes]) -> bool;
}

const MIN_WAIT: Duration = Duration::from_millis(50);

struct State {
    // Set only while the consumer is waiting for more entries in a batch.
    batch_deadline: Option<Instant>,
    entries: VecDeque<Bytes>,
    bytes: usize,
    in_flight_bytes: usize,
    handler: Arc<dyn BatchHandler>,
}

impl State {
    // Both sides use the same cutoff. An arrival in the last 50 ms
    // releases a partial batch, and the timer handles an idle queue.
    fn waiting_for_more(&self, batch_size: usize) -> bool {
        self.entries.len() < batch_size
            && self.batch_deadline.is_some_and(|deadline| {
                deadline.saturating_duration_since(Instant::now()) >= MIN_WAIT
            })
    }
}

struct Queue {
    config: QueueConfig,
    state: Mutex<State>,
    ready: Notify,
}

#[derive(Clone)]
pub struct BatchQueue {
    queue: Arc<Queue>,
    handler: Arc<dyn BatchHandler>,
}

impl RevisionTasks {
    pub fn queue(
        &mut self,
        name: String,
        config: QueueConfig,
        handler: Arc<dyn BatchHandler>,
    ) -> BatchQueue {
        if config.concurrency_limit == 1
            && let Some(existing) = self.queues.get(&name)
        {
            return BatchQueue {
                queue: existing.queue.clone(),
                handler,
            };
        }
        let queue = Arc::new(Queue {
            config,
            state: Mutex::new(State {
                batch_deadline: None,
                entries: VecDeque::new(),
                bytes: 0,
                in_flight_bytes: 0,
                handler: handler.clone(),
            }),
            ready: Notify::new(),
        });
        self.spawn(queue.clone().run());
        let handle = BatchQueue { queue, handler };
        if handle.queue.config.concurrency_limit == 1 {
            self.queues.insert(name, handle.clone());
        }
        handle
    }
}

impl BatchQueue {
    /// Returns false if the new entry was discarded.
    pub fn enqueue(&self, entry: Bytes) -> bool {
        self.push(entry, true)
    }

    /// OTLP logs keep older entries when the queue fills.
    pub fn enqueue_if_space(&self, entry: Bytes) -> bool {
        self.push(entry, false)
    }

    fn push(&self, entry: Bytes, evict: bool) -> bool {
        let config = &self.queue.config;
        let limit = config.max_bytes.unwrap_or(usize::MAX);
        if entry.len() > limit || config.max_entries == 0 {
            tracing::warn!(
                entry_bytes = entry.len(),
                max_bytes = limit,
                "queue limit, discarded incoming entry"
            );
            return false;
        }
        let mut state = self.queue.state.lock().unwrap();
        let available = limit - state.in_flight_bytes;
        if entry.len() > available {
            drop(state);
            tracing::warn!(
                entry_bytes = entry.len(),
                max_bytes = limit,
                "queue busy, discarded incoming entry"
            );
            return false;
        }
        if !evict
            && (state.entries.len() >= config.max_entries || entry.len() > available - state.bytes)
        {
            return false;
        }
        let mut dropped = 0;
        while state.entries.len() >= config.max_entries || entry.len() > available - state.bytes {
            state.bytes -= state.entries.pop_front().unwrap().len();
            dropped += 1;
        }
        state.bytes += entry.len();
        state.entries.push_back(entry);
        state.handler = self.handler.clone();
        let notify = !state.waiting_for_more(config.max_batch_size);
        drop(state);
        if dropped > 0 {
            tracing::warn!(
                dropped,
                max_bytes = limit,
                "queue full, discarded oldest entries"
            );
        }
        if notify {
            self.queue.ready.notify_one();
        }
        true
    }
}

impl Queue {
    async fn next(&self) -> Vec<Bytes> {
        let q = &self.config;
        while self.state.lock().unwrap().entries.is_empty() {
            self.ready.notified().await;
        }
        let deadline = Instant::now() + q.max_coalescing_delay;
        let single = q.concurrency_limit == -1 || q.max_coalescing_delay < MIN_WAIT;
        let size = if single { 1 } else { q.max_batch_size.max(1) };
        if size > 1 {
            self.state.lock().unwrap().batch_deadline = Some(deadline);
        }
        while self.state.lock().unwrap().waiting_for_more(size) {
            if timeout_at(deadline, self.ready.notified()).await.is_err() {
                break;
            }
        }
        let mut state = self.state.lock().unwrap();
        state.batch_deadline = None;
        let count = size.min(state.entries.len());
        let batch: Vec<_> = state.entries.drain(..count).collect();
        let bytes = batch.iter().map(Bytes::len).sum::<usize>();
        state.bytes -= bytes;
        state.in_flight_bytes += bytes;
        batch
    }

    async fn run(self: Arc<Self>) {
        let mut concurrent = JoinSet::new();
        loop {
            let batch = self.next().await;
            if self.config.concurrency_limit == -1 {
                // One entry per delivery, bounded even under a stalled collector.
                while concurrent.try_join_next().is_some() {}
                if concurrent.len() >= 32 {
                    concurrent.join_next().await;
                }
                let queue = self.clone();
                concurrent.spawn(async move {
                    queue.deliver(batch).await;
                });
            } else {
                self.deliver(batch).await;
            }
        }
    }

    async fn deliver(&self, batch: Vec<Bytes>) {
        use futures_util::FutureExt;
        let start = Instant::now();
        let mut delay = self
            .config
            .initial_retry_delay
            .min(self.config.max_retry_delay);
        loop {
            let handler = self.state.lock().unwrap().handler.clone();
            if std::panic::AssertUnwindSafe(handler.send(&batch))
                .catch_unwind()
                .await
                .unwrap_or(false)
            {
                break;
            }
            if self
                .config
                .max_retry_time
                .is_none_or(|max| start.elapsed() > max)
            {
                tracing::error!(
                    entries = batch.len(),
                    "queue retry time exceeded, discarding batch"
                );
                break;
            }
            tracing::warn!(?delay, "queue delivery failed, retrying");
            sleep(delay).await;
            delay = delay.saturating_mul(2).min(self.config.max_retry_delay);
        }
        let bytes = batch.iter().map(Bytes::len).sum::<usize>();
        drop(batch);
        self.state.lock().unwrap().in_flight_bytes -= bytes;
    }
}
