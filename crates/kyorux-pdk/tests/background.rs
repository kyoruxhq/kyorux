use async_trait::async_trait;
use bytes::Bytes;
use kyorux_pdk::{
    RevisionTasks,
    queue::{BatchHandler, QueueConfig},
};
use serde_json::json;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::Notify,
    task::{JoinSet, yield_now},
    time::{Instant, advance},
};

#[derive(Default)]
struct Handler {
    events: Mutex<Vec<(Instant, Vec<Bytes>)>>,
    failures: usize,
}

#[async_trait]
impl BatchHandler for Handler {
    async fn send(&self, batch: &[Bytes]) -> bool {
        let mut events = self.events.lock().unwrap();
        events.push((Instant::now(), batch.to_vec()));
        events.len() > self.failures
    }
}

#[tokio::test(start_paused = true)]
async fn deferred_start_and_cancellation_stop_intervals_and_pending_delivery() {
    let calls = Arc::new(AtomicUsize::new(0));
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    let counter = calls.clone();
    tasks
        .interval(Duration::from_secs(2), move || {
            let counter = counter.clone();
            async move {
                counter.fetch_add(1, Ordering::Relaxed);
            }
        })
        .unwrap();
    let handler = Arc::new(Handler::default());
    let q = tasks.queue(
        "delayed".into(),
        QueueConfig {
            max_batch_size: 2,
            max_coalescing_delay: Duration::from_secs(10),
            ..Default::default()
        },
        handler.clone(),
    );
    q.enqueue("one".into());
    advance(Duration::from_secs(15)).await;
    assert_eq!(calls.load(Ordering::Relaxed), 0);
    tasks.start(&mut jobs);
    yield_now().await;
    advance(Duration::from_secs(2)).await;
    yield_now().await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    jobs.shutdown().await;
    advance(Duration::from_secs(15)).await;
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    assert!(handler.events.lock().unwrap().is_empty());
}

#[tokio::test(start_paused = true)]
async fn sharing_eviction_batch_deadline_and_backoff() {
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    let config = QueueConfig::parse(
        &json!({"max_batch_size":2,"max_entries":2,"max_bytes":4,"max_retry_delay":0.015}),
    )
    .unwrap();
    let handler = Arc::new(Handler {
        failures: 3,
        ..Default::default()
    });
    let a = tasks.queue("logs".into(), config.clone(), Arc::new(Handler::default()));
    let b = tasks.queue("logs".into(), config, handler.clone());
    a.enqueue("0".into());
    b.enqueue("1".into());
    assert!(!b.enqueue_if_space("discard".into()));
    assert!(!b.enqueue_if_space("2".into()));
    b.enqueue("2".into());
    assert!(!b.enqueue("12345".into()));
    tasks.start(&mut jobs);
    yield_now().await;
    for ms in [10, 15, 15] {
        advance(Duration::from_millis(ms)).await;
        yield_now().await;
    }
    {
        let events = handler.events.lock().unwrap();
        assert_eq!(events.len(), 4);
        assert!(
            events
                .iter()
                .all(|(_, batch)| batch == &[Bytes::from("1"), Bytes::from("2")])
        );
        assert_eq!(
            events[3].0.duration_since(events[0].0),
            Duration::from_millis(40)
        );
    }
    a.enqueue("abc".into());
    b.enqueue("def".into());
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap().len(), 4);
    advance(Duration::from_secs(1)).await;
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap()[4].1, ["def"]);
}

#[tokio::test(start_paused = true)]
async fn partial_batches_keep_their_deadline_and_wake_for_late_arrivals() {
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    let handler = Arc::new(Handler::default());
    let q = tasks.queue(
        "logs".into(),
        QueueConfig {
            max_batch_size: 3,
            max_coalescing_delay: Duration::from_millis(100),
            ..Default::default()
        },
        handler.clone(),
    );
    tasks.start(&mut jobs);
    yield_now().await;

    q.enqueue("one".into());
    yield_now().await;
    advance(Duration::from_millis(20)).await;
    q.enqueue("two".into());
    yield_now().await;
    assert!(handler.events.lock().unwrap().is_empty());
    q.enqueue("three".into());
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap()[0].1, ["one", "two", "three"]);

    q.enqueue("four".into());
    yield_now().await;
    advance(Duration::from_millis(51)).await;
    q.enqueue("five".into());
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap()[1].1, ["four", "five"]);

    q.enqueue("six".into());
    yield_now().await;
    advance(Duration::from_millis(50)).await;
    q.enqueue("seven".into());
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap().len(), 2);
    advance(Duration::from_millis(50)).await;
    yield_now().await;
    assert_eq!(handler.events.lock().unwrap()[2].1, ["six", "seven"]);
}

#[tokio::test(start_paused = true)]
async fn parallel_deliveries_are_singletons_and_minus_one_disables_retries() {
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    let config =
        QueueConfig::parse(&json!({"max_batch_size":2,"concurrency_limit":-1,"max_retry_time":-1}))
            .unwrap();
    let handler = Arc::new(Handler {
        failures: 100,
        ..Default::default()
    });
    let q = tasks.queue("logs".into(), config, handler.clone());
    q.enqueue("one".into());
    q.enqueue("two".into());
    tasks.start(&mut jobs);
    yield_now().await;
    advance(Duration::from_secs(5)).await;
    yield_now().await;
    let events = handler.events.lock().unwrap();
    assert_eq!(events.len(), 2);
    assert!(events.iter().all(|(_, batch)| batch.len() == 1));
}

#[test]
fn schema_checks_all_queue_fields() {
    let errors = QueueConfig::parse(&json!({"max_batch_size":0,"max_entries":1000001,"max_retry_delay":0,
        "max_coalescing_delay":3601,"initial_retry_delay":-1,"concurrency_limit":2,"max_bytes":0,"unknown":0})).unwrap_err();
    assert_eq!(errors.len(), 8);
    for config in [json!({}), json!({"max_bytes": null})] {
        assert_eq!(
            QueueConfig::parse(&config).unwrap().max_bytes,
            Some(64 * 1024 * 1024)
        );
    }
    assert_eq!(
        QueueConfig::parse(&json!({"max_bytes": "unlimited"}))
            .unwrap()
            .max_bytes,
        None
    );
}

#[derive(Default)]
struct StalledHandler {
    started: Notify,
    release: Notify,
    finished: Notify,
}

#[async_trait]
impl BatchHandler for StalledHandler {
    async fn send(&self, _: &[Bytes]) -> bool {
        self.started.notify_one();
        self.release.notified().await;
        self.finished.notify_one();
        true
    }
}

#[tokio::test]
async fn queue_budget_includes_entries_in_delivery() {
    let mut tasks = RevisionTasks::default();
    let mut jobs = JoinSet::new();
    let handler = Arc::new(StalledHandler::default());
    let queue = tasks.queue(
        "logs".into(),
        QueueConfig {
            max_bytes: Some(4),
            ..Default::default()
        },
        handler.clone(),
    );
    assert!(queue.enqueue("four".into()));
    tasks.start(&mut jobs);
    handler.started.notified().await;
    assert!(!queue.enqueue("1".into()));
    handler.release.notify_one();
    handler.finished.notified().await;
    assert!(queue.enqueue("four".into()));
}
