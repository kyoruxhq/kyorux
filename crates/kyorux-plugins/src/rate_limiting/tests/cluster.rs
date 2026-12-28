use std::collections::HashMap;
use std::sync::atomic::AtomicBool;

use super::*;
use crate::response_ratelimiting::ResponseRateLimitingFactory;

const SERVICE: &str = "33333333-3333-4333-8333-333333333333";

#[derive(Default)]
struct FakeCounters {
    down: AtomicBool,
    charges: Mutex<Vec<(ClusterCounter, f64)>>,
}

impl FakeCounters {
    fn take(&self) -> Vec<(ClusterCounter, f64)> {
        std::mem::take(&mut *self.charges.lock().unwrap())
    }
}

#[async_trait]
impl ClusterCounters for FakeCounters {
    async fn read(&self, counter: &ClusterCounter) -> PdkResult<Vec<i64>> {
        if self.down.load(Ordering::Relaxed) {
            return Err(PdkError::Internal("database is down".into()));
        }
        let mut rows = HashMap::new();
        for (charge, value) in self.charges.lock().unwrap().iter() {
            if (&charge.identifier, &charge.route_id) == (&counter.identifier, &counter.route_id) {
                for period in &charge.periods {
                    *rows.entry(period.clone()).or_default() += *value as i64;
                }
            }
        }
        let usage = counter.periods.iter();
        Ok(usage.map(|p| rows.get(p).copied().unwrap_or(0)).collect())
    }

    fn increment(self: Arc<Self>, counter: ClusterCounter, value: f64) {
        self.charges.lock().unwrap().push((counter, value));
    }
}

fn build(
    factory: &dyn PluginFactory,
    store: Option<&Arc<FakeCounters>>,
    config: &Value,
) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
    let settings = BuildSettings {
        cluster_counters: store.map(|store| store.clone() as _),
        ..Default::default()
    };
    let scope = PluginScope {
        service_id: Some(SERVICE.into()),
        ..Default::default()
    };
    settings.scope(|| factory.build(config, scope))
}

#[test]
fn cluster_policy_needs_a_database() {
    let store: Arc<FakeCounters> = Arc::default();
    let limits = json!({"calls": {"minute": 1}});
    let response = ResponseRateLimitingFactory::default();
    for (factory, limit) in [
        (&factory() as &dyn PluginFactory, json!({"minute": 1})),
        (&response, json!({"limits": limits})),
    ] {
        let config = |policy: &str| {
            let mut config = limit.clone();
            config["policy"] = json!(policy);
            config
        };
        assert!(build(factory, Some(&store), &config("cluster")).is_ok());
        for (store, policy, message) in [
            (None, "cluster", "expected one of: local, redis"),
            (
                Some(&store),
                "other",
                "expected one of: local, cluster, redis",
            ),
        ] {
            let errors = build(factory, store, &config(policy)).err().unwrap();
            assert_eq!(errors, [ConfigError::new("config.policy", message)]);
        }
    }
    let config = json!({"minute": 1, "policy": "cluster", "sync_rate": 1});
    let errors = build(&factory(), Some(&store), &config).err().unwrap();
    assert_eq!(
        errors[0].message,
        "sync_rate can only be used with the redis policy"
    );
}

#[tokio::test]
async fn cluster_policy_charges_configured_periods_and_blocks() {
    let store: Arc<FakeCounters> = Arc::default();
    let config = json!({"minute": 2, "year": 50, "policy": "cluster", "limit_by": "ip"});
    let plugin = build(&factory(), Some(&store), &config).ok().unwrap();
    let dicts = Arc::new(SharedDicts::new());
    for remaining in ["1", "0"] {
        let mut ctx = request(&dicts);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, 200);
        let headers = &ctx.response.headers;
        assert_eq!(headers["x-ratelimit-remaining-minute"], remaining);
        assert_eq!(headers["ratelimit-remaining"], remaining);
        assert_eq!(headers["ratelimit-reset"], "2");
    }
    let mut ctx = request(&dicts);
    assert_eq!(status(plugin.as_ref(), &mut ctx).await, 429);
    assert_eq!(ctx.response.headers["retry-after"], "2");
    assert_eq!(ctx.response.headers["x-ratelimit-remaining-year"], "48");

    let charges = store.take();
    assert_eq!(charges.len(), 2, "a blocked request is not charged");
    let period = |name: &str, start, ttl| ClusterPeriod {
        name: name.into(),
        start,
        ttl,
    };
    let expected = ClusterCounter {
        table: ClusterTable::RateLimiting,
        periods: vec![
            period("minute", 1_704_067_200, 60),
            period("year", 1_704_067_200, 31_536_000),
        ],
        identifier: "127.0.0.1".into(),
        service_id: SERVICE.into(),
        route_id: EMPTY_UUID.into(),
    };
    assert_eq!(charges[0], (expected, 1.0));

    let hidden = json!({"minute": 1, "policy": "cluster", "hide_client_headers": true});
    let plugin = build(&factory(), Some(&store), &hidden).ok().unwrap();
    for expected in [200, 429] {
        let mut ctx = request(&dicts);
        assert_eq!(status(plugin.as_ref(), &mut ctx).await, expected);
        assert!(ctx.response.headers.is_empty());
    }
}

#[tokio::test]
async fn cluster_lookup_failures_follow_fault_tolerant() {
    let store: Arc<FakeCounters> = Arc::default();
    let dicts = Arc::new(SharedDicts::new());
    let response = ResponseRateLimitingFactory::default();
    let header = json!({"minute": 1, "limit_by": "header", "header_name": "x-app"});
    // The last value is the number of charges that Kong still attempts.
    for (factory, mut config, bytes, down, charges) in [
        (
            &factory() as &dyn PluginFactory,
            json!({"minute": 1}),
            "a",
            true,
            1,
        ),
        (&factory(), header, "\u{ff}", false, 0),
        (
            &response,
            json!({"limits": {"calls": {"minute": 1}}}),
            "a",
            true,
            0,
        ),
    ] {
        store.down.store(down, Ordering::Relaxed);
        config["policy"] = json!("cluster");
        for tolerant in [true, false] {
            config["fault_tolerant"] = json!(tolerant);
            let plugin = build(factory, Some(&store), &config).ok().unwrap();
            let mut ctx = request(&dicts);
            // Latin-1 bytes are a valid header value but not valid UTF-8.
            let value: Vec<u8> = bytes.chars().map(|c| c as u8).collect();
            ctx.request
                .headers
                .insert("x-app", HeaderValue::from_bytes(&value).unwrap());
            let flow = plugin.access(&mut ctx).await;
            assert_eq!(matches!(flow, Ok(Flow::Continue)), tolerant);
            assert_eq!(flow.is_err(), !tolerant);
            assert!(ctx.response.headers.is_empty());
            assert_eq!(store.take().len(), if tolerant { charges } else { 0 });
        }
    }
}
