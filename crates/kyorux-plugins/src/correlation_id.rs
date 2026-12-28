//! `correlation-id`, ported from kyorux-gateway
//! `kong/plugins/correlation-id/{handler,schema}.lua` at `8721e38d9`.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, LazyLock};

use async_trait::async_trait;
use http::{HeaderName, HeaderValue};
use kyorux_pdk::schema::ConfigReader;
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, PdkResult, PluginFactory, PluginInstance, PluginScope,
};
use serde_json::Value;
use uuid::Uuid;

/// `worker_uuid` / `worker_counter`: one per process, shared by every
/// configured instance as in Kong (one per nginx worker).
static WORKER_UUID: LazyLock<String> = LazyLock::new(|| Uuid::new_v4().to_string());
static WORKER_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy)]
enum Generator {
    Uuid,
    UuidCounter,
    Tracker,
}

#[derive(Clone, Copy)]
pub struct Tracker {
    pub server: std::net::SocketAddr,
    pub connection: u64,
    pub requests: u64,
}

impl Generator {
    fn generate(self, ctx: &HttpCtx) -> PdkResult<String> {
        Ok(match self {
            Self::Uuid => Uuid::new_v4().to_string(),
            Self::UuidCounter => {
                let n = WORKER_COUNTER.fetch_add(1, Ordering::Relaxed) + 1;
                format!("{}#{n}", *WORKER_UUID)
            }
            Self::Tracker => {
                let tracker = ctx.shared.get::<Tracker>().ok_or_else(|| {
                    kyorux_pdk::PdkError::Internal("tracker connection unavailable".into())
                })?;
                let now = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default();
                format!(
                    "{}-{}-{}-{}-{}-{}.{:03}",
                    tracker.server.ip(),
                    tracker.server.port(),
                    std::process::id(),
                    tracker.connection,
                    tracker.requests,
                    now.as_secs(),
                    now.subsec_millis()
                )
            }
        })
    }
}

pub struct CorrelationIdFactory;

impl PluginFactory for CorrelationIdFactory {
    fn name(&self) -> &'static str {
        "correlation-id"
    }

    fn priority(&self) -> i32 {
        100001
    }

    fn version(&self) -> &'static str {
        crate::KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        _scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut r = ConfigReader::new(config);
        let header_name = r.string("header_name", "Kong-Request-ID");
        let generator = r.string("generator", "uuid#counter");
        let echo_downstream = r.bool("echo_downstream", Some(false)).unwrap_or_default();
        let generator = match generator.as_str() {
            "uuid" => Some(Generator::Uuid),
            "uuid#counter" => Some(Generator::UuidCounter),
            "tracker" => Some(Generator::Tracker),
            _ => {
                r.error("generator", "expected one of: uuid, uuid#counter, tracker");
                None
            }
        };
        let header = HeaderName::from_bytes(header_name.as_bytes()).ok();
        if header.is_none() {
            r.error(
                "header_name",
                format!("invalid header name '{header_name}'"),
            );
        }
        r.finish()?;
        Ok(Arc::new(CorrelationId {
            header: header.expect("validated header name"),
            generator: generator.expect("validated generator"),
            echo_downstream,
        }))
    }
}

struct CorrelationId {
    header: HeaderName,
    generator: Generator,
    echo_downstream: bool,
}

/// `kong.ctx.plugin.correlation_id`.
#[derive(Clone)]
struct PluginCtx(String);

impl CorrelationId {
    fn incoming(&self, ctx: &HttpCtx) -> Option<String> {
        ctx.request
            .get_header(self.header.as_str())
            .filter(|v| !v.is_empty())
            .map(str::to_owned)
    }
}

#[async_trait]
impl PluginInstance for CorrelationId {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: true,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let id = match self.incoming(ctx) {
            Some(id) => id,
            None => {
                let id = self.generator.generate(ctx)?;
                if let Ok(v) = HeaderValue::from_str(&id) {
                    ctx.upstream.set_header(self.header.clone(), v);
                }
                id
            }
        };
        if matches!(self.generator, Generator::Tracker) {
            ctx.shared
                .get_or_insert_default::<kyorux_pdk::LogFields>()
                .fields
                .insert("correlation_id".into(), id.clone().into());
        }
        if self.echo_downstream {
            ctx.shared.insert(PluginCtx(id));
        }
        Ok(Flow::Continue)
    }

    fn header_filter(&self, ctx: &mut HttpCtx) -> PdkResult<()> {
        if !self.echo_downstream {
            return Ok(());
        }
        let id = ctx
            .shared
            .get::<PluginCtx>()
            .map(|c| c.0.clone())
            .or_else(|| self.incoming(ctx))
            .map_or_else(|| self.generator.generate(ctx), Ok)?;
        if let Ok(v) = HeaderValue::from_str(&id) {
            ctx.response.set_header(self.header.clone(), v);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::{HeaderMap, Method};
    use kyorux_pdk::{MemoryStore, RequestInfo, SharedDicts};
    use serde_json::json;

    fn ctx(headers: &[(&str, &str)]) -> HttpCtx {
        let mut h = HeaderMap::new();
        for (k, v) in headers {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                v.parse().unwrap(),
            );
        }
        let req = RequestInfo {
            method: Method::GET,
            scheme: "http".into(),
            host: "example.com".into(),
            path: "/".into(),
            raw_query: None,
            headers: h,
            client_ip: "127.0.0.1".parse().unwrap(),
        };
        HttpCtx::new(
            req,
            Arc::new(MemoryStore::new()),
            Arc::new(SharedDicts::new()),
        )
    }

    fn plugin(config: Value) -> Arc<dyn PluginInstance> {
        CorrelationIdFactory
            .build(&config, PluginScope::default())
            .unwrap()
    }

    #[tokio::test]
    async fn generates_counter_ids_and_keeps_incoming_ones() {
        let p = plugin(json!({}));
        let mut c = ctx(&[]);
        p.access(&mut c).await.unwrap();
        let first = c.upstream.headers["kong-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        let (uuid, n) = first.split_once('#').unwrap();
        assert_eq!(uuid.len(), 36);
        let mut c2 = ctx(&[]);
        p.access(&mut c2).await.unwrap();
        let second = c2.upstream.headers["kong-request-id"]
            .to_str()
            .unwrap()
            .to_owned();
        assert!(second.starts_with(uuid));
        assert!(second.split_once('#').unwrap().1.parse::<u64>().unwrap() > n.parse().unwrap());

        let mut c3 = ctx(&[("kong-request-id", "client-id")]);
        p.access(&mut c3).await.unwrap();
        assert_eq!(c3.upstream.headers["kong-request-id"], "client-id");
    }

    #[tokio::test]
    async fn echoes_downstream_when_enabled() {
        let p =
            plugin(json!({"header_name": "X-Cid", "generator": "uuid", "echo_downstream": true}));
        let mut c = ctx(&[]);
        p.access(&mut c).await.unwrap();
        p.header_filter(&mut c).unwrap();
        assert_eq!(c.upstream.headers["x-cid"], c.response.headers["x-cid"]);
        assert_eq!(c.response.headers["x-cid"].len(), 36);
    }

    #[tokio::test]
    async fn tracker_uses_local_socket_pid_connection_and_milliseconds() {
        let p = plugin(json!({"generator":"tracker","echo_downstream":true}));
        let mut c = ctx(&[]);
        c.shared.insert(Tracker {
            server: "[::1]:8000".parse().unwrap(),
            connection: 25,
            requests: 2,
        });
        p.access(&mut c).await.unwrap();
        p.header_filter(&mut c).unwrap();
        let id = c.upstream.headers["kong-request-id"].to_str().unwrap();
        assert_eq!(id, c.response.headers["kong-request-id"]);
        assert_eq!(
            id,
            c.shared.get::<kyorux_pdk::LogFields>().unwrap().fields["correlation_id"]
        );
        let time = id
            .strip_prefix(&format!("::1-8000-{}-25-2-", std::process::id()))
            .unwrap();
        assert!(time.parse::<f64>().unwrap() > 0.0);
        assert_eq!(time.split_once('.').unwrap().1.len(), 3);
    }

    #[test]
    fn rejects_unknown_generators() {
        let errs = CorrelationIdFactory
            .build(&json!({"generator": "nope"}), PluginScope::default())
            .err()
            .unwrap();
        assert_eq!(errs[0].path, "config.generator");
    }
}
