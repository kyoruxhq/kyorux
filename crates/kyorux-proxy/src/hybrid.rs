//! Kong hybrid full sync (v1).
mod compat;
mod control_plane;
mod export;
pub(crate) use control_plane::ControlPlane;
pub use control_plane::ControlPlaneOptions;
pub(crate) use export::Export;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use flate2::bufread::GzDecoder;
use futures_util::{SinkExt, StreamExt};
use http::uri::Authority;
use kyorux_pdk::DefaultsProfile;
use kyorux_plugins::KONG_VERSION;
use openssl::ssl::{SslConnector, SslMethod, SslVersion};
use openssl::x509::{X509, store::X509StoreBuilder, verify::X509VerifyFlags};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::Deserialize;
use serde_json::{Map, Value, json};
use tokio::net::TcpStream;
use tokio::sync::{Notify, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};
use tokio_openssl::SslStream;
use tokio_tungstenite::{
    WebSocketStream, client_async_with_config,
    tungstenite::{Message, protocol::WebSocketConfig},
};
use uuid::Uuid;

use crate::reload::Reload;

const EMPTY_HASH: &str = "00000000000000000000000000000000";
const MAX_INFLATED: u64 = 64 * 1024 * 1024;
const IO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_INTERVAL: Duration = Duration::from_secs(30);
const PING_WAIT: Duration = Duration::from_secs(45);

mod forward_proxy;
pub use forward_proxy::ClusterProxy;
use forward_proxy::Transport;

type DataPlaneOutlet = WebSocketStream<SslStream<Box<dyn Transport>>>;

pub enum ClusterTrust {
    Shared,
    Pki {
        roots: Vec<X509>,
        server_name: Option<String>,
    },
}

pub enum ClusterOptions {
    DataPlane(DataPlaneOptions),
    ControlPlane(ControlPlaneOptions),
}

pub struct DataPlaneOptions {
    pub labels: BTreeMap<String, String>,
    pub address: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    pub trust: ClusterTrust,
    pub max_payload: usize,
    pub proxy: Option<ClusterProxy>,
}

pub(crate) struct DataPlane {
    address: Authority,
    server_name: String,
    tls: SslConnector,
    pinned: Option<X509>,
    uri: String,
    labels: BTreeMap<String, String>,
    reload: Arc<Reload>,
    max_payload: usize,
    proxy: Option<ClusterProxy>,
}

impl DataPlane {
    pub(crate) fn new(options: DataPlaneOptions, reload: Arc<Reload>) -> Result<Self> {
        let address = options.address;
        let endpoint = address
            .parse::<Authority>()
            .context("invalid cluster_control_plane")?;
        let host = endpoint.host().trim_matches(['[', ']']);
        ensure!(
            !host.is_empty()
                && !address.contains('@')
                && endpoint.port_u16().is_some_and(|p| p > 0),
            "cluster_control_plane requires host:port"
        );
        let mut tls = SslConnector::builder(SslMethod::tls_client())?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        let pair = crate::TlsIdentity {
            cert: options.cert,
            key: options.key,
        }
        .load("cluster")?;
        tls.set_certificate(&pair.leaf)?;
        tls.set_private_key(&pair.key)?;
        for cert in pair.chain {
            tls.add_extra_chain_cert(cert)?;
        }

        // Replace the default system roots. Only the configured cluster may push config.
        let mut roots = X509StoreBuilder::new()?;
        roots.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
        let (server_name, pinned) = match options.trust {
            ClusterTrust::Shared => {
                let cert = pair.leaf;
                roots.add_cert(cert.clone())?;
                ("kong_clustering".to_owned(), Some(cert))
            }
            ClusterTrust::Pki {
                roots: ca,
                server_name,
            } => {
                for cert in ca {
                    roots.add_cert(cert)?;
                }
                (server_name.unwrap_or_else(|| host.to_owned()), None)
            }
        };
        tls.set_cert_store(roots.build());
        let hostname = fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
        let hostname = hostname.trim();
        let hostname = if !hostname.is_empty()
            && hostname
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        {
            hostname
        } else {
            "kyorux-rust"
        };
        let id = Uuid::new_v4();
        let uri = format!(
            "wss://{address}/v1/outlet?node_id={id}&node_hostname={hostname}&node_version={KONG_VERSION}"
        );
        Ok(Self {
            address: endpoint,
            server_name,
            tls: tls.build(),
            pinned,
            uri,
            labels: options.labels,
            reload,
            max_payload: options.max_payload,
            proxy: options.proxy,
        })
    }

    async fn connect(&self, info: Message) -> Result<DataPlaneOutlet> {
        let socket: Box<dyn Transport> = match &self.proxy {
            Some(proxy) => proxy.connect(&self.address).await?,
            None => Box::new(TcpStream::connect(self.address.as_str()).await?),
        };
        let ssl = self.tls.configure()?.into_ssl(&self.server_name)?;
        let mut stream = SslStream::new(ssl, socket)?;
        Pin::new(&mut stream).connect().await?;
        if let Some(cert) = &self.pinned {
            let peer = stream
                .ssl()
                .peer_certificate()
                .context("missing CP certificate")?;
            ensure!(
                peer.to_der()? == cert.to_der()?,
                "CP certificate differs from shared certificate"
            );
        }
        let limits = WebSocketConfig::default()
            .max_message_size(Some(self.max_payload))
            .max_frame_size(Some(self.max_payload));
        let (mut ws, _) = client_async_with_config(&self.uri, stream, Some(limits)).await?;
        ws.send(info).await?;
        Ok(ws)
    }

    async fn session(
        &self,
        updates: &watch::Sender<Option<Bytes>>,
        applied: &Notify,
    ) -> Result<()> {
        let mut published = self.reload.published.subscribe();
        let folder = self.reload.loaded_folder_plugins();
        let info = basic_info(&self.reload, &folder, &self.labels);
        let mut ws = timeout(IO_TIMEOUT, self.connect(info)).await??;
        tracing::info!(cp = %self.address, "connected to control plane");
        let mut deadline = Instant::now() + PING_WAIT;
        let mut next_ping = Instant::now();
        loop {
            tokio::select! {
                _ = sleep_until(deadline) => bail!("control plane heartbeat timed out"),
                _ = sleep_until(next_ping) => (),
                _ = applied.notified() => (),
                _ = published.changed() => {
                    let current = self.reload.loaded_folder_plugins();
                    if !Arc::ptr_eq(&folder, &current)
                        && !folder.factories().map(|p| (p.name(), p.version()))
                            .eq(current.factories().map(|p| (p.name(), p.version())))
                    {
                        // v1 only accepts basic_info as the first frame.
                        return Ok(());
                    }
                    continue;
                }
                frame = ws.next() => {
                    match frame.context("control plane disconnected")?? {
                        Message::Binary(data) => { updates.send_replace(Some(data)); }
                        Message::Pong(_) => {}
                        Message::Close(_) => bail!("control plane closed outlet"),
                        _ => bail!("unexpected control plane frame"),
                    }
                    deadline = Instant::now() + PING_WAIT;
                    continue;
                }
            }
            timeout(IO_TIMEOUT, ws.send(heartbeat(&self.reload))).await??;
            next_ping = Instant::now() + PING_INTERVAL;
        }
    }

    async fn reconnect(&self, updates: watch::Sender<Option<Bytes>>, applied: &Notify) {
        let mut delay = 1;
        loop {
            let start = Instant::now();
            let result = self.session(&updates, applied).await;
            if start.elapsed() >= PING_INTERVAL {
                delay = 1;
            }
            let Err(error) = result else {
                delay = 1;
                continue;
            };
            tracing::warn!(cp = %self.address, retry_seconds = delay, %error, "control plane disconnected");
            sleep(Duration::from_secs(delay)).await;
            delay = (delay * 2).min(10);
        }
    }

    // One writer across reconnects. A newer full snapshot supersedes queued
    // work while the previous revision is building or syncing to disk.
    async fn apply(&self, mut updates: watch::Receiver<Option<Bytes>>, applied: &Notify) {
        while updates.changed().await.is_ok() {
            let Some(frame) = updates.borrow_and_update().clone() else {
                continue;
            };
            let reload = self.reload.clone();
            match tokio::task::spawn_blocking(move || reconfigure(&reload, &frame)).await {
                Ok(Ok(())) => (),
                Ok(Err(error)) => tracing::error!(%error, "control plane configuration rejected"),
                Err(error) => tracing::error!(%error, "control plane update task failed"),
            }
            // The self-managed CP accepts only pings after basic_info. Never
            // acknowledge the candidate hash on failure.
            applied.notify_one();
        }
    }
}

#[async_trait::async_trait]
impl BackgroundService for DataPlane {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let (tx, rx) = watch::channel(None);
        let applied = Notify::new();
        tokio::select! {
            _ = shutdown.changed() => (),
            _ = self.reconnect(tx, &applied) => (),
            _ = self.apply(rx, &applied) => (),
        }
    }
}

fn plugin_versions(
    defaults: DefaultsProfile,
    settings: &crate::RevisionSettings,
    folder: &kyorux_wasm::PluginSet,
) -> BTreeMap<String, String> {
    crate::revision::plugin_factories(
        defaults,
        Arc::default(),
        Arc::default(),
        &Arc::default(),
        None,
        folder,
    )
    .filter(|f| {
        folder.contains(f.name())
            || settings
                .plugins
                .as_ref()
                .is_none_or(|plugins| plugins.contains(f.name()))
    })
    .map(|p| (p.name().to_owned(), p.version().to_owned()))
    .collect()
}

fn basic_info(
    reload: &Reload,
    folder: &kyorux_wasm::PluginSet,
    labels: &BTreeMap<String, String>,
) -> Message {
    let versions = plugin_versions(reload.defaults(), &reload.settings, folder);
    let mut names: BTreeSet<_> = versions.keys().collect();
    if reload.lua_sidecar
        && let Some(enabled) = &reload.settings.plugins
    {
        names.extend(enabled);
    }
    let plugins: Vec<_> = names
        .into_iter()
        .map(|name| match versions.get(name) {
            Some(version) => json!({"name": name, "version": version}),
            None => json!({"name": name}),
        })
        .collect();
    Message::binary(
        json!({
            "type": "basic_info", "plugins": plugins, "filters": {}, "labels": labels,
            "process_conf": {"role": "data_plane", "database": "off"}
        })
        .to_string()
        .into_bytes(),
    )
}

fn heartbeat(reload: &Reload) -> Message {
    let active = reload.active.load();
    let hash = active.as_ref().map_or(EMPTY_HASH, |rev| &rev.hash);
    Message::Ping(Bytes::copy_from_slice(hash.as_bytes()))
}

pub(crate) fn valid_hash(hash: &str) -> bool {
    hash.len() == 32 && hash.bytes().all(|b| b.is_ascii_hexdigit())
}

#[derive(Deserialize)]
struct Payload {
    #[serde(rename = "type")]
    kind: String,
    config_table: Map<String, Value>,
    config_hash: String,
    #[serde(default)]
    hashes: std::collections::BTreeMap<String, String>,
}

fn decode(frame: &[u8], limit: u64) -> Result<Payload> {
    let mut gzip = GzDecoder::new(frame);
    let mut buf = Vec::new();
    (&mut gzip)
        .take(limit + 1)
        .read_to_end(&mut buf)
        .context("invalid gzip stream")?;
    ensure!(
        buf.len() as u64 <= limit,
        "inflated control plane payload too large"
    );
    ensure!(
        gzip.into_inner().is_empty(),
        "unexpected bytes after gzip payload"
    );
    let payload: Payload = serde_json::from_slice(&buf)
        .map_err(|_| anyhow::anyhow!("invalid control plane JSON envelope"))?;
    ensure!(
        payload.kind == "reconfigure",
        "unexpected control plane message type"
    );
    ensure!(
        valid_hash(&payload.config_hash) && payload.hashes.values().all(|v| valid_hash(v)),
        "invalid configuration hash"
    );
    ensure!(
        payload
            .hashes
            .get("config")
            .is_none_or(|v| *v == payload.config_hash),
        "conflicting configuration hashes"
    );
    Ok(payload)
}

fn reconfigure(reload: &Reload, frame: &[u8]) -> Result<()> {
    let Payload {
        mut config_table,
        config_hash,
        ..
    } = decode(frame, MAX_INFLATED)?;
    // The full DB export includes the built-in workspace. The Rust entity
    // store has a single namespace and must never flatten distinct tenants.
    if let Some(workspaces) = config_table.remove("workspaces") {
        let rows = workspaces.as_array().context("invalid workspaces")?;
        ensure!(
            rows.len() == 1 && rows[0]["name"] == "default",
            "only the default workspace is supported"
        );
        for (field, value) in rows[0].as_object().context("invalid workspaces[0]")? {
            match field.as_str() {
                "name" | "id" | "created_at" | "updated_at" | "comment" => {}
                "meta" | "config" => ensure!(
                    value.is_null() || value.as_object().is_some_and(Map::is_empty),
                    "unsupported workspaces[0].{field}"
                ),
                _ => bail!("unsupported workspaces[0].{field}"),
            }
        }
    }
    let config = serde_json::to_string(&config_table)?;
    if let Err(errors) = reload.apply_cluster(config, config_hash.clone()) {
        for error in errors {
            tracing::error!(item = %error.path, error = %error.message, "configuration rejected");
        }
        bail!("failed to activate {config_hash}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::reload::Source;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    const FIRST: &str = "0123456789abcdef0123456789abcdef";
    const NEXT: &str = "abcdef0123456789abcdef0123456789";

    fn payload() -> Value {
        json!({
            "type": "reconfigure",
            "timestamp": 123.25,
            "config_table": {
                "_format_version": "3.0", "_transform": false,
                "workspaces": [{"name": "default"}],
                "parameters": [{"key":"cluster_id", "value": Uuid::new_v4().to_string()}]
            },
            "config_hash": FIRST,
            "hashes": {"config": FIRST, "services": EMPTY_HASH}
        })
    }

    fn gzip(value: &Value) -> Vec<u8> {
        let mut writer = GzEncoder::new(Vec::new(), Compression::fast());
        writer.write_all(value.to_string().as_bytes()).unwrap();
        writer.finish().unwrap()
    }

    use crate::wasm_test_guests as guests;

    fn folder_settings() -> crate::RevisionSettings {
        let dir = tempfile::tempdir().unwrap();
        fs::write(
            dir.path().join("header-auth.wasm"),
            guests::component(&guests::guests().header_auth),
        )
        .unwrap();
        crate::RevisionSettings {
            folder_plugins: kyorux_wasm::PluginSet::read(
                dir.path(),
                &Default::default(),
                &Default::default(),
                None,
            )
            .unwrap(),
            ..Default::default()
        }
    }

    fn data_plane(lua_sidecar: bool) -> Reload {
        Reload::new(
            Source::DataPlane(None),
            None,
            DefaultsProfile::Kyorux,
            lua_sidecar,
            Default::default(),
        )
    }

    fn hello(dp: &Reload) -> Value {
        let Message::Binary(info) = basic_info(dp, &dp.loaded_folder_plugins(), &BTreeMap::new())
        else {
            panic!("expected binary basic_info");
        };
        serde_json::from_slice(&info).unwrap()
    }

    #[test]
    fn data_plane_advertises_folder_plugins() {
        let dp = data_plane(false);
        dp.initialize_folder_plugins(folder_settings().folder_plugins);
        let info = hello(&dp);
        assert!(
            info["plugins"]
                .as_array()
                .unwrap()
                .contains(&json!({"name": "header-auth", "version": "1.0.0"}))
        );
    }

    #[test]
    fn control_plane_accepts_plugin_present_on_both_nodes() {
        let settings = folder_settings();
        let cp = plugin_versions(DefaultsProfile::Kyorux, &settings, &settings.folder_plugins);
        let configured = ["header-auth".to_owned()].into_iter().collect();
        let mut dp = BTreeMap::from([("header-auth".into(), compat::version("1.0.1"))]);
        assert_eq!(compat::status(&configured, &cp, &dp), "normal");
        dp.clear();
        assert_eq!(
            compat::status(&configured, &cp, &dp),
            "plugin_set_incompatible"
        );
        dp.insert("header-auth".into(), compat::version("2.0.0"));
        assert_eq!(
            compat::status(&configured, &cp, &dp),
            "plugin_version_incompatible"
        );
    }

    #[test]
    fn handshake_is_binary_and_reports_native_factories_only() {
        let info = hello(&data_plane(false));
        assert_eq!(info["type"], "basic_info");
        let plugins = info["plugins"].as_array().unwrap();
        assert!(plugins.iter().all(|p| p["version"] == "3.9.4"));
        for name in ["key-auth", "kyorux-oidc", "http-log", "file-log"] {
            assert!(plugins.iter().any(|p| p["name"] == name));
        }
        assert!(!plugins.iter().any(|p| p["name"] == "custom-lua"));
    }

    #[test]
    fn sidecar_plugins_require_delegation_for_handshake_and_sync() {
        let node = |sidecar| {
            let mut dp = data_plane(sidecar);
            Arc::make_mut(&mut dp.settings).plugins =
                Some(BTreeSet::from(["key-auth".into(), "sidecar-only".into()]));
            dp
        };
        let native = json!({"name": "key-auth", "version": KONG_VERSION});
        let mut msg = payload();
        msg["config_table"]["routes"] = json!([{"name": "agent", "paths": ["/agent"]}]);
        msg["config_table"]["plugins"] = json!([{"name": "sidecar-only"}]);
        let frame = gzip(&msg);

        let plain = node(false);
        assert_eq!(hello(&plain)["plugins"], json!([native]));
        assert!(reconfigure(&plain, &frame).is_err());

        let dp = node(true);
        assert_eq!(
            hello(&dp)["plugins"],
            json!([native, {"name": "sidecar-only"}])
        );
        reconfigure(&dp, &frame).unwrap();
        let revision = dp.active.load_full().unwrap();
        assert!(revision.delegated_routes().eq(["agent"]));
    }

    #[test]
    fn accepts_one_bounded_gzip_member_and_consistent_hashes() {
        let mut msg = payload();
        let size = msg.to_string().len() as u64;
        let mut frame = gzip(&msg);
        assert_eq!(decode(&frame, size).unwrap().config_hash, FIRST);
        assert!(decode(&frame, size - 1).is_err());
        assert!(decode(msg.to_string().as_bytes(), size).is_err());
        assert!(decode(&frame[..frame.len() - 1], size).is_err());
        frame.push(0);
        assert!(decode(&frame, size).is_err());
        msg["type"] = json!("other");
        assert!(decode(&gzip(&msg), MAX_INFLATED).is_err());
        msg["type"] = json!("reconfigure");
        msg["hashes"]["config"] = json!(NEXT);
        assert!(decode(&gzip(&msg), MAX_INFLATED).is_err());
        msg.as_object_mut().unwrap().remove("hashes");
        assert!(decode(&gzip(&msg), MAX_INFLATED).is_ok());
        for invalid in ["short", "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz"] {
            msg["config_hash"] = json!(invalid);
            assert!(decode(&gzip(&msg), MAX_INFLATED).is_err());
        }
    }

    #[test]
    fn only_activated_hashes_survive_rejection_and_restart() {
        let dir = tempfile::tempdir().unwrap();
        let seed = dir.path().join("seed.yml");
        let start = || {
            Reload::new(
                Source::DataPlane(Some(crate::ConfigSource::File(seed.clone()))),
                Some(dir.path().into()),
                DefaultsProfile::Kyorux,
                false,
                Default::default(),
            )
        };
        let dp = start();
        assert_eq!(heartbeat(&dp), Message::Ping(EMPTY_HASH.into()));
        let mut msg = payload();
        reconfigure(&dp, &gzip(&msg)).unwrap();
        let original = dp.active.load_full().unwrap();
        reconfigure(&dp, &gzip(&msg)).unwrap();
        assert!(Arc::ptr_eq(&original, &dp.active.load_full().unwrap()));

        msg["hashes"]["config"] = json!(NEXT);
        msg["config_hash"] = json!(NEXT);
        msg["config_table"]["plugins"] = json!([{"name":"unavailable"}]);
        assert!(reconfigure(&dp, &gzip(&msg)).is_err());
        assert!(Arc::ptr_eq(&original, &dp.active.load_full().unwrap()));
        assert_eq!(heartbeat(&dp), Message::Ping(FIRST.into()));
        fs::write(&seed, "_format_version: '3.0'").unwrap();
        let restarted = start();
        assert!(restarted.load_initial());
        assert_eq!(heartbeat(&restarted), Message::Ping(FIRST.into()));
        msg["config_table"]["plugins"] = json!([]);
        reconfigure(&restarted, &gzip(&msg)).unwrap();
        assert_eq!(heartbeat(&restarted), Message::Ping(NEXT.into()));
    }

    #[test]
    fn rejects_other_workspaces_and_unknown_parameters() {
        let dp = data_plane(false);
        for (field, rows) in [
            ("workspaces", json!([{"name":"default"},{"name":"tenant"}])),
            ("parameters", json!([{"key":"unsupported"}])),
        ] {
            let mut msg = payload();
            msg["config_table"][field] = rows;
            assert!(reconfigure(&dp, &gzip(&msg)).is_err());
            assert!(dp.active.load().is_none());
        }
    }
}
