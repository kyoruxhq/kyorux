//! Authenticated control-plane outlet. Each connection owns its WebSocket
//! and watches publication of complete, committed PostgreSQL revisions.
use std::collections::BTreeMap;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::Arc;

use anyhow::{Context, Result, bail, ensure};
use futures_util::{SinkExt, StreamExt};
use kyorux_config::RouterFlavor;
use openssl::asn1::Asn1Time;
use openssl::nid::Nid;
use openssl::ssl::{Ssl, SslAcceptor, SslMethod, SslVerifyMode, SslVersion};
use openssl::x509::{X509, X509Ref, store::X509StoreBuilder, verify::X509VerifyFlags};
use pingora_core::server::ShutdownWatch;
use pingora_core::services::background::BackgroundService;
use serde::Deserialize;
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;
use tokio::time::{Instant, sleep_until, timeout};
use tokio_openssl::SslStream;
use tokio_tungstenite::{
    accept_hdr_async_with_config,
    tungstenite::{
        Message,
        handshake::server::{Request, Response},
        protocol::WebSocketConfig,
    },
};
use uuid::Uuid;

use super::{EMPTY_HASH, IO_TIMEOUT, PING_WAIT, compat, plugin_versions, valid_hash};

type Outlet = tokio_tungstenite::WebSocketStream<tokio_openssl::SslStream<TcpStream>>;
use crate::{Listener, TlsIdentity, postgres::Peer, reload::Reload};

pub struct ControlPlaneOptions {
    pub listeners: Vec<Listener>,
    pub identity: TlsIdentity,
    /// Absent in shared mode, where only the local leaf is trusted.
    pub client_ca: Option<Vec<X509>>,
    pub allowed_common_names: Option<Vec<String>>,
    pub purge_delay: f64,
    pub max_payload: usize,
}

pub(crate) struct ControlPlane {
    socket: std::net::TcpListener,
    server: Arc<Server>,
}

struct Server {
    tls: SslAcceptor,
    pinned: Option<Vec<u8>>,
    allowed_common_names: Option<Vec<String>>,
    reload: Arc<Reload>,
    limit: usize,
}

impl ControlPlane {
    pub(crate) fn bind(options: ControlPlaneOptions, reload: Arc<Reload>) -> Result<Vec<Self>> {
        let pair = options.identity.load("cluster")?;
        let mut tls = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
        tls.set_min_proto_version(Some(SslVersion::TLS1_2))?;
        tls.set_certificate(&pair.leaf)?;
        tls.set_private_key(&pair.key)?;
        tls.check_private_key()?;
        for cert in pair.chain {
            tls.add_extra_chain_cert(cert)?;
        }
        let mut roots = X509StoreBuilder::new()?;
        let pinned = if let Some(ca) = options.client_ca {
            tls.set_verify_depth(4);
            for cert in ca {
                tls.add_client_ca(&cert)?;
                roots.add_cert(cert)?;
            }
            None
        } else {
            roots.set_flags(X509VerifyFlags::PARTIAL_CHAIN)?;
            roots.add_cert(pair.leaf.clone())?;
            Some(pair.leaf.to_der()?)
        };
        tls.set_cert_store(roots.build());
        tls.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
        let server = Arc::new(Server {
            tls: tls.build(),
            pinned,
            allowed_common_names: options.allowed_common_names,
            limit: options.max_payload,
            reload,
        });
        options
            .listeners
            .iter()
            .map(|listener| {
                let addr = listener
                    .address
                    .to_socket_addrs()?
                    .next()
                    .context("cluster_listen: missing address")?;
                let socket = crate::worker::bind_socket(addr, listener)
                    .with_context(|| format!("binding cluster_listen {addr}"))?
                    .into();
                Ok(Self {
                    socket,
                    server: server.clone(),
                })
            })
            .collect()
    }

    pub(crate) fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.socket.local_addr()
    }
}

#[async_trait::async_trait]
impl BackgroundService for ControlPlane {
    async fn start(&self, mut shutdown: ShutdownWatch) {
        let listener = TcpListener::from_std(self.socket.try_clone().expect("cluster socket"))
            .expect("cluster listener");
        let mut sessions = JoinSet::new();
        loop {
            tokio::select! {
                _ = shutdown.changed() => break,
                Some(_) = sessions.join_next() => {},
                result = listener.accept() => {
                    let Ok((socket, remote)) = result else {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        continue;
                    };
                    let server = self.server.clone();
                    sessions.spawn(async move {
                        if server.session(socket, remote).await.is_err() {
                            // Never log a peer-supplied frame, URI, process_conf or TLS error chain.
                            tracing::debug!(target:"kyorux::node_log::admin", %remote, "cluster connection ended");
                        }
                    });
                }
            }
        }
        sessions.shutdown().await;
    }
}

#[derive(Deserialize)]
struct BasicInfo {
    r#type: String,
    #[serde(deserialize_with = "plugin_list")]
    plugins: Vec<Plugin>,
    labels: Option<BTreeMap<String, String>>,
}

#[derive(Deserialize)]
struct Plugin {
    name: String,
    version: Option<String>,
}

// Lua cjson represents an empty table as {} when plugins are off.
fn plugin_list<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Plugin>, D::Error> {
    #[derive(Deserialize)]
    #[serde(untagged)]
    enum List {
        Plugins(Vec<Plugin>),
        Empty(BTreeMap<String, serde::de::IgnoredAny>),
    }
    match List::deserialize(d)? {
        List::Plugins(plugins) => Ok(plugins),
        List::Empty(map) if map.is_empty() => Ok(vec![]),
        _ => Err(serde::de::Error::custom("invalid plugins list")),
    }
}

fn identity(uri: &http::Uri) -> Option<(Uuid, String, String)> {
    if uri.path() != "/v1/outlet" {
        return None;
    }
    let mut args = BTreeMap::new();
    for (name, value) in form_urlencoded::parse(uri.query()?.as_bytes()) {
        args.entry(name).or_insert(value);
    }
    let raw = args.get("node_id")?;
    let hostname = args.get("node_hostname")?;
    let version = args.get("node_version")?;
    if raw.len() != 36
        || version.is_empty()
        || version.len() > 128
        || !version
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b".-+_".contains(&b))
        || !hostname
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || hostname
            .strip_suffix('.')
            .unwrap_or(hostname)
            .split('.')
            .any(|s| s.is_empty() || s.ends_with('-'))
    {
        return None;
    }
    Some((
        Uuid::parse_str(raw).ok()?,
        hostname.to_string(),
        version.to_string(),
    ))
}

fn common_name_allowed(cert: &X509Ref, allowed: &[String]) -> bool {
    let mut names = cert.subject_name().entries_by_nid(Nid::COMMONNAME);
    let Some(name) = names.next() else {
        return false;
    };
    names.next().is_none()
        && name
            .data()
            .to_string()
            .is_ok_and(|name| allowed.contains(&name))
}

impl Server {
    async fn handshake(
        &self,
        socket: TcpStream,
        remote: SocketAddr,
    ) -> Result<(Outlet, Peer, BasicInfo)> {
        let mut stream = SslStream::new(Ssl::new(self.tls.context())?, socket)?;
        Pin::new(&mut stream).accept().await?;
        let cert = stream
            .ssl()
            .peer_certificate()
            .context("missing client certificate")?;
        if let Some(pin) = &self.pinned {
            ensure!(cert.to_der()? == *pin, "shared certificate mismatch");
        }
        if let Some(allowed) = &self.allowed_common_names {
            ensure!(
                common_name_allowed(&cert, allowed),
                "client certificate common name is not allowed"
            );
        }
        let diff = Asn1Time::from_unix(0)?.diff(cert.not_after())?;
        let expiry = i64::from(diff.days) * 86400 + i64::from(diff.secs);
        let limits = WebSocketConfig::default()
            .max_frame_size(Some(self.limit))
            .max_message_size(Some(self.limit));
        let mut node = None;
        let mut ws = accept_hdr_async_with_config(
            stream,
            |req: &Request, response: Response| {
                node = identity(req.uri());
                if node.is_none() {
                    return Err(http::Response::builder().status(400).body(None).unwrap());
                }
                Ok(response)
            },
            Some(limits),
        )
        .await?;
        let (id, hostname, version) = node.context("missing peer")?;
        let Message::Binary(data) = ws.next().await.context("missing basic_info")?? else {
            bail!("expected binary basic_info");
        };
        let info: BasicInfo = serde_json::from_slice(&data)?;
        ensure!(info.r#type == "basic_info", "expected basic_info");
        let peer = Peer {
            id,
            hostname,
            version,
            expiry,
            ip: remote.ip().to_string(),
            labels: info.labels.as_ref().map(|labels| serde_json::json!(labels)),
        };
        Ok((ws, peer, info))
    }

    async fn push(
        &self,
        ws: &mut Outlet,
        version: compat::Version,
        plugins: &BTreeMap<String, Option<compat::Version>>,
    ) -> Result<&'static str> {
        let revision = self.reload.active.load_full();
        let Some((revision, export)) = revision
            .as_ref()
            .and_then(|rev| rev.export.clone().map(|export| (rev, export)))
        else {
            return Ok("unknown");
        };
        let cp = plugin_versions(
            self.reload.defaults(),
            &self.reload.settings,
            &revision.folder_plugins,
        );
        let status = compat::status(&export.plugins, &cp, plugins);
        if status != "normal" {
            return Ok(status);
        }
        if version < (3, 7, 0)
            && self.reload.router_flavor() == RouterFlavor::Expressions
            && export.mixed_routes
        {
            tracing::warn!(target: "kyorux::node_log::admin", "DP does not support mixed routes");
            return Ok(status);
        }
        let limit = self.limit;
        let payload = tokio::task::spawn_blocking(move || export.payload(version, limit)).await?;
        if let Some(data) = payload {
            timeout(IO_TIMEOUT, ws.send(Message::Binary(data))).await??;
        } else {
            tracing::warn!(target: "kyorux::node_log::admin", "cluster_max_payload exceeded, withholding configuration");
        }
        Ok(status)
    }

    async fn session(&self, socket: TcpStream, remote: SocketAddr) -> Result<()> {
        let (mut ws, peer, info) = timeout(IO_TIMEOUT, self.handshake(socket, remote)).await??;
        let store = self.reload.data_planes.get().expect("CP status store");
        let mut last_seen = time::OffsetDateTime::now_utc().unix_timestamp();
        let mut hash = EMPTY_HASH.to_owned();
        let Some(version) = compat::accepted(&peer.version) else {
            store
                .record(&peer, &hash, "kong_version_incompatible", last_seen)
                .await?;
            timeout(IO_TIMEOUT, ws.close(None)).await??;
            return Ok(());
        };
        let plugins = info
            .plugins
            .into_iter()
            .map(|p| (p.name, p.version.as_deref().and_then(compat::version)))
            .collect();
        // Subscribe first so a commit during the initial push cannot be lost.
        let mut published = self.reload.published.subscribe();
        let mut status = self.push(&mut ws, version, &plugins).await?;
        let mut deadline = Instant::now() + PING_WAIT;
        loop {
            tokio::select! {
                _ = sleep_until(deadline) => bail!("DP heartbeat timeout"),
                frame = ws.next() => {
                    match frame.context("DP disconnected")?? {
                        Message::Close(_) => return Ok(()),
                        Message::Ping(data) => {
                            let value = std::str::from_utf8(&data)?;
                            ensure!(valid_hash(value),"invalid heartbeat");
                            hash = value.to_owned();
                            last_seen = time::OffsetDateTime::now_utc().unix_timestamp();
                            deadline = Instant::now()+PING_WAIT;
                            timeout(IO_TIMEOUT, ws.send(Message::Pong(Default::default()))).await??;
                        }
                        _ => bail!("expected DP ping"),
                    }
                }
                updated = published.changed() => {
                    updated?;
                    let previous = status;
                    status = self.push(&mut ws, version, &plugins).await?;
                    if previous == status {
                        continue;
                    }
                }
            }
            if store.record(&peer, &hash, status, last_seen).await.is_err() {
                tracing::warn!(target:"kyorux::node_log::admin","could not update data plane status");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pki_requires_one_exact_subject_common_name() {
        let certificate = |names: &[&str]| {
            let mut subject = openssl::x509::X509NameBuilder::new().unwrap();
            for name in names {
                subject.append_entry_by_nid(Nid::COMMONNAME, name).unwrap();
            }
            let mut cert = X509::builder().unwrap();
            cert.set_subject_name(&subject.build()).unwrap();
            cert.build()
        };
        let allowed = ["dp.test".into()];
        assert!(common_name_allowed(&certificate(&["dp.test"]), &allowed));
        for names in [
            &[][..],
            &["other.test"],
            &["dp.test", "other.test"],
            &["DP.test"],
        ] {
            assert!(!common_name_allowed(&certificate(names), &allowed));
        }
        assert!(!common_name_allowed(&certificate(&["dp.test"]), &[]));
    }

    #[test]
    fn v1_requires_node_identity_and_plugin_inventory() {
        let uri = "/v1/outlet?node_id=12345678-9abc-4def-8901-234567890abc&node_hostname=dp_1.test&node_version=3.9.4";
        assert!(identity(&uri.parse().unwrap()).is_some());
        for malformed in [
            uri.replace("v1", "v2"),
            uri.replace("12345678", "xx"),
            uri.replace("dp_1.test", "dp%0atest"),
            uri.replace("dp_1.test", "bad..name"),
            uri.replace("node_version", "other"),
        ] {
            assert!(identity(&malformed.parse().unwrap()).is_none());
        }
        let unversioned = r#"{"type":"basic_info","plugins":[{"name":"sidecar-only"}]}"#;
        let info: BasicInfo = serde_json::from_str(unversioned).unwrap();
        assert_eq!(info.plugins[0].name, "sidecar-only");
        assert!(info.plugins[0].version.is_none());
        let empty = r#"{"type":"basic_info","plugins":{}}"#;
        assert!(
            serde_json::from_str::<BasicInfo>(empty)
                .unwrap()
                .plugins
                .is_empty()
        );
        for raw in [
            r#"{"type":"basic_info"}"#,
            r#"{"type":"basic_info","plugins":[{}]}"#,
            r#"{"type":"basic_info","plugins":{"bad":"1.0.0"}}"#,
        ] {
            assert!(serde_json::from_str::<BasicInfo>(raw).is_err());
        }
    }
}
