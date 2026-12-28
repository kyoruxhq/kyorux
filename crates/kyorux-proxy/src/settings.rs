use std::collections::BTreeSet;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Context;
use base64::Engine;
use pingora_core::listeners::TcpSocketOptions;
use pingora_core::tls::{pkey::PKey, x509::X509};

#[derive(Clone, Default)]
pub struct Listener {
    pub address: String,
    pub tls: bool,
    pub http2: bool,
    pub proxy_protocol: bool,
    pub reuseport: bool,
    pub ipv6_only: Option<bool>,
    pub backlog: Option<i32>,
}

impl Listener {
    pub fn tcp_options(&self) -> TcpSocketOptions {
        let mut options = TcpSocketOptions::default();
        if self
            .address
            .parse::<SocketAddr>()
            .is_ok_and(|addr| addr.is_ipv6())
        {
            options.ipv6_only = Some(self.ipv6_only.unwrap_or(true));
        }
        options.so_reuseport = Some(self.reuseport);
        options
    }
}

pub enum ConfigSource {
    File(PathBuf),
    Inline(String),
}

impl ConfigSource {
    pub(crate) fn read(&self) -> anyhow::Result<String> {
        match self {
            Self::Inline(document) => Ok(document.clone()),
            Self::File(path) => crate::reload::read_config_file(path),
        }
    }

    /// Parse the source for a check. `protected` accepts key-auth values in
    /// the storage format of kyorux_credential_encryption.
    pub fn parse(
        &self,
        flavor: kyorux_config::RouterFlavor,
        protected: bool,
    ) -> Result<kyorux_config::Config, String> {
        use kyorux_config::Config;
        match self {
            _ if protected => {
                let document = self.read().map_err(|error| error.to_string())?;
                let document =
                    Config::declarative_document(&document).map_err(|error| error.to_string())?;
                Config::parse_with_protected_key_auth(&document.to_string(), flavor)
            }
            Self::File(path) => Config::from_file_with_flavor(path, flavor),
            Self::Inline(document) => Config::parse_with_flavor(document, flavor),
        }
        .map_err(|error| error.to_string())
    }

    pub(crate) fn label(&self) -> &Path {
        match self {
            Self::File(path) => path,
            Self::Inline(_) => Path::new("declarative_config_string"),
        }
    }
}

#[derive(Clone)]
pub struct PluginFolder {
    pub dir: PathBuf,
    pub limits: kyorux_wasm::Limits,
    pub bundled: BTreeSet<String>,
    pub enabled: Option<BTreeSet<String>>,
}

impl PluginFolder {
    pub fn read(&self) -> Result<Arc<kyorux_wasm::PluginSet>, Vec<String>> {
        kyorux_wasm::PluginSet::read(
            &self.dir,
            &self.limits,
            &self.bundled,
            self.enabled.as_ref(),
        )
    }
}

#[derive(Clone, Default)]
pub struct RevisionSettings {
    /// None keeps the legacy registry, including sidecar plugins.
    pub plugins: Option<BTreeSet<String>>,
    pub plugin_folder: Option<PluginFolder>,
    pub folder_plugins: Arc<kyorux_wasm::PluginSet>,
    pub pdk: kyorux_pdk::BuildSettings,
    pub key_auth_encryption: Option<Arc<kyorux_pdk::KeyAuthEncryption>>,
    pub http_tls: Option<kyorux_pdk::ClientTls>,
    pub grpc_tls: Option<kyorux_pdk::ClientTls>,
    pub stream_tls: Option<kyorux_pdk::ClientTls>,
    pub upstream_client_identity: Option<Arc<kyorux_config::CertificatePair>>,
}

pub struct Keepalive {
    pub pool_size: usize,
    pub idle_timeout: Option<Duration>,
}

impl Default for Keepalive {
    fn default() -> Self {
        Self {
            pool_size: 128,
            idle_timeout: None,
        }
    }
}

pub struct TlsIdentity {
    pub cert: PathBuf,
    pub key: PathBuf,
}

impl TlsIdentity {
    pub fn validate(&self, property: &str) -> anyhow::Result<()> {
        self.load(property).map(|_| ())
    }

    pub(crate) fn load(&self, property: &str) -> anyhow::Result<kyorux_config::CertificatePair> {
        let cert = pem(&self.cert)
            .with_context(|| format!("{property}_cert: failed loading certificate"))?;
        let key =
            pem(&self.key).with_context(|| format!("{property}_cert_key: failed loading key"))?;
        kyorux_config::CertificatePair::from_pem(&cert, &key).map_err(|error| {
            let suffix = if error.path == "cert" {
                "cert"
            } else {
                "cert_key"
            };
            anyhow::anyhow!("{property}_{suffix}: {}", error.message)
        })
    }
}

pub(crate) fn into_client_key(
    pair: kyorux_config::CertificatePair,
) -> pingora_core::utils::tls::CertKey {
    let certs = std::iter::once(pair.leaf).chain(pair.chain).collect();
    pingora_core::utils::tls::CertKey::new(certs, pair.key)
}

pub(crate) fn pem(path_or_value: &Path) -> anyhow::Result<Vec<u8>> {
    if path_or_value.exists() {
        return Ok(std::fs::read(path_or_value)?);
    }
    let value = path_or_value.to_str().context("invalid PEM input")?;
    if value.starts_with("-----BEGIN ") {
        return Ok(value.as_bytes().to_vec());
    }
    Ok(base64::engine::general_purpose::STANDARD.decode(value)?)
}

pub fn load_ca(value: &Path) -> anyhow::Result<Vec<X509>> {
    let roots = X509::stack_from_pem(&pem(value)?)?;
    anyhow::ensure!(!roots.is_empty(), "CA bundle contains no certificates");
    Ok(roots)
}

pub(crate) fn self_signed() -> anyhow::Result<kyorux_config::CertificatePair> {
    let key = PKey::from_rsa(openssl::rsa::Rsa::generate(2048)?)?;
    sign_own(key, "localhost", 3650 * 86400)
}

/// The certificate and key PEM that `kong hybrid gen_cert` writes.
pub fn cluster_certificate(seconds: i64) -> anyhow::Result<(Vec<u8>, Vec<u8>)> {
    use openssl::{
        ec::{EcGroup, EcKey},
        nid::Nid,
    };
    let group = EcGroup::from_curve_name(Nid::SECP384R1)?;
    let key = PKey::from_ec_key(EcKey::generate(&group)?)?;
    let pair = sign_own(key, "kong_clustering", seconds)?;
    Ok((pair.leaf.to_pem()?, pair.key.private_key_to_pem_pkcs8()?))
}

fn sign_own(
    key: PKey<openssl::pkey::Private>,
    cn: &str,
    seconds: i64,
) -> anyhow::Result<kyorux_config::CertificatePair> {
    use openssl::{asn1::Asn1Time, bn::BigNum, hash::MessageDigest, x509::X509NameBuilder};
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", cn)?;
    let name = name.build();
    let mut serial = BigNum::new()?;
    serial.rand(128, openssl::bn::MsbOption::MAYBE_ZERO, false)?;
    let serial = serial.to_asn1_integer()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)?
        .as_secs() as i64;
    let start = Asn1Time::from_unix(now)?;
    let end = Asn1Time::from_unix(now.saturating_add(seconds))?;
    let mut leaf = X509::builder()?;
    leaf.set_version(2)?;
    leaf.set_serial_number(&serial)?;
    leaf.set_subject_name(&name)?;
    leaf.set_issuer_name(&name)?;
    leaf.set_pubkey(&key)?;
    leaf.set_not_before(&start)?;
    leaf.set_not_after(&end)?;
    leaf.sign(&key, MessageDigest::sha256())?;
    Ok(kyorux_config::CertificatePair {
        leaf: leaf.build(),
        key,
        chain: Vec::new(),
    })
}
