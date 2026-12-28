//! Kong DB-less declarative configuration.

pub mod jwt;
mod parse;
mod upstream;
pub use upstream::*;
mod tls;
mod validate;
pub use jwt::random_string;
pub use validate::{hash_oauth2_secret, oauth2_redirect_parts, target_address, valid_plugin_host};

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;

pub use kyorux_router::{NetworkSpec, RouterFlavor};
use serde_json::Value;
pub use tls::{Certificate, CertificatePair, Sni};
pub use uuid::Uuid;

/// A validated snapshot. Entity lists can only be borrowed shared.
pub struct Config {
    transform: bool,
    router_flavor: RouterFlavor,
    services: Vec<Service>,
    upstreams: Vec<Upstream>,
    targets: Vec<Target>,
    routes: Vec<Route>,
    consumers: Vec<Consumer>,
    plugins: Vec<Plugin>,
    keyauth_credentials: Vec<KeyAuthCredential>,
    hmacauth_credentials: Vec<HmacAuthCredential>,
    basicauth_credentials: Vec<BasicAuthCredential>,
    jwt_secrets: Vec<jwt::JwtSecret>,
    acls: Vec<Acl>,
    certificates: Vec<Certificate>,
    ca_certificates: BTreeMap<Uuid, openssl::x509::X509>,
    snis: Vec<Sni>,
    key_sets: BTreeMap<String, Uuid>,
    keys: BTreeMap<(Option<Uuid>, String), String>,
    cluster_id: Option<String>,
    env_vaults: BTreeMap<String, Option<String>>,
    admin_rows: BTreeMap<&'static str, Vec<Value>>,
}

impl Config {
    fn empty(transform: bool, router_flavor: RouterFlavor) -> Self {
        Self {
            transform,
            router_flavor,
            services: Vec::new(),
            upstreams: Vec::new(),
            targets: Vec::new(),
            routes: Vec::new(),
            consumers: Vec::new(),
            plugins: Vec::new(),
            keyauth_credentials: Vec::new(),
            hmacauth_credentials: Vec::new(),
            basicauth_credentials: Vec::new(),
            jwt_secrets: Vec::new(),
            acls: Vec::new(),
            certificates: Vec::new(),
            ca_certificates: BTreeMap::new(),
            snis: Vec::new(),
            key_sets: BTreeMap::new(),
            keys: BTreeMap::new(),
            cluster_id: None,
            env_vaults: BTreeMap::new(),
            admin_rows: BTreeMap::new(),
        }
    }

    /// Parse YAML or JSON from a string without a filename.
    pub fn parse(input: &str) -> Result<Self, ConfigErrors> {
        Self::parse_with_flavor(input, RouterFlavor::default())
    }

    /// Decode the original document before entity validation or defaults.
    pub fn declarative_document(input: &str) -> Result<Value, ConfigErrors> {
        let mut errors = ConfigErrors::default();
        let value = parse::document(input, false, &mut errors);
        match value {
            Some(value) if errors.0.is_empty() => Ok(value),
            _ => Err(errors),
        }
    }

    /// Read and validate a declarative configuration file.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, ConfigErrors> {
        Self::from_file_with_flavor(path, RouterFlavor::default())
    }

    pub fn parse_with_flavor(input: &str, flavor: RouterFlavor) -> Result<Self, ConfigErrors> {
        parse::parse(input, false, flavor)
    }

    /// Validate a PostgreSQL snapshot for a node configured to use Kyorux
    /// key-auth encryption. The credential index uses the stored values.
    pub fn parse_with_protected_key_auth(
        input: &str,
        flavor: RouterFlavor,
    ) -> Result<Self, ConfigErrors> {
        parse::parse_config(input, true, flavor, true)
    }

    pub fn from_file_with_flavor(
        path: impl AsRef<Path>,
        flavor: RouterFlavor,
    ) -> Result<Self, ConfigErrors> {
        parse::from_file(path.as_ref(), flavor)
    }

    pub fn router_flavor(&self) -> RouterFlavor {
        self.router_flavor
    }

    pub fn transform(&self) -> bool {
        self.transform
    }

    /// Validated declarative config with no user entities.
    pub fn is_empty(&self) -> bool {
        self.services.is_empty()
            && self.upstreams.is_empty()
            && self.targets.is_empty()
            && self.routes.is_empty()
            && self.consumers.is_empty()
            && self.plugins.is_empty()
            && self.keyauth_credentials.is_empty()
            && self.hmacauth_credentials.is_empty()
            && self.basicauth_credentials.is_empty()
            && self.jwt_secrets.is_empty()
            && self.acls.is_empty()
            && self.certificates.is_empty()
            && self.snis.is_empty()
            && self.keys.is_empty()
            && self.key_sets.is_empty()
            && self.cluster_id.is_none()
            && self.env_vaults.is_empty()
            && self.admin_rows.values().all(Vec::is_empty)
    }

    /// Kong's optional cluster identifier from the parameters entity.
    pub fn cluster_id(&self) -> Option<&str> {
        self.cluster_id.as_deref()
    }

    /// Named environment vaults and their optional variable prefixes.
    pub fn env_vaults(&self) -> &BTreeMap<String, Option<String>> {
        &self.env_vaults
    }

    /// Entity metadata that the data plane does not need at runtime.
    pub fn admin_rows(&self, entity: &str) -> &[Value] {
        self.admin_rows.get(entity).map_or(&[], Vec::as_slice)
    }

    pub fn ca_certificate(&self, id: &Uuid) -> Option<&openssl::x509::X509> {
        self.ca_certificates.get(id)
    }

    pub fn services(&self) -> &[Service] {
        &self.services
    }

    pub fn upstreams(&self) -> &[Upstream] {
        &self.upstreams
    }

    pub fn targets(&self) -> &[Target] {
        &self.targets
    }

    pub fn routes(&self) -> &[Route] {
        &self.routes
    }

    pub fn consumers(&self) -> &[Consumer] {
        &self.consumers
    }

    pub fn plugins(&self) -> &[Plugin] {
        &self.plugins
    }

    pub fn keyauth_credentials(&self) -> &[KeyAuthCredential] {
        &self.keyauth_credentials
    }

    pub fn hmacauth_credentials(&self) -> &[HmacAuthCredential] {
        &self.hmacauth_credentials
    }

    pub fn basicauth_credentials(&self) -> &[BasicAuthCredential] {
        &self.basicauth_credentials
    }

    pub fn jwt_secrets(&self) -> &[jwt::JwtSecret] {
        &self.jwt_secrets
    }

    pub fn acls(&self) -> &[Acl] {
        &self.acls
    }

    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Returns private material for the Kong ACME account key lookup.
    pub fn acme_account_key(&self, kid: &str, set: Option<&str>) -> Option<&str> {
        let set = match set {
            Some(name) => Some(*self.key_sets.get(name)?),
            None => None,
        };
        self.keys.get(&(set, kid.to_owned())).map(String::as_str)
    }

    pub fn snis(&self) -> &[Sni] {
        &self.snis
    }
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("services", &self.services.len())
            .field("upstreams", &self.upstreams.len())
            .field("targets", &self.targets.len())
            .field("routes", &self.routes.len())
            .field("consumers", &self.consumers.len())
            .field("plugins", &self.plugins.len())
            .field("keyauth_credentials", &self.keyauth_credentials.len())
            .field("hmacauth_credentials", &self.hmacauth_credentials.len())
            .field("basicauth_credentials", &self.basicauth_credentials.len())
            .field("jwt_secrets", &self.jwt_secrets.len())
            .field("acls", &self.acls.len())
            .field("certificates", &self.certificates.len())
            .field("snis", &self.snis.len())
            .finish()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Protocol {
    Http,
    Https,
    Grpc,
    Grpcs,
    Tcp,
    Tls,
    TlsPassthrough,
    Udp,
}

impl Protocol {
    pub fn is_stream(self) -> bool {
        matches!(
            self,
            Self::Tcp | Self::Tls | Self::Udp | Self::TlsPassthrough
        )
    }
}

pub struct Service {
    pub id: Uuid,
    pub name: Option<String>,
    pub protocol: Protocol,
    pub host: String,
    pub port: u16,
    pub path: Option<String>,
    pub retries: u16,
    pub connect_timeout: u32,
    pub write_timeout: u32,
    pub read_timeout: u32,
    pub client_certificate: Option<Uuid>,
    pub ca_certificates: Option<Vec<Uuid>>,
    pub tls_verify: Option<bool>,
    pub tls_verify_depth: Option<u8>,
    pub enabled: bool,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct Route {
    pub id: Uuid,
    pub name: Option<String>,
    pub service: Option<Uuid>,
    pub protocols: Vec<Protocol>,
    pub https_redirect_status_code: u16,
    pub strip_path: bool,
    pub preserve_host: bool,
    pub request_buffering: bool,
    pub response_buffering: bool,
    pub methods: Vec<String>,
    /// `None` when not set; `Some(vec![])` for an explicit empty list.
    pub hosts: Option<Vec<String>>,
    pub paths: Vec<String>,
    pub headers: BTreeMap<String, Vec<String>>,
    pub regex_priority: i64,
    pub path_handling: String,
    pub expression: Option<String>,
    pub priority: i64,
    pub snis: Vec<String>,
    pub sources: Vec<NetworkSpec>,
    pub destinations: Vec<NetworkSpec>,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct Consumer {
    pub id: Uuid,
    pub username: Option<String>,
    pub custom_id: Option<String>,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct Plugin {
    /// Location in the original document, including nested declarations.
    pub declarative_path: String,
    pub explicit_id: bool,
    pub id: Uuid,
    pub name: String,
    pub instance_name: Option<String>,
    pub service: Option<Uuid>,
    pub route: Option<Uuid>,
    pub consumer: Option<Uuid>,
    /// Plugin-specific values, passed through for validation by the plugin.
    pub config: Value,
    pub protocols: Vec<Protocol>,
    pub enabled: bool,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

pub struct KeyAuthCredential {
    pub id: Uuid,
    pub consumer: Uuid,
    pub key: String,
    pub expires_at: Option<serde_json::Number>,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
}

pub struct HmacAuthCredential {
    pub id: Uuid,
    pub consumer: Uuid,
    pub username: String,
    pub secret: String,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
}

pub struct BasicAuthCredential {
    pub id: Uuid,
    pub consumer: Uuid,
    pub username: String,
    pub password_hash: String,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
}

impl BasicAuthCredential {
    /// Kong's `crypto.hash`: lowercase hex SHA-1 of password bytes followed by the consumer ID.
    pub fn hash_password(consumer_id: &str, password: &[u8]) -> String {
        let mut digest = sha1_smol::Sha1::new();
        digest.update(password);
        digest.update(consumer_id.as_bytes());
        digest.digest().to_string()
    }
}

pub struct Acl {
    pub id: Uuid,
    pub consumer: Uuid,
    pub group: String,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
}

#[derive(Debug)]
pub struct ConfigError {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Default)]
pub struct ConfigErrors(Vec<ConfigError>);

impl ConfigErrors {
    pub fn errors(&self) -> &[ConfigError] {
        &self.0
    }

    fn push(&mut self, path: impl Into<String>, message: impl Into<String>) {
        self.0.push(ConfigError {
            path: path.into(),
            message: message.into(),
        });
    }
}

impl fmt::Display for ConfigErrors {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (index, error) in self.0.iter().enumerate() {
            if index != 0 {
                writeln!(f)?;
            }
            write!(f, "{}: {}", error.path, error.message)?;
        }
        Ok(())
    }
}

impl std::error::Error for ConfigErrors {}
