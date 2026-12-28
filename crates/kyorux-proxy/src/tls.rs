mod groups;

use std::any::Any;
use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Context;
use arc_swap::ArcSwapOption;
use async_trait::async_trait;
use kyorux_config::{Certificate, CertificatePair, Config};
use kyorux_plugins::acme::Acme;
use openssl::{
    dh::Dh,
    pkey::Params,
    ssl::{SslContextBuilder, SslMethod},
};
use pingora_core::listeners::TlsAccept;
use pingora_core::tls::error::ErrorStack;
use pingora_core::tls::ssl::{NameType, SslOptions, SslRef, SslSessionCacheMode, SslVersion};

use crate::{Revision, plugin_call::call};

pub(crate) struct Certificates {
    names: HashMap<String, Arc<Certificate>>,
    pub(crate) acme: Option<Arc<Acme>>,
}

impl Certificates {
    pub(crate) fn new(config: &Config, acme: Option<Arc<Acme>>) -> Self {
        let certificates: HashMap<_, _> = config
            .certificates()
            .iter()
            .map(|certificate| (certificate.id, Arc::new(certificate.clone())))
            .collect();
        Self {
            names: config
                .snis()
                .iter()
                .map(|sni| (sni.name.clone(), certificates[&sni.certificate].clone()))
                .collect(),
            acme,
        }
    }

    pub(crate) fn select(&self, name: &str) -> Option<&Certificate> {
        let names = &self.names;
        names
            .get(name)
            .or_else(|| {
                if name.contains('*') {
                    return None;
                }
                if let Some((first, rest)) = name.split_once('.')
                    && !first.is_empty()
                    && let Some((middle, last)) = rest.split_once('.')
                    && !middle.is_empty()
                    && !last.is_empty()
                    && let Some(certificate) = names.get(&format!("*.{rest}"))
                {
                    return Some(certificate);
                }
                let (base, last) = name.rsplit_once('.')?;
                if base.is_empty() || last.is_empty() {
                    return None;
                }
                names.get(&format!("{base}.*"))
            })
            .or_else(|| names.get("*"))
            .map(Arc::as_ref)
    }
}

pub(crate) struct ServerName(pub(crate) String);

struct DownstreamCertificates {
    default: Vec<CertificatePair>,
    revision: Arc<ArcSwapOption<Revision>>,
}

#[async_trait]
impl TlsAccept for DownstreamCertificates {
    async fn certificate_callback(&self, ssl: &mut SslRef) {
        let revision = self.revision.load_full();
        let name = ssl.servername(NameType::HOST_NAME).map(str::to_owned);
        if let Some(revision) = &revision
            && !revision.global_certificates.is_empty()
        {
            let mut context = http::Extensions::new();
            for entry in &revision.global_certificates {
                if let Err(error) = call(entry.name, "certificate", || {
                    entry.instance.certificate(name.as_deref(), &mut context)
                })
                .and_then(std::convert::identity)
                {
                    tracing::error!(plugin = entry.name, %error, "certificate phase failed");
                    return;
                }
            }
        }
        let selected = name
            .as_deref()
            .and_then(|name| revision.as_ref()?.certificates.select(name));
        let result = if let Some(certificate) = selected {
            install(ssl, &certificate.primary).and_then(|()| {
                certificate
                    .alternate
                    .as_ref()
                    .map_or(Ok(()), |alt| install(ssl, alt))
            })
        } else {
            let acme = revision
                .as_ref()
                .and_then(|rev| rev.certificates.acme.as_ref());
            let pair = match (acme, name) {
                (Some(acme), Some(name)) => acme.certificate(&name).await,
                _ => None,
            };
            if let Some(pair) = pair {
                install(ssl, &pair)
            } else {
                self.default.iter().try_for_each(|pair| install(ssl, pair))
            }
        };
        if result.is_err() {
            tracing::error!("could not install downstream TLS certificate");
        }
    }

    async fn handshake_complete_callback(
        &self,
        ssl: &SslRef,
    ) -> Option<Arc<dyn Any + Send + Sync>> {
        Some(Arc::new(ServerName(
            ssl.servername(NameType::HOST_NAME)?.to_owned(),
        )))
    }
}

pub(crate) struct HttpTls {
    acceptor: openssl::ssl::SslAcceptor,
    certificates: DownstreamCertificates,
}

impl HttpTls {
    pub(crate) fn new(
        default: Vec<CertificatePair>,
        revision: Arc<ArcSwapOption<Revision>>,
        http2: bool,
        policy: &TlsPolicy,
    ) -> anyhow::Result<Self> {
        let mut builder = openssl::ssl::SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())?;
        policy.apply(&mut builder)?;
        let protocols: &[u8] = if http2 {
            b"\x02h2\x08http/1.1"
        } else {
            b"\x08http/1.1"
        };
        builder.set_alpn_select_callback(move |_, client| {
            openssl::ssl::select_next_proto(protocols, client).ok_or(openssl::ssl::AlpnError::NOACK)
        });
        Ok(Self {
            acceptor: builder.build(),
            certificates: DownstreamCertificates { default, revision },
        })
    }

    pub(crate) async fn accept(
        &self,
        stream: pingora_core::protocols::Stream,
    ) -> pingora_core::Result<pingora_core::protocols::Stream> {
        let stream = stream
            .into_any()
            .downcast::<pingora_core::protocols::l4::stream::Stream>()
            .map_err(|_| {
                pingora_error::Error::explain(
                    pingora_error::ErrorType::TLSHandshakeFailure,
                    "expected TCP stream",
                )
            })?;
        let stream = pingora_core::protocols::tls::server::handshake_with_callback(
            &self.acceptor,
            *stream,
            &self.certificates,
        )
        .await?;
        Ok(Box::new(stream))
    }
}

const INTERMEDIATE: &str = concat!(
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:",
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:",
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:",
    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305",
);
const OLD: &str = concat!(
    "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:",
    "ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:",
    "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:",
    "DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384:DHE-RSA-CHACHA20-POLY1305:",
    "ECDHE-ECDSA-AES128-SHA256:ECDHE-RSA-AES128-SHA256:ECDHE-ECDSA-AES128-SHA:ECDHE-RSA-AES128-SHA:",
    "ECDHE-ECDSA-AES256-SHA384:ECDHE-RSA-AES256-SHA384:ECDHE-ECDSA-AES256-SHA:ECDHE-RSA-AES256-SHA:",
    "DHE-RSA-AES128-SHA256:DHE-RSA-AES256-SHA256:AES128-GCM-SHA256:AES256-GCM-SHA384:",
    "AES128-SHA256:AES256-SHA256:AES128-SHA:AES256-SHA:DES-CBC3-SHA"
);

#[derive(Default)]
pub struct ListenerPolicies {
    pub proxy: TlsPolicy,
    pub stream: TlsPolicy,
    pub admin: TlsPolicy,
    pub status: TlsPolicy,
}

pub struct TlsPolicy {
    min: SslVersion,
    max: SslVersion,
    disabled: SslOptions,
    ciphers: String,
    prefer_server: bool,
    dh: Option<Dh<Params>>,
    old: bool,
}

impl Default for TlsPolicy {
    fn default() -> Self {
        Self {
            min: SslVersion::TLS1_2,
            max: SslVersion::TLS1_3,
            disabled: SslOptions::empty(),
            ciphers: INTERMEDIATE.into(),
            prefer_server: false,
            dh: None,
            old: false,
        }
    }
}

impl TlsPolicy {
    pub fn client(self, suites: Option<String>) -> anyhow::Result<kyorux_pdk::ClientTls> {
        let policy = kyorux_pdk::ClientTls {
            min: self.min,
            max: self.max,
            disabled: self.disabled,
            ciphers: self.ciphers,
            suites,
        };
        policy.apply(&mut SslContextBuilder::new(SslMethod::tls_client())?)?;
        Ok(policy)
    }

    pub fn suite_ciphers(suite: &str) -> &'static str {
        match suite {
            "intermediate" => INTERMEDIATE,
            "old" => OLD,
            "fips" => "TLSv1.2+FIPS:kRSA+FIPS:!eNULL:!aNULL",
            _ => "",
        }
    }

    pub fn new(
        suite: &str,
        protocols: &str,
        ciphers: &str,
        prefer_server: bool,
        dh: &str,
        mut warn: impl FnMut(&str, String),
    ) -> anyhow::Result<Self> {
        let versions = [
            ("TLSv1", SslVersion::TLS1, SslOptions::NO_TLSV1),
            ("TLSv1.1", SslVersion::TLS1_1, SslOptions::NO_TLSV1_1),
            ("TLSv1.2", SslVersion::TLS1_2, SslOptions::NO_TLSV1_2),
            ("TLSv1.3", SslVersion::TLS1_3, SslOptions::NO_TLSV1_3),
        ];
        let mut enabled = [false; 4];
        for token in protocols.split_whitespace() {
            let index = versions
                .iter()
                .position(|(name, _, _)| *name == token)
                .with_context(|| format!("unknown TLS protocol {token}"))?;
            enabled[index] = true;
        }
        let explicit = ciphers;
        let ciphers = if ciphers.is_empty() {
            "DEFAULT"
        } else {
            ciphers
        };
        anyhow::ensure!(!ciphers.contains('\0'), "invalid cipher list");
        let dh = if dh.is_empty() {
            None
        } else {
            let data = match groups::parameters(dh) {
                Some(pem) => pem.to_vec(),
                None => crate::settings::pem(std::path::Path::new(dh))
                    .context("cannot read DH parameters")?,
            };
            Some(Dh::params_from_pem(&data).context("invalid DH parameters")?)
        };
        // Validate the entire OpenSSL expression first. Individual selectors
        // are diagnostic only, since exclusions and ordering depend on the list.
        let mut builder = SslContextBuilder::new(SslMethod::tls_server())?;
        if suite == "old" {
            builder.set_security_level(0);
        }
        builder
            .set_cipher_list(ciphers)
            .context("ssl_ciphers: OpenSSL rejected the cipher list")?;
        let mut skipped = Vec::new();
        for token in explicit
            .split([':', ',', ' '])
            .filter(|t| !t.is_empty() && !t.starts_with('@'))
        {
            let selector = token.trim_start_matches(['!', '-', '+']);
            if builder.set_cipher_list(selector).is_err() && !skipped.contains(&token) {
                skipped.push(token);
            }
        }
        if !skipped.is_empty() {
            warn(
                "ssl_ciphers",
                format!("OpenSSL skipped {}", skipped.join(", ")),
            );
        }
        let mut skipped = Vec::new();
        if builder.build().security_level() > 0 {
            for index in 0..2 {
                if enabled[index] {
                    skipped.push(versions[index].0);
                    enabled[index] = false;
                }
            }
        }
        let first = enabled
            .iter()
            .position(|v| *v)
            .context("ssl_protocols: no usable TLS protocol remains")?;
        if !skipped.is_empty() {
            warn(
                "ssl_protocols",
                format!("OpenSSL security level skipped {}", skipped.join(", ")),
            );
        }
        let last = enabled.iter().rposition(|v| *v).unwrap();
        let mut disabled = SslOptions::empty();
        for index in first..=last {
            if !enabled[index] {
                disabled |= versions[index].2;
            }
        }
        let policy = Self {
            min: versions[first].1,
            max: versions[last].1,
            disabled,
            ciphers: ciphers.into(),
            prefer_server,
            dh,
            old: suite == "old",
        };
        policy.apply(&mut SslContextBuilder::new(SslMethod::tls_server())?)?;
        Ok(policy)
    }

    pub(crate) fn apply(&self, tls: &mut SslContextBuilder) -> anyhow::Result<()> {
        tls.set_min_proto_version(Some(self.min))
            .context("ssl_protocols minimum")?;
        tls.set_max_proto_version(Some(self.max))
            .context("ssl_protocols maximum")?;
        tls.clear_options(
            SslOptions::NO_TLSV1
                | SslOptions::NO_TLSV1_1
                | SslOptions::NO_TLSV1_2
                | SslOptions::NO_TLSV1_3,
        );
        tls.set_options(self.disabled);
        if self.old {
            // Kong's old profile explicitly enables legacy TLS at security level zero.
            tls.set_security_level(0);
        }
        tls.set_cipher_list(&self.ciphers)
            .context("ssl_ciphers: OpenSSL rejected the cipher list")?;
        if let Some(dh) = &self.dh {
            tls.set_tmp_dh(dh)
                .context("ssl_dhparam: OpenSSL rejected the parameters")?;
        }
        if self.prefer_server {
            tls.set_options(SslOptions::CIPHER_SERVER_PREFERENCE);
        } else {
            tls.clear_options(SslOptions::CIPHER_SERVER_PREFERENCE);
        }
        tls.set_ciphersuites(
            "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256",
        )?;
        // Every new connection must authenticate with the currently active revision.
        tls.set_options(SslOptions::NO_TICKET | SslOptions::NO_RENEGOTIATION);
        tls.set_session_cache_mode(SslSessionCacheMode::OFF);
        tls.set_num_tickets(0)?;
        Ok(())
    }
}

pub(crate) fn install(ssl: &mut SslRef, pair: &CertificatePair) -> Result<(), ErrorStack> {
    ssl.set_certificate(&pair.leaf)?;
    ssl.set_private_key(&pair.key)?;
    for certificate in &pair.chain {
        ssl.add_chain_cert(certificate.clone())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
    use pingora_core::protocols::{l4::stream::Stream, tls::server::handshake_with_callback};
    use std::{pin::Pin, time::Duration};
    use tokio::{
        net::{TcpListener, TcpStream},
        time::timeout,
    };

    struct CertificatePanic;

    #[async_trait]
    impl kyorux_pdk::PluginInstance for CertificatePanic {
        fn certificate(
            &self,
            name: Option<&str>,
            _: &mut http::Extensions,
        ) -> kyorux_pdk::PdkResult<()> {
            assert_ne!(name, Some("panic.local"), "private certificate panic");
            Ok(())
        }
    }

    #[tokio::test]
    async fn plugin_panics_certificate() {
        let config = Config::parse("_format_version: '3.0'").unwrap();
        let mut revision =
            Revision::build(&config, kyorux_pdk::DefaultsProfile::Kyorux, Arc::default()).unwrap();
        revision.global_certificates.push(Arc::new(
            crate::revision::ChainEntry::new("panic-probe", 100, Arc::new(CertificatePanic))
                .unwrap(),
        ));
        let callbacks = DownstreamCertificates {
            default: crate::stream::default_certificates().unwrap(),
            revision: Arc::new(ArcSwapOption::from(Some(Arc::new(revision)))),
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls())
            .unwrap()
            .build();
        let server = tokio::spawn(async move {
            for should_connect in [false, true] {
                let (stream, _) = listener.accept().await.unwrap();
                let result =
                    handshake_with_callback(&acceptor, Stream::from(stream), &callbacks).await;
                assert_eq!(result.is_ok(), should_connect, "{:?}", result.err());
            }
        });
        let mut connector = SslConnector::builder(SslMethod::tls()).unwrap();
        connector.set_verify(SslVerifyMode::NONE);
        let connector = connector.build();
        let limit = Duration::from_secs(5);
        for (host, should_connect) in [("panic.local", false), ("healthy.local", true)] {
            let client = TcpStream::connect(addr).await.unwrap();
            let ssl = connector.configure().unwrap().into_ssl(host).unwrap();
            let mut client = tokio_openssl::SslStream::new(ssl, client).unwrap();
            let result = timeout(limit, Pin::new(&mut client).connect())
                .await
                .unwrap();
            assert_eq!(result.is_ok(), should_connect, "{result:?}");
        }
        timeout(limit, server).await.unwrap().unwrap();
    }
}
