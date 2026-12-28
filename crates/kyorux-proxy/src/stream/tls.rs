use std::pin::Pin;

use anyhow::Result;
use kyorux_config::CertificatePair;
use openssl::asn1::{Asn1Integer, Asn1Time};
use openssl::bn::{BigNum, MsbOption};
use openssl::hash::MessageDigest;
use openssl::pkey::{PKey, Private};
use openssl::rsa::Rsa;
use openssl::ssl::{Ssl, SslContext, SslContextBuilder, SslMethod};
use openssl::x509::{
    X509, X509NameBuilder,
    extension::{BasicConstraints, ExtendedKeyUsage, SubjectKeyIdentifier},
};
use tokio_openssl::SslStream;

use super::preread::Replay;
use crate::{Revision, tls::install};

pub(super) struct Server {
    context: SslContext,
    fallback: Vec<CertificatePair>,
}

impl Server {
    pub(super) fn new(fallback: Vec<CertificatePair>, policy: &crate::TlsPolicy) -> Result<Self> {
        let mut builder = SslContextBuilder::new(SslMethod::tls_server())?;
        policy.apply(&mut builder)?;
        Ok(Self {
            context: builder.build(),
            fallback,
        })
    }

    pub(super) async fn accept(
        &self,
        revision: &Revision,
        sni: Option<&str>,
        socket: Replay,
    ) -> Result<SslStream<Replay>> {
        let mut ssl = Ssl::new(&self.context)?;
        if let Some(cert) = sni.and_then(|name| revision.certificates.select(name)) {
            install(&mut ssl, &cert.primary)?;
            if let Some(alternate) = &cert.alternate {
                install(&mut ssl, alternate)?;
            }
        } else {
            for pair in &self.fallback {
                install(&mut ssl, pair)?;
            }
        }
        let mut stream = SslStream::new(ssl, socket)?;
        Pin::new(&mut stream).accept().await?;
        Ok(stream)
    }
}

pub(crate) fn default_certificates() -> Result<Vec<CertificatePair>> {
    Ok(vec![
        default_pair(PKey::from_rsa(Rsa::generate(2048)?)?)?,
        default_pair(PKey::ec_gen("prime256v1")?)?,
    ])
}

fn default_pair(key: PKey<Private>) -> Result<CertificatePair> {
    let mut name = X509NameBuilder::new()?;
    for (field, value) in [
        ("C", "US"),
        ("ST", "California"),
        ("L", "San Francisco"),
        ("O", "Kong"),
        ("OU", "IT Department"),
        ("CN", "localhost"),
    ] {
        name.append_entry_by_text(field, value)?;
    }
    let name = name.build();
    let mut builder = X509::builder()?;
    let mut serial = BigNum::new()?;
    serial.rand(128, MsbOption::ONE, false)?;
    let serial = Asn1Integer::from_bn(&serial)?;
    let start = Asn1Time::days_from_now(0)?;
    let expiry = Asn1Time::days_from_now(365 * 20)?;
    builder.set_version(2)?;
    builder.set_serial_number(&serial)?;
    builder.set_subject_name(&name)?;
    builder.set_issuer_name(&name)?;
    builder.set_not_before(&start)?;
    builder.set_not_after(&expiry)?;
    builder.set_pubkey(&key)?;
    builder.append_extension(BasicConstraints::new().critical().build()?)?;
    builder.append_extension(
        ExtendedKeyUsage::new()
            .server_auth()
            .client_auth()
            .build()?,
    )?;
    let key_id = SubjectKeyIdentifier::new().build(&builder.x509v3_context(None, None))?;
    builder.append_extension(key_id)?;
    builder.sign(&key, MessageDigest::sha256())?;
    Ok(CertificatePair {
        leaf: builder.build(),
        chain: Vec::new(),
        key,
    })
}

pub(super) fn info(ssl: &openssl::ssl::SslRef) -> serde_json::Value {
    serde_json::json!({
        "version": ssl.version_str(),
        "cipher": ssl.current_cipher().map(|cipher| cipher.name()),
        "client_verify": "NONE"
    })
}
