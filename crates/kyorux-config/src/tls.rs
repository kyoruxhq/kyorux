use std::fmt;

use openssl::error::ErrorStack;
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslContextBuilder, SslMethod};
use openssl::x509::X509;

use crate::{ConfigError, Uuid};

#[derive(Clone, Debug)]
pub struct Certificate {
    pub id: Uuid,
    pub primary: CertificatePair,
    pub alternate: Option<CertificatePair>,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Clone)]
pub struct CertificatePair {
    pub leaf: X509,
    pub chain: Vec<X509>,
    pub key: PKey<Private>,
}

impl CertificatePair {
    pub fn from_pem(cert: &[u8], key: &[u8]) -> Result<Self, ConfigError> {
        let error = |field: &str, message: &str| ConfigError {
            path: field.into(),
            message: message.into(),
        };
        let mut certificates = X509::stack_from_pem(cert)
            .map_err(|_| error("cert", "expected a PEM certificate chain"))?
            .into_iter();
        let leaf = certificates
            .next()
            .ok_or_else(|| error("cert", "expected a PEM certificate chain"))?;
        // Never let OpenSSL prompt for a passphrase during startup or reload.
        let key = PKey::private_key_from_pem_callback(key, |_| Err(ErrorStack::get()))
            .map_err(|_| error("key", "expected an unencrypted PEM private key"))?;
        let public_key = leaf
            .public_key()
            .map_err(|_| error("cert", "certificate has an invalid public key"))?;
        if !public_key.public_eq(&key) {
            return Err(error("key", "certificate does not match key"));
        }
        let mut context = SslContextBuilder::new(SslMethod::tls_server())
            .map_err(|_| error("cert", "could not initialize OpenSSL"))?;
        context
            .set_certificate(&leaf)
            .map_err(|_| error("cert", "certificate is unusable by OpenSSL"))?;
        context
            .set_private_key(&key)
            .map_err(|_| error("key", "private key is unusable by OpenSSL"))?;
        Ok(Self {
            leaf,
            chain: certificates.collect(),
            key,
        })
    }
}

impl fmt::Debug for CertificatePair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CertificatePair").finish_non_exhaustive()
    }
}

#[derive(Debug)]
pub struct Sni {
    pub id: Uuid,
    pub name: String,
    pub certificate: Uuid,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
    pub updated_at: i64,
}
