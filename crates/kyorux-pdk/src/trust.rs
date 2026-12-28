//! Process-wide snapshot of the system CAs, shared by OpenSSL and Pingora.
use std::path::{Path, PathBuf};
use std::sync::LazyLock;
use std::{env, fs};

use openssl::error::ErrorStack;
use openssl::x509::{
    X509,
    store::{X509Store, X509StoreBuilder},
};

// kong/tools/system.lua, in lookup order.
const BUNDLES: &[&str] = &[
    "/etc/ssl/certs/ca-certificates.crt",
    "/etc/pki/tls/certs/ca-bundle.crt",
    "/etc/ssl/ca-bundle.pem",
    "/etc/pki/tls/cacert.pem",
    "/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem",
    "/etc/ssl/cert.pem",
];

/// Resolved OpenSSL settings for outbound connections, independent of
/// certificate verification and client identity.
#[derive(Clone, Debug)]
pub struct ClientTls {
    pub min: openssl::ssl::SslVersion,
    pub max: openssl::ssl::SslVersion,
    pub disabled: openssl::ssl::SslOptions,
    pub ciphers: String,
    pub suites: Option<String>,
}

impl ClientTls {
    pub fn apply(&self, builder: &mut openssl::ssl::SslContextBuilder) -> Result<(), ErrorStack> {
        builder.set_min_proto_version(Some(self.min))?;
        builder.set_max_proto_version(Some(self.max))?;
        builder.set_options(self.disabled);
        builder.set_cipher_list(&self.ciphers)?;
        if let Some(suites) = &self.suites {
            builder.set_ciphersuites(suites)?;
        }
        Ok(())
    }
}

pub struct ClientTrust {
    pub policy: Option<ClientTls>,
    pub roots: Vec<X509>,
    pub depth: Option<u32>,
}

impl ClientTrust {
    /// A missing bundle leaves the store empty. Verified connections still
    /// require a trusted issuer.
    pub fn system() -> Result<&'static Self, String> {
        static SYSTEM: LazyLock<Result<ClientTrust, String>> = LazyLock::new(|| {
            let file = env::var_os("SSL_CERT_FILE").filter(|s| !s.is_empty());
            let dirs = env::var_os("SSL_CERT_DIR").unwrap_or_default();
            let roots = load_system(
                file.as_deref().map(Path::new),
                env::split_paths(&dirs).filter(|p| !p.as_os_str().is_empty()),
                BUNDLES.iter().map(Path::new),
            )?;
            Ok(ClientTrust {
                roots,
                depth: None,
                policy: None,
            })
        });
        SYSTEM.as_ref().map_err(Clone::clone)
    }

    /// Direct CLI and standalone PDK clients have no node override.
    pub fn resolve(configured: Option<&Self>) -> Result<&Self, String> {
        match configured {
            Some(trust) => Ok(trust),
            None => Self::system(),
        }
    }

    pub fn store(&self) -> Result<X509Store, ErrorStack> {
        let mut store = X509StoreBuilder::new()?;
        for cert in &self.roots {
            store.add_cert(cert.clone())?;
        }
        Ok(store.build())
    }
}

fn bundle(path: &Path) -> Result<Vec<X509>, String> {
    let pem = fs::read(path).map_err(|e| format!("reading {}: {e}", path.display()))?;
    let roots =
        X509::stack_from_pem(&pem).map_err(|e| format!("parsing {}: {e}", path.display()))?;
    if roots.is_empty() {
        return Err(format!("{} contains no certificates", path.display()));
    }
    Ok(roots)
}

fn load_system<'a>(
    file: Option<&Path>,
    dirs: impl Iterator<Item = PathBuf>,
    mut candidates: impl Iterator<Item = &'a Path>,
) -> Result<Vec<X509>, String> {
    let mut roots = match file {
        Some(path) => bundle(path).map_err(|e| format!("SSL_CERT_FILE: {e}"))?,
        None => Vec::new(),
    };
    // Pingora accepts a certificate list per peer, not an OpenSSL directory
    // lookup. Only import certificates indexed by their OpenSSL subject hash.
    for dir in dirs {
        let entries = fs::read_dir(&dir)
            .map_err(|e| format!("SSL_CERT_DIR: reading {}: {e}", dir.display()))?;
        for entry in entries {
            let entry = entry.map_err(|e| format!("SSL_CERT_DIR: {e}"))?;
            let name = entry.file_name();
            let Some((hash, index)) = name.to_str().and_then(|s| s.split_once('.')) else {
                continue;
            };
            if hash.len() != 8 || index.parse::<u32>().is_err() || !entry.path().is_file() {
                continue;
            }
            let Ok(hash) = u32::from_str_radix(hash, 16) else {
                continue;
            };
            for cert in bundle(&entry.path()).map_err(|e| format!("SSL_CERT_DIR: {e}"))? {
                if cert.subject_name_hash() == hash && !roots.contains(&cert) {
                    roots.push(cert);
                }
            }
        }
    }
    if roots.is_empty()
        && let Some(path) = candidates.find(|p| p.is_file())
    {
        return bundle(path);
    }
    Ok(roots)
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{asn1::Asn1Time, hash::MessageDigest, pkey::PKey, x509::X509NameBuilder};

    fn certificate(name: &str) -> X509 {
        let key = PKey::ec_gen("prime256v1").unwrap();
        let mut subject = X509NameBuilder::new().unwrap();
        subject.append_entry_by_text("CN", name).unwrap();
        let subject = subject.build();
        let mut cert = X509::builder().unwrap();
        cert.set_subject_name(&subject).unwrap();
        cert.set_issuer_name(&subject).unwrap();
        cert.set_pubkey(&key).unwrap();
        cert.set_not_before(&Asn1Time::days_from_now(0).unwrap())
            .unwrap();
        cert.set_not_after(&Asn1Time::days_from_now(1).unwrap())
            .unwrap();
        cert.sign(&key, MessageDigest::sha256()).unwrap();
        cert.build()
    }

    #[test]
    fn environment_precedes_first_existing_system_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let paths = BUNDLES
            .iter()
            .map(|p| dir.path().join(&p[1..]))
            .collect::<Vec<_>>();
        let load = |file, dirs: Vec<PathBuf>| {
            load_system(file, dirs.into_iter(), paths.iter().map(PathBuf::as_path)).unwrap()
        };
        assert!(load(None, vec![]).is_empty());
        for (i, path) in paths.iter().enumerate().rev() {
            let cert = certificate(BUNDLES[i]);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, cert.to_pem().unwrap()).unwrap();
            assert_eq!(load(None, vec![]), [cert]);
        }
        let file = dir.path().join("override.pem");
        let first = certificate("file");
        fs::write(&file, first.to_pem().unwrap()).unwrap();
        let second = certificate("directory");
        let hashed = dir
            .path()
            .join(format!("{:08x}.0", second.subject_name_hash()));
        fs::write(hashed, second.to_pem().unwrap()).unwrap();
        assert_eq!(load(Some(&file), vec![]), std::slice::from_ref(&first));
        assert_eq!(
            load(None, vec![dir.path().to_owned()]),
            std::slice::from_ref(&second)
        );
        assert_eq!(
            load(Some(&file), vec![dir.path().to_owned()]),
            [first, second]
        );
    }

    #[test]
    fn malformed_explicit_bundle_is_a_startup_error() {
        let empty = tempfile::NamedTempFile::new().unwrap();
        let error = load_system(
            Some(empty.path()),
            std::iter::empty(),
            BUNDLES.iter().map(Path::new),
        )
        .unwrap_err();
        assert!(error.contains("SSL_CERT_FILE") && error.contains("no certificates"));
    }
}
