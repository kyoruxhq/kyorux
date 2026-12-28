//! Disposable upstream TLS certificates for corpus cases.
use std::sync::Arc;

use anyhow::Result;
use openssl::{
    asn1::{Asn1Integer, Asn1Time},
    bn::BigNum,
    hash::MessageDigest,
    pkey::{PKey, Private},
    ssl::{SslAcceptor, SslMethod, SslVerifyMode},
    x509::{
        X509, X509NameBuilder,
        extension::{BasicConstraints, SubjectAlternativeName},
    },
};
use serde_json::Value;

use crate::echo::Echo;

type Cert = (X509, PKey<Private>);

fn issue(name: &str, serial: u32, issuer: Option<&Cert>) -> Result<Cert> {
    let key = PKey::ec_gen("prime256v1")?;
    let mut name_builder = X509NameBuilder::new()?;
    name_builder.append_entry_by_text("CN", name)?;
    let subject = name_builder.build();
    let mut cert = X509::builder()?;
    cert.set_version(2)?;
    let serial = BigNum::from_u32(serial)?;
    cert.set_serial_number(Asn1Integer::from_bn(&serial)?.as_ref())?;
    cert.set_subject_name(&subject)?;
    cert.set_issuer_name(issuer.map_or(&subject, |(cert, _)| cert.subject_name()))?;
    cert.set_pubkey(&key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    if issuer.is_none() {
        cert.append_extension(BasicConstraints::new().critical().ca().build()?)?;
    } else {
        let names = SubjectAlternativeName::new()
            .dns(name)
            .build(&cert.x509v3_context(issuer.map(|(cert, _)| cert.as_ref()), None))?;
        cert.append_extension(names)?;
    }
    cert.sign(issuer.map_or(&key, |(_, key)| key), MessageDigest::sha256())?;
    Ok((cert.build(), key))
}

fn substitute(value: &mut Value, tokens: &[(&str, String)]) {
    match value {
        Value::String(text) => {
            if let Some((_, replacement)) = tokens.iter().find(|(token, _)| text == token) {
                *text = replacement.clone();
            }
        }
        Value::Array(values) => values
            .iter_mut()
            .for_each(|value| substitute(value, tokens)),
        Value::Object(values) => values
            .values_mut()
            .for_each(|value| substitute(value, tokens)),
        _ => {}
    }
}

pub(crate) async fn start(config: &mut Value, require_client_certificate: bool) -> Result<Echo> {
    let ca = issue("corpus root", 1, None)?;
    let other = issue("other root", 1, None)?;
    let server = issue("upstream.test", 2, Some(&ca))?;
    let client = issue("client.test", 3, Some(&ca))?;
    let wrong = issue("client.test", 3, Some(&other))?;
    let pem = |cert: &Cert| -> Result<String> { Ok(String::from_utf8(cert.0.to_pem()?)?) };
    let key = |cert: &Cert| -> Result<String> {
        Ok(String::from_utf8(cert.1.private_key_to_pem_pkcs8()?)?)
    };
    substitute(
        config,
        &[
            ("${TLS_CA}", pem(&ca)?),
            ("${TLS_OTHER_CA}", pem(&other)?),
            ("${TLS_CLIENT_CERT}", pem(&client)?),
            ("${TLS_CLIENT_KEY}", key(&client)?),
            ("${TLS_WRONG_CERT}", pem(&wrong)?),
            ("${TLS_WRONG_KEY}", key(&wrong)?),
        ],
    );
    let mut acceptor = SslAcceptor::mozilla_intermediate_v5(SslMethod::tls_server())?;
    acceptor.set_certificate(&server.0)?;
    acceptor.set_private_key(&server.1)?;
    if require_client_certificate {
        acceptor.cert_store_mut().add_cert(ca.0.clone())?;
        acceptor.set_verify(SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT);
    }
    Echo::http(0, Some(Arc::new(acceptor.build()))).await
}
