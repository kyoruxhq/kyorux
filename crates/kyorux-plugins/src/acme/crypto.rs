use base64::{
    Engine,
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
};
use openssl::{
    bn::{BigNum, BigNumContext, BigNumRef},
    ec::{EcGroup, EcKey, EcPoint},
    ecdsa::EcdsaSig,
    error::ErrorStack,
    hash::MessageDigest,
    nid::Nid,
    pkey::{Id, PKey, Private},
    rsa::Rsa,
    sha::sha256,
    sign::Signer,
    stack::Stack,
    x509::{X509, X509NameBuilder, X509Req, extension::SubjectAlternativeName},
};
use serde_json::{Value, json};

use super::{Error, Result};

pub(super) fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

pub(super) fn decode(value: &str) -> Result<Vec<u8>> {
    URL_SAFE_NO_PAD
        .decode(value)
        .or_else(|_| URL_SAFE.decode(value))
        .map_err(|_| Error::Key)
}

pub(super) fn generate(bits: Option<u32>) -> Result<PKey<Private>> {
    Ok(match bits {
        Some(bits) => PKey::from_rsa(Rsa::generate(bits)?)?,
        None => PKey::ec_gen("prime256v1")?,
    })
}

pub(super) fn pem(key: &PKey<Private>) -> Result<String> {
    String::from_utf8(key.private_key_to_pem_pkcs8()?).map_err(|_| Error::Key)
}

pub(super) fn load_key(key: &str) -> Result<PKey<Private>> {
    if !key.trim_start().starts_with('{') {
        return PKey::private_key_from_pem_callback(key.as_bytes(), |_| Err(ErrorStack::get()))
            .map_err(|_| Error::Key);
    }
    let jwk: Value = serde_json::from_str(key).map_err(|_| Error::Key)?;
    let number = |name| -> Result<_> {
        Ok(BigNum::from_slice(&decode(
            jwk[name].as_str().ok_or(Error::Key)?,
        )?)?)
    };
    match jwk["kty"].as_str() {
        Some("RSA") => {
            let rsa = Rsa::from_private_components(
                number("n")?,
                number("e")?,
                number("d")?,
                number("p")?,
                number("q")?,
                number("dp")?,
                number("dq")?,
                number("qi")?,
            )?;
            if !rsa.check_key()? {
                return Err(Error::Key);
            }
            Ok(PKey::from_rsa(rsa)?)
        }
        Some("EC") if jwk["crv"] == "P-256" => {
            let group = EcGroup::from_curve_name(Nid::X9_62_PRIME256V1)?;
            let mut ctx = BigNumContext::new()?;
            let mut point = EcPoint::new(&group)?;
            let (x, y, d) = (number("x")?, number("y")?, number("d")?);
            point.set_affine_coordinates_gfp(&group, &x, &y, &mut ctx)?;
            let ec = EcKey::from_private_components(&group, &d, &point)?;
            ec.check_key()?;
            Ok(PKey::from_ec_key(ec)?)
        }
        _ => Err(Error::Key),
    }
}

pub(super) struct AccountSigner {
    key: PKey<Private>,
    pub alg: &'static str,
    pub jwk: Value,
    pub thumbprint: String,
}

impl AccountSigner {
    pub fn new(key: PKey<Private>) -> Result<Self> {
        let (alg, jwk) = match key.id() {
            Id::RSA => {
                let key = key.rsa()?;
                (
                    "RS256",
                    json!({"e": b64(key.e().to_vec()), "kty": "RSA", "n": b64(key.n().to_vec())}),
                )
            }
            Id::EC => {
                let key = key.ec_key()?;
                if key.group().curve_name() != Some(Nid::X9_62_PRIME256V1) {
                    return Err(Error::Key);
                }
                let mut ctx = BigNumContext::new()?;
                let mut x = BigNum::new()?;
                let mut y = BigNum::new()?;
                key.public_key()
                    .affine_coordinates_gfp(key.group(), &mut x, &mut y, &mut ctx)?;
                (
                    "ES256",
                    json!({"crv": "P-256", "kty": "EC", "x": fixed_b64(&x)?, "y": fixed_b64(&y)?}),
                )
            }
            _ => return Err(Error::Key),
        };
        // RFC 7638 canonical JSON uses lexicographic member order.
        let canonical = if alg == "RS256" {
            format!(
                r#"{{"e":{},"kty":{},"n":{}}}"#,
                jwk["e"], jwk["kty"], jwk["n"]
            )
        } else {
            format!(
                r#"{{"crv":{},"kty":{},"x":{},"y":{}}}"#,
                jwk["crv"], jwk["kty"], jwk["x"], jwk["y"]
            )
        };
        let thumbprint = b64(sha256(canonical.as_bytes()));
        Ok(Self {
            key,
            alg,
            jwk,
            thumbprint,
        })
    }

    pub fn sign(&self, signing_input: &[u8]) -> Result<Vec<u8>> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.key)?;
        let signature = signer.sign_oneshot_to_vec(signing_input)?;
        if self.alg == "RS256" {
            return Ok(signature);
        }
        let signature = EcdsaSig::from_der(&signature)?;
        let mut raw = signature.r().to_vec_padded(32)?;
        raw.extend(signature.s().to_vec_padded(32)?);
        Ok(raw)
    }
}

fn fixed_b64(number: &BigNumRef) -> Result<String> {
    Ok(b64(number.to_vec_padded(32)?))
}

pub(super) fn sign_binding(secret: &str, signing_input: &[u8]) -> Result<Vec<u8>> {
    let key = PKey::hmac(&decode(secret)?)?;
    Ok(Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(signing_input)?)
}

pub(super) fn csr(host: &str, key: &PKey<Private>) -> Result<Vec<u8>> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_nid(Nid::COMMONNAME, host)?;
    let mut req = X509Req::builder()?;
    req.set_subject_name(&name.build())?;
    req.set_pubkey(key)?;
    let mut san = SubjectAlternativeName::new();
    san.dns(host);
    let mut extensions = Stack::new()?;
    extensions.push(san.build(&req.x509v3_context(None))?)?;
    req.add_extensions(&extensions)?;
    req.sign(key, MessageDigest::sha256())?;
    Ok(req.build().to_der()?)
}

pub(super) fn issuer_matches(cert: &[u8], preferred: &str) -> bool {
    X509::stack_from_pem(cert)
        .ok()
        .and_then(|chain| chain.into_iter().last())
        .and_then(|cert| {
            cert.issuer_name()
                .entries_by_nid(Nid::COMMONNAME)
                .next()?
                .data()
                .to_string()
                .ok()
        })
        .is_some_and(|cn| cn == preferred)
}
