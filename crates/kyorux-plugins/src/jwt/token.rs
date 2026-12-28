//! Compact JWT parsing, signature verification, and time checks from jwt_parser.lua.

use std::borrow::Cow;

use base64::Engine;
use base64::alphabet::URL_SAFE;
use base64::engine::{GeneralPurpose, GeneralPurposeConfig};
use kyorux_config::jwt::JwtAlgorithm;
use openssl::bn::BigNum;
use openssl::ecdsa::EcdsaSig;
use openssl::error::ErrorStack;
use openssl::hash::MessageDigest;
use openssl::memcmp;
use openssl::pkey::{PKey, Public};
use openssl::rsa::Padding;
use openssl::sign::{Signer, Verifier};
use serde_json::{Map, Value, json};

const BASE64: GeneralPurpose = GeneralPurpose::new(
    &URL_SAFE,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(base64::engine::DecodePaddingMode::RequireNone)
        .with_decode_allow_trailing_bits(true),
);

fn decode(bytes: &[u8]) -> Option<Vec<u8>> {
    // ngx_decode_base64url stops at the first padding byte.
    let end = bytes.iter().position(|&b| b == b'=').unwrap_or(bytes.len());
    BASE64.decode(&bytes[..end]).ok()
}

pub(super) struct Token<'a> {
    pub header: Value,
    pub claims: Value,
    algorithm: JwtAlgorithm,
    message: &'a [u8],
    signature: Vec<u8>,
}

impl<'a> Token<'a> {
    pub(super) fn parse(token: &'a [u8]) -> Result<Self, &'static str> {
        let mut parts = token.splitn(3, |&b| b == b'.');
        let mut read_json = || {
            let bytes = parts.next().and_then(decode).ok_or("invalid JSON")?;
            serde_json::from_slice::<Value>(&bytes).map_err(|_| "invalid JSON")
        };
        let header = read_json()?;
        let claims = read_json()?;
        let algorithm = header["alg"]
            .as_str()
            .and_then(JwtAlgorithm::parse)
            .ok_or("invalid alg")?;
        if !claims.is_object() && !claims.is_array() {
            return Err("invalid claims");
        }
        let signature = parts.next().ok_or("invalid signature")?;
        let message = &token[..token.len() - signature.len() - 1];
        let signature = decode(signature).ok_or("invalid signature")?;
        Ok(Self {
            header,
            claims,
            algorithm,
            message,
            signature,
        })
    }

    pub(super) fn verify(
        &self,
        credential: &Value,
        secret_is_base64: bool,
    ) -> Result<(), &'static str> {
        let valid = match self.algorithm {
            JwtAlgorithm::Hmac(bits) => {
                let secret = credential["secret"].as_str().ok_or("Invalid key/secret")?;
                if secret_is_base64 {
                    let decoded = decode(secret.as_bytes()).ok_or("Invalid key/secret")?;
                    self.verify_hmac(bits, &decoded)
                } else {
                    self.verify_hmac(bits, secret.as_bytes())
                }
            }
            algorithm => {
                let pem = credential["rsa_public_key"]
                    .as_str()
                    .ok_or("Invalid key/secret")?;
                let key = algorithm
                    .public_key(pem)
                    .map_err(|_| "Invalid key/secret")?;
                self.verify_public_key(&key)
            }
        };
        if valid.unwrap_or(false) {
            Ok(())
        } else {
            Err("Invalid signature")
        }
    }

    fn verify_hmac(&self, bits: u16, secret: &[u8]) -> Result<bool, ErrorStack> {
        // EVP's HMAC key constructor rejects an empty key. Both inputs pad to
        // the same HMAC block of zeros.
        let key = PKey::hmac(if secret.is_empty() { &[0] } else { secret })?;
        let mut signer = Signer::new(digest(bits), &key)?;
        signer.update(self.message)?;
        let mac = signer.sign_to_vec()?;
        Ok(mac.len() == self.signature.len() && memcmp::eq(&mac, &self.signature))
    }

    fn verify_public_key(&self, key: &PKey<Public>) -> Result<bool, ErrorStack> {
        verify_signature(self.algorithm, key, self.message, &self.signature, false)
    }

    pub(super) fn verify_claims(
        &self,
        exp: bool,
        nbf: bool,
        maximum_expiration: f64,
        now: f64,
    ) -> Result<(), Value> {
        let mut errors = Map::new();
        for (name, check) in [("exp", exp), ("nbf", nbf)] {
            if !check {
                continue;
            }
            let error = match self.claims[name].as_f64() {
                None => "must be a number",
                Some(value) if name == "exp" && value <= now => "token expired",
                Some(value) if name == "nbf" && value > now => "token not valid yet",
                Some(_) => continue,
            };
            errors.insert(name.into(), Value::String(error.into()));
        }
        if !errors.is_empty() {
            return Err(Value::Object(errors));
        }
        if maximum_expiration > 0.0
            && self.claims["exp"]
                .as_f64()
                .is_none_or(|exp| exp - now > maximum_expiration)
        {
            return Err(json!({"exp": "exceeds maximum allowed expiration"}));
        }
        Ok(())
    }
}

fn digest(bits: u16) -> MessageDigest {
    match bits {
        256 => MessageDigest::sha256(),
        384 => MessageDigest::sha384(),
        512 => MessageDigest::sha512(),
        _ => unreachable!("JWT algorithms use SHA-256, SHA-384, or SHA-512"),
    }
}

pub(crate) fn verify_signature(
    algorithm: JwtAlgorithm,
    key: &PKey<Public>,
    message: &[u8],
    signature: &[u8],
    strict_pss: bool,
) -> Result<bool, ErrorStack> {
    let (mut verifier, signature) = match algorithm {
        JwtAlgorithm::Hmac(_) => return Ok(false),
        JwtAlgorithm::Rsa(bits) | JwtAlgorithm::Pss(bits) => {
            (Verifier::new(digest(bits), key)?, Cow::Borrowed(signature))
        }
        JwtAlgorithm::Ecdsa(bits) => {
            let width = if bits == 512 {
                66
            } else {
                usize::from(bits / 8)
            };
            if signature.len() != 2 * width {
                return Ok(false);
            }
            let (r, s) = signature.split_at(width);
            let der =
                EcdsaSig::from_private_components(BigNum::from_slice(r)?, BigNum::from_slice(s)?)?
                    .to_der()?;
            (Verifier::new(digest(bits), key)?, Cow::Owned(der))
        }
        JwtAlgorithm::EdDsa => (Verifier::new_without_digest(key)?, Cow::Borrowed(signature)),
    };
    if let JwtAlgorithm::Pss(_) = algorithm {
        if !strict_pss && signature.len() != 256 {
            return Ok(false);
        }
        // The jwt plugin auto-detects salt length. OIDC requires RFC 7518.
        verifier.set_rsa_padding(Padding::PKCS1_PSS)?;
        if strict_pss {
            verifier.set_rsa_pss_saltlen(openssl::sign::RsaPssSaltlen::DIGEST_LENGTH)?;
        }
    }
    verifier.verify_oneshot(&signature, message)
}
