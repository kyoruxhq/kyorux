//! Credential schema for `kong/plugins/jwt/daos.lua`.

use base64::{Engine, engine::general_purpose::STANDARD_NO_PAD};
use openssl::error::ErrorStack;
use openssl::nid::Nid;
use openssl::pkey::{Id, PKey, Public};
use openssl::rand::rand_bytes;

use crate::Uuid;

pub struct JwtSecret {
    pub id: Uuid,
    pub consumer: Uuid,
    pub key: Option<String>,
    pub secret: Option<String>,
    pub rsa_public_key: Option<String>,
    pub algorithm: String,
    pub tags: Option<Vec<String>>,
    pub created_at: i64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum JwtAlgorithm {
    Hmac(u16),
    Rsa(u16),
    Ecdsa(u16),
    Pss(u16),
    EdDsa,
}

impl JwtAlgorithm {
    pub fn parse(name: &str) -> Option<Self> {
        if name == "EdDSA" {
            return Some(Self::EdDsa);
        }
        let (family, size) = name.split_at_checked(2)?;
        let size = match size {
            "256" => 256,
            "384" => 384,
            "512" => 512,
            _ => return None,
        };
        match family {
            "HS" => Some(Self::Hmac(size)),
            "RS" => Some(Self::Rsa(size)),
            "ES" => Some(Self::Ecdsa(size)),
            "PS" => Some(Self::Pss(size)),
            _ => None,
        }
    }

    /// Kong uses the same OpenSSL key loader for both public and private PEM.
    pub fn public_key(self, pem: &str) -> Result<PKey<Public>, &'static str> {
        let key = PKey::public_key_from_pem(pem.as_bytes())
            .or_else(|_| {
                let private = PKey::private_key_from_pem_callback(pem.as_bytes(), |_| Ok(0))?;
                PKey::public_key_from_der(&private.public_key_to_der()?)
            })
            .map_err(|_| "invalid key")?;
        let valid = match self {
            Self::Rsa(_) => key.id() == Id::RSA,
            Self::Pss(_) => matches!(key.id(), Id::RSA | Id::RSA_PSS) && key.size() == 256,
            Self::Ecdsa(bits) => {
                let curve = match bits {
                    256 => Some(Nid::X9_62_PRIME256V1),
                    384 => Some(Nid::SECP384R1),
                    512 => Some(Nid::SECP521R1),
                    _ => None,
                };
                key.ec_key()
                    .is_ok_and(|ec| curve.is_some() && ec.group().curve_name() == curve)
            }
            Self::EdDsa => matches!(key.id(), Id::ED25519 | Id::ED448),
            Self::Hmac(_) => false,
        };
        if valid {
            Ok(key)
        } else {
            Err("key does not match the JWT algorithm")
        }
    }
}

/// Kong's auto string fields use 24 random bytes and replace base64 punctuation.
pub fn random_string() -> Result<String, ErrorStack> {
    let mut random = [0; 56];
    rand_bytes(&mut random)?;
    Ok(STANDARD_NO_PAD
        .encode(&random[..24])
        .bytes()
        .zip(&random[24..])
        .map(|(byte, entropy)| match byte {
            b'/' => char::from(b'A' + entropy % 26),
            b'+' => char::from(b'a' + entropy % 26),
            _ => char::from(byte),
        })
        .collect())
}
