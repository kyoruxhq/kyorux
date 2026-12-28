use base64::Engine;
use openssl::{
    hash::MessageDigest,
    md::Md,
    pkey::{Id, PKey, Private},
    pkey_ctx::PkeyCtx,
    rand::rand_bytes,
    sha::{Sha256, sha256},
    sign::Signer,
    symm::{Cipher, decrypt_aead, encrypt_aead},
};
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{B64, Error, MAX_DATA, Result};

type Key = Zeroizing<[u8; 32]>;

pub(crate) struct Secret {
    ikm: Key,
    pub(crate) remember: bool,
    marker: Key,
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    rand_bytes(&mut bytes)?;
    Ok(bytes)
}

impl Secret {
    fn new(secret: &[u8]) -> Self {
        let mut marker = Sha256::new();
        marker.update(b"kyorux-oidc refreshed-session marker|");
        marker.update(secret);
        Self {
            remember: false,
            ikm: Zeroizing::new(sha256(secret)),
            marker: Zeroizing::new(marker.finish()),
        }
    }

    fn derive<const N: usize>(&self, purpose: &[u8], sid: &[u8]) -> Result<Zeroizing<[u8; N]>> {
        let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
        ctx.derive_init()?;
        ctx.set_hkdf_md(Md::sha256())?;
        ctx.set_hkdf_key(&self.ikm[..])?;
        // Submit the complete info once. Some OpenSSL providers replace prior fragments.
        ctx.add_hkdf_info(&[purpose, sid].concat())?;
        let mut out = Zeroizing::new([0; N]);
        ctx.derive(Some(&mut out[..]))?;
        Ok(out)
    }

    pub(crate) fn mac_key(&self, sid: &[u8]) -> Result<MacKey> {
        let key = self.derive::<32>(b"authentication:", sid)?;
        Ok(MacKey(PKey::hmac(&key[..])?))
    }

    fn encryption_key(&self, sid: &[u8]) -> Result<Zeroizing<[u8; 44]>> {
        if !self.remember {
            return self.derive(b"encryption:", sid);
        }
        // lua-resty-session remember_safety = Medium. The MAC still uses HKDF.
        let mut key = Zeroizing::new([0; 44]);
        let salt = [b"encryption:", sid].concat();
        openssl::pkcs5::pbkdf2_hmac(
            &self.ikm[..],
            &salt,
            10_000,
            MessageDigest::sha256(),
            &mut key[..],
        )?;
        Ok(key)
    }

    pub(crate) fn encrypt(&self, aad: &[u8], plain: &[u8], tag: &mut [u8]) -> Result<Vec<u8>> {
        let key = self.encryption_key(&aad[3..35])?;
        Ok(encrypt_aead(
            Cipher::aes_256_gcm(),
            &key[..32],
            Some(&key[32..]),
            aad,
            plain,
            tag,
        )?)
    }

    pub(crate) fn decrypt(&self, aad: &[u8], ciphertext: &[u8], tag: &[u8]) -> Result<Vec<u8>> {
        let key = self.encryption_key(&aad[3..35])?;
        decrypt_aead(
            Cipher::aes_256_gcm(),
            &key[..32],
            Some(&key[32..]),
            aad,
            ciphertext,
            tag,
        )
        .map_err(|_| Error::Invalid)
    }
}

/// Bound to one authenticated session ID. Touch only changes the idle offset.
pub(crate) struct MacKey(PKey<Private>);

impl MacKey {
    pub(crate) fn mac(&self, header: &[u8]) -> Result<[u8; 16]> {
        let mut signer = Signer::new(MessageDigest::sha256(), &self.0)?;
        signer.update(header)?;
        let mut digest = [0; 32];
        signer.sign(&mut digest)?;
        Ok(digest[..16].try_into().unwrap())
    }
}

/// OIDC secret rotation. Only the primary key is used for new seals.
pub struct Keys {
    pub(crate) primary: Secret,
    fallbacks: Vec<Secret>,
}

impl Keys {
    pub fn new(primary: &[u8], fallbacks: &[&[u8]]) -> Result<Self> {
        if primary.len() < 32 {
            return Err(Error::Config("session_secret"));
        }
        Ok(Self {
            primary: Secret::new(primary),
            fallbacks: fallbacks
                .iter()
                .filter(|s| s.len() >= 32)
                .map(|s| Secret::new(s))
                .collect(),
        })
    }

    // The session plugin schema does not impose the OIDC secret length limit.
    pub(crate) fn plugin(secret: &[u8], remember: bool) -> Self {
        let mut primary = Secret::new(secret);
        primary.remember = remember;
        Self {
            primary,
            fallbacks: Vec::new(),
        }
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = &Secret> {
        std::iter::once(&self.primary).chain(&self.fallbacks)
    }

    /// The plugin uses this separate envelope for login IDs and shared refresh results.
    pub fn seal_marker(&self, data: &Value, aad: &[u8]) -> Result<String> {
        self.marker_with_iv(data, aad, random()?)
    }

    pub(crate) fn marker_with_iv(&self, data: &Value, aad: &[u8], iv: [u8; 12]) -> Result<String> {
        if !data.is_object() {
            return Err(Error::Invalid);
        }
        let plain = serde_json::to_vec(data).map_err(|_| Error::Invalid)?;
        if plain.len() + 28 > MAX_DATA {
            return Err(Error::TooLarge);
        }
        let mut raw = vec![0; 28];
        raw[..12].copy_from_slice(&iv);
        let encrypted = encrypt_aead(
            Cipher::aes_256_gcm(),
            &self.primary.marker[..],
            Some(&iv),
            aad,
            &plain,
            &mut raw[12..],
        )?;
        raw.extend(encrypted);
        Ok(B64.encode(raw))
    }

    pub fn open_marker(&self, sealed: &str, aad: &[u8]) -> Result<Value> {
        if sealed.len() > (MAX_DATA * 4).div_ceil(3) {
            return Err(Error::TooLarge);
        }
        let raw = B64.decode(sealed).map_err(|_| Error::Invalid)?;
        if raw.len() < 29 {
            return Err(Error::Invalid);
        }
        for key in self.iter() {
            if let Ok(plain) = decrypt_aead(
                Cipher::aes_256_gcm(),
                &key.marker[..],
                Some(&raw[..12]),
                aad,
                &raw[28..],
                &raw[12..28],
            ) {
                let value: Value = serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
                return value.is_object().then_some(value).ok_or(Error::Invalid);
            }
        }
        Err(Error::Invalid)
    }
}
