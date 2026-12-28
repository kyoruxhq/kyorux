use openssl::{
    base64::{decode_block, encode_block},
    cipher::Cipher,
    cipher_ctx::CipherCtx,
    error::ErrorStack,
    hash::MessageDigest,
    md::Md,
    pkey::{Id, PKey, Private},
    pkey_ctx::PkeyCtx,
    sign::Signer,
};

const DET: &str = "$kyorux-det$v1$";
const INDEX: &str = "$kyorux-bi$v1$";
const AAD: &[u8] = b"keyauth_credentials.key";
const TAG_LEN: usize = 16;

/// Kyorux key-auth storage and lookup policy. The master key is used only
/// during construction and is never part of a revision document.
pub struct KeyAuthEncryption {
    cipher: Cipher,
    deterministic_key: [u8; 64],
    mac_key: Option<PKey<Private>>,
    kid: String,
    legacy_lookup: bool,
}

impl KeyAuthEncryption {
    pub fn new(
        master: Option<&str>,
        mode: &str,
        legacy_lookup: bool,
    ) -> Result<Self, &'static str> {
        let master = master.ok_or(
            "kyorux_credential_encryption_key is required when kyorux_credential_encryption is on",
        )?;
        let invalid = "kyorux_credential_encryption_key must be the base64 encoding of exactly 32 random bytes";
        let padded = match master.len() {
            43 => format!("{master}="),
            44 => master.to_owned(),
            _ => return Err(invalid),
        };
        let master = decode_block(&padded)
            .ok()
            .filter(|key| key.len() == 32 && encode_block(key) == padded)
            .ok_or(invalid)?;
        let unavailable =
            |_| "kyorux_credential_encryption: OpenSSL key derivation or AES-256-SIV unavailable";
        let mac_key = match mode {
            "encrypt" => None,
            "hash" => Some(
                PKey::hmac(
                    &derive::<32>(&master, b"kyorux-credential-mac-v1").map_err(unavailable)?,
                )
                .map_err(unavailable)?,
            ),
            _ => return Err("kyorux_credential_encryption_mode must be 'encrypt' or 'hash'"),
        };
        Ok(Self {
            cipher: Cipher::fetch(None, "AES-256-SIV", None).map_err(unavailable)?,
            deterministic_key: derive(&master, b"kyorux-credential-det-v1").map_err(unavailable)?,
            kid: hex(&derive::<4>(&master, b"kyorux-credential-kid-v1").map_err(unavailable)?),
            mac_key,
            legacy_lookup,
        })
    }

    pub fn hash_mode(&self) -> bool {
        self.mac_key.is_some()
    }

    pub fn is_protected(value: &str) -> bool {
        value.starts_with(DET) || value.starts_with(INDEX)
    }

    pub fn storage_value(&self, value: &str) -> Result<String, ErrorStack> {
        if Self::is_protected(value) {
            return Ok(value.to_owned());
        }
        self.lookup_value(value)
    }

    pub(crate) fn lookup_value(&self, value: &str) -> Result<String, ErrorStack> {
        if let Some(key) = &self.mac_key {
            let mut signer = Signer::new(MessageDigest::sha256(), key)?;
            signer.update(value.as_bytes())?;
            return Ok(format!(
                "{INDEX}{}${}",
                self.kid,
                hex(&signer.sign_to_vec()?)
            ));
        }
        let mut ctx = CipherCtx::new()?;
        ctx.encrypt_init(Some(&self.cipher), Some(&self.deterministic_key), None)?;
        ctx.set_padding(false);
        ctx.cipher_update(AAD, None)?;
        let mut output = vec![0; TAG_LEN];
        ctx.cipher_update_vec(value.as_bytes(), &mut output)?;
        ctx.cipher_final_vec(&mut output)?;
        ctx.tag(&mut output[..TAG_LEN])?;
        Ok(format!("{DET}{}${}", self.kid, encode_block(&output)))
    }

    pub(crate) fn legacy_lookup(&self) -> bool {
        self.legacy_lookup
    }

    pub fn read_value<'a>(
        encryption: Option<&Self>,
        value: &'a str,
    ) -> Result<std::borrow::Cow<'a, str>, &'static str> {
        let Some(encoded) = value.strip_prefix(DET) else {
            return Ok(value.into());
        };
        let encryption = encryption
            .ok_or("encrypted key-auth value found but kyorux_credential_encryption is off")?;
        let (kid, payload) = encoded
            .split_once('$')
            .ok_or("malformed encrypted key-auth value")?;
        if kid != encryption.kid {
            return Err("key-auth value encrypted with a different key");
        }
        let raw = decode_block(payload)
            .ok()
            .filter(|raw| raw.len() > TAG_LEN)
            .ok_or("malformed encrypted key-auth value")?;
        let invalid = |_| "could not decrypt key-auth value";
        let mut ctx = CipherCtx::new().map_err(invalid)?;
        ctx.decrypt_init(
            Some(&encryption.cipher),
            Some(&encryption.deterministic_key),
            None,
        )
        .map_err(invalid)?;
        ctx.set_padding(false);
        ctx.set_tag(&raw[..TAG_LEN]).map_err(invalid)?;
        ctx.cipher_update(AAD, None).map_err(invalid)?;
        let mut plaintext = Vec::new();
        ctx.cipher_update_vec(&raw[TAG_LEN..], &mut plaintext)
            .map_err(invalid)?;
        ctx.cipher_final_vec(&mut plaintext).map_err(invalid)?;
        String::from_utf8(plaintext)
            .map(std::borrow::Cow::Owned)
            .map_err(|_| "invalid decrypted key-auth value")
    }
}

fn derive<const LENGTH: usize>(master: &[u8], info: &[u8]) -> Result<[u8; LENGTH], ErrorStack> {
    let mut ctx = PkeyCtx::new_id(Id::HKDF)?;
    ctx.derive_init()?;
    ctx.set_hkdf_md(Md::sha256())?;
    ctx.set_hkdf_salt(b"kyorux-credential-encryption")?;
    ctx.set_hkdf_key(master)?;
    ctx.add_hkdf_info(info)?;
    let mut key = [0; LENGTH];
    ctx.derive(Some(&mut key))?;
    Ok(key)
}

fn hex(data: &[u8]) -> String {
    use std::fmt::Write;
    let mut result = String::with_capacity(data.len() * 2);
    for byte in data {
        write!(&mut result, "{byte:02x}").unwrap();
    }
    result
}
