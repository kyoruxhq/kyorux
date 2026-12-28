use base64::Engine;
use subtle::ConstantTimeEq;

use crate::{
    B64, Config, Error, Keys, MAX_DATA, Result,
    crypto::{MacKey, Secret},
};

// Binary layout in resty/session.lua. Integers are unsigned little endian.
// [type:1 flags:2 sid:32 creation:5 rolling:4 size:3] tag:16 idle:3 mac:16
const STORAGE: u8 = 0x01;
const DEFLATE: u8 = 0x10;
const AAD_END: usize = 47;
const TAG_END: usize = 63;
const MAC_START: usize = 66;
pub(crate) const HEADER_LEN: usize = 110;

pub(crate) struct Header([u8; 82], MacKey);

fn number(bytes: &[u8]) -> u64 {
    let mut full = [0; 8];
    full[..bytes.len()].copy_from_slice(bytes);
    u64::from_le_bytes(full)
}

impl Header {
    pub fn seal(
        key: &Secret,
        sid: [u8; 32],
        created: u64,
        now: u64,
        redis: bool,
        compressed: bool,
        plain: &[u8],
    ) -> Result<(Self, String)> {
        let rolling = u32::try_from(now.checked_sub(created).ok_or(Error::Expired)?)
            .map_err(|_| Error::Expired)?;
        let size = (plain.len() * 4).div_ceil(3);
        if created >= 1 << 40 || size > MAX_DATA {
            return Err(Error::TooLarge);
        }
        let mut bytes = [0; 82];
        bytes[0] = 1;
        bytes[1] = (u8::from(redis) * STORAGE) | (u8::from(compressed) * DEFLATE);
        bytes[3..35].copy_from_slice(&sid);
        bytes[35..40].copy_from_slice(&created.to_le_bytes()[..5]);
        bytes[40..44].copy_from_slice(&rolling.to_le_bytes());
        bytes[44..47].copy_from_slice(&size.to_le_bytes()[..3]);
        let (aad, tag) = bytes[..TAG_END].split_at_mut(AAD_END);
        let encrypted = key.encrypt(aad, plain, tag)?;
        let mac = key.mac_key(&sid)?;
        Self::sign(&mut bytes, &mac)?;
        let header = Self(bytes, mac);
        Ok((header, B64.encode(encrypted)))
    }

    pub fn parse<'a>(encoded: &[u8], keys: &'a Keys, redis: bool) -> Result<(Self, &'a Secret)> {
        let mut bytes = [0; 82];
        if B64.decode_slice(encoded, &mut bytes) != Ok(bytes.len())
            || bytes[0] != 1
            || bytes[2] != 0
            || bytes[1] & !DEFLATE != u8::from(redis) * STORAGE
        {
            return Err(Error::Invalid);
        }
        for key in keys.iter() {
            let derived = key.mac_key(&bytes[3..35])?;
            let mac = derived.mac(&bytes[..MAC_START])?;
            if bool::from(mac.ct_eq(&bytes[MAC_START..])) {
                return Ok((Self(bytes, derived), key));
            }
        }
        Err(Error::Invalid)
    }

    fn sign(bytes: &mut [u8; 82], key: &MacKey) -> Result<()> {
        let mac = key.mac(&bytes[..MAC_START])?;
        bytes[MAC_START..].copy_from_slice(&mac);
        Ok(())
    }

    pub fn encoded(&self) -> String {
        B64.encode(self.0)
    }

    pub fn data_size(&self) -> usize {
        number(&self.0[44..47]) as usize
    }

    pub fn created(&self) -> u64 {
        number(&self.0[35..40])
    }

    pub fn rolled(&self) -> u64 {
        self.created() + number(&self.0[40..44])
    }

    pub fn touched(&self) -> u64 {
        self.rolled() + number(&self.0[TAG_END..MAC_START])
    }

    pub fn check_time(&self, config: &Config, now: u64) -> Result<()> {
        let exceeded =
            |since, limit: u32| limit != 0 && now.saturating_sub(since) > u64::from(limit);
        if exceeded(self.created(), u32::MAX)
            || exceeded(self.created(), config.absolute)
            || exceeded(self.rolled(), config.rolling)
            || exceeded(self.touched(), config.idle)
        {
            return Err(Error::Expired);
        }
        Ok(())
    }

    pub fn touch(&self, now: u64) -> Result<String> {
        let offset = now.saturating_sub(self.rolled()).min(0xffffff);
        let mut updated = self.0;
        updated[TAG_END..MAC_START].copy_from_slice(&offset.to_le_bytes()[..3]);
        Self::sign(&mut updated, &self.1)?;
        Ok(B64.encode(updated))
    }

    pub fn id(&self) -> String {
        B64.encode(&self.0[3..35])
    }

    pub fn redis_key(&self, name: &str) -> String {
        format!("{name}:{}", self.id())
    }

    pub fn redis(&self) -> bool {
        self.0[1] & STORAGE != 0
    }

    pub fn compressed(&self) -> bool {
        self.0[1] & DEFLATE != 0
    }

    pub fn decrypt(&self, key: &Secret, payload: &str) -> Result<Vec<u8>> {
        if payload.len() != self.data_size() {
            return Err(Error::Invalid);
        }
        let ciphertext = B64.decode(payload).map_err(|_| Error::Invalid)?;
        key.decrypt(&self.0[..AAD_END], &ciphertext, &self.0[AAD_END..TAG_END])
    }
}
