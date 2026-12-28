//! lua-resty-session 4.2 cookies for Kyorux OIDC and the session plugin.
//! All times are Unix seconds. Pass the original Cookie header to open methods.
//! Save returns individual Set-Cookie fields, including deletions for surplus chunks.

mod config;
mod crypto;
mod header;
mod storage;

pub use config::{Config, Policy, SameSite};
pub use crypto::Keys;
pub use storage::Retention;

use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use flate2::{Compression, Decompress, FlushDecompress, Status, write::DeflateEncoder};
use header::{HEADER_LEN, Header};
use serde_json::Value;
use std::io::Write;

const MAX_DATA: usize = 0xff_ffff;
const COOKIE_SIZE: usize = 4096;
const MAX_CHUNKS: usize = 9;
const EXPIRE: &str = "; Expires=Thu, 01 Jan 1970 00:00:01 GMT; Max-Age=0";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("invalid {0}")]
    Config(&'static str),
    #[error("missing session")]
    Missing,
    #[error("invalid session")]
    Invalid,
    #[error("session expired")]
    Expired,
    #[error("session size limit exceeded")]
    TooLarge,
    #[error("session cryptography failed")]
    Crypto,
    #[error("session storage failed")]
    Storage,
}

impl From<openssl::error::ErrorStack> for Error {
    fn from(_: openssl::error::ErrorStack) -> Self {
        Self::Crypto
    }
}

pub type Result<T> = std::result::Result<T, Error>;

pub struct Codec {
    config: Config,
    keys: Keys,
    plugin: bool,
}

/// Authenticated values behind Session-Id and the session timeout headers.
pub struct Properties {
    pub id: String,
    pub idle: Option<u64>,
    pub rolling: Option<u64>,
    pub absolute: Option<u64>,
}

struct Meta<'a> {
    header: Header,
    key: &'a crypto::Secret,
    opened_at: u64,
    initial_chunk: String,
}

pub struct Session<'a> {
    pub data: Value,
    codec: &'a Codec,
    meta: Option<Meta<'a>>,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Refresh {
    Skip,
    Touch,
    Save,
}

fn cookie<'a>(cookies: &'a str, name: &str) -> Option<&'a str> {
    cookies.split(';').find_map(|part| {
        let (key, value) = part.trim_start_matches([' ', '\t']).split_once('=')?;
        key.trim_end_matches(' ')
            .eq_ignore_ascii_case(name)
            .then(|| value.trim_start_matches(' '))
    })
}

fn inflate(input: &[u8]) -> Result<Vec<u8>> {
    let mut decoder = Decompress::new(false);
    let mut out = Vec::new();
    loop {
        let offset = decoder.total_in() as usize;
        let before = out.len();
        let mut buf = [0; 8192];
        let status = decoder
            .decompress(&input[offset..], &mut buf, FlushDecompress::None)
            .map_err(|_| Error::Invalid)?;
        if decoder.total_out() > MAX_DATA as u64 {
            return Err(Error::TooLarge);
        }
        out.extend_from_slice(&buf[..decoder.total_out() as usize - before]);
        if status == Status::StreamEnd {
            return (decoder.total_in() as usize == input.len())
                .then_some(out)
                .ok_or(Error::Invalid);
        }
        if before == out.len() && offset == decoder.total_in() as usize {
            return Err(Error::Invalid);
        }
    }
}

impl Codec {
    pub fn new(config: Config, keys: Keys) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            keys,
            plugin: false,
        })
    }

    /// The session plugin manages the entire array of audience records, including
    /// subjects. Keep OIDC's single-audience object validation independent.
    pub fn plugin(config: Config, secret: &[u8], remember: bool) -> Result<Self> {
        config.validate()?;
        if secret.is_empty() {
            return Err(Error::Config("secret"));
        }
        Ok(Self {
            config,
            keys: Keys::plugin(secret, remember),
            plugin: true,
        })
    }

    fn properties(&self, header: &Header, now: u64) -> Properties {
        let remaining = |limit: u32, start: u64| {
            (limit != 0).then(|| (u64::from(limit) + start).saturating_sub(now))
        };
        Properties {
            id: header.id(),
            idle: remaining(self.config.idle, header.touched()),
            rolling: remaining(self.config.rolling, header.rolled()),
            absolute: remaining(self.config.absolute, header.created()),
        }
    }

    pub fn create(&self, data: Value) -> Session<'_> {
        Session {
            codec: self,
            data,
            meta: None,
        }
    }

    fn chunk_name(&self, index: usize) -> String {
        if index == 1 {
            self.config.name.clone()
        } else {
            format!("{}{index}", self.config.name)
        }
    }

    fn chunks(&self, header: &Header) -> Result<usize> {
        if header.redis() {
            return Ok(1);
        }
        let capacity = COOKIE_SIZE - self.config.name.len() - 1;
        let rest = (HEADER_LEN + header.data_size()).saturating_sub(capacity);
        let count = 1 + rest.div_ceil(capacity - 1);
        (count <= MAX_CHUNKS)
            .then_some(count)
            .ok_or(Error::TooLarge)
    }

    fn authenticate(&self, cookies: &str, now: u64, redis: bool) -> Result<Meta<'_>> {
        let first = cookie(cookies, &self.config.name).ok_or(Error::Missing)?;
        let (encoded, initial) = first.split_at_checked(HEADER_LEN).ok_or(Error::Invalid)?;
        let (header, key) = Header::parse(encoded.as_bytes(), &self.keys, redis)?;
        header.check_time(&self.config, now)?;
        if key.remember && header.touched() != header.rolled() {
            return Err(Error::Invalid);
        }
        let expected = if redis {
            0
        } else {
            header
                .data_size()
                .min(COOKIE_SIZE - self.config.name.len() - 1 - HEADER_LEN)
        };
        if initial.len() != expected {
            return Err(Error::Invalid);
        }
        Ok(Meta {
            header,
            key,
            initial_chunk: initial.to_owned(),
            opened_at: now,
        })
    }

    pub fn open_cookie(&self, cookies: &str, now: u64) -> Result<Session<'_>> {
        let meta = self.authenticate(cookies, now, false)?;
        if meta.initial_chunk.len() == meta.header.data_size() {
            return self.decode(meta, None);
        }
        let mut payload = String::with_capacity(meta.header.data_size());
        payload.push_str(&meta.initial_chunk);
        for index in 2..=self.chunks(&meta.header)? {
            let name = self.chunk_name(index);
            let chunk = cookie(cookies, &name).ok_or(Error::Invalid)?;
            if chunk.len()
                != (meta.header.data_size() - payload.len()).min(COOKIE_SIZE - name.len() - 1)
            {
                return Err(Error::Invalid);
            }
            payload.push_str(chunk);
        }
        self.decode(meta, Some(&payload))
    }

    fn decode<'a>(&'a self, meta: Meta<'a>, payload: Option<&str>) -> Result<Session<'a>> {
        let mut plain = meta
            .header
            .decrypt(meta.key, payload.unwrap_or(&meta.initial_chunk))?;
        if meta.header.compressed() {
            plain = inflate(&plain)?;
        }
        let data = if self.plugin {
            let entries: Vec<Value> = serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
            if entries.is_empty()
                || entries
                    .iter()
                    .any(|entry| !entry.is_array() || !entry[1].is_string())
            {
                return Err(Error::Invalid);
            }
            Value::Array(entries)
        } else {
            let [(data, audience)]: [(Value, String); 1] =
                serde_json::from_slice(&plain).map_err(|_| Error::Invalid)?;
            if audience != self.config.audience || !data.is_object() {
                return Err(Error::Invalid);
            }
            data
        };
        Ok(Session {
            codec: self,
            data,
            meta: Some(meta),
        })
    }

    fn expired(&self, index: usize) -> String {
        format!(
            "{}={}{EXPIRE}",
            self.chunk_name(index),
            self.config.attributes()
        )
    }
}

impl Session<'_> {
    /// Refresh decisions use time at open. Touch and save use time at write.
    pub fn refresh(&self) -> Result<Refresh> {
        let meta = self.meta.as_ref().ok_or(Error::Missing)?;
        let config = &self.codec.config;
        // The local named 'floor' in session.lua is math.ceil.
        let threshold = (u64::from(config.rolling) * 3).div_ceil(4);
        if config.rolling > 0 && meta.opened_at.saturating_sub(meta.header.rolled()) > threshold {
            Ok(Refresh::Save)
        } else if config.idle > 0
            && meta.opened_at.saturating_sub(meta.header.touched())
                > u64::from(config.touch_threshold)
        {
            Ok(Refresh::Touch)
        } else {
            Ok(Refresh::Skip)
        }
    }

    /// Only the first cookie changes. Keep the authenticated key even on fallback.
    pub fn touch(&self, now: u64) -> Result<String> {
        let meta = self.meta.as_ref().ok_or(Error::Missing)?;
        let config = &self.codec.config;
        Ok(format!(
            "{}={}{}{}",
            config.name,
            meta.header.touch(now)?,
            meta.initial_chunk,
            config.attributes()
        ))
    }

    fn seal(&self, now: u64, redis: bool, sid: [u8; 32]) -> Result<(Header, String)> {
        if (self.codec.plugin && !self.data.is_array())
            || (!self.codec.plugin && !self.data.is_object())
            || self
                .meta
                .as_ref()
                .is_some_and(|m| m.header.redis() != redis)
        {
            return Err(Error::Invalid);
        }
        let config = &self.codec.config;
        let created = self.meta.as_ref().map_or(now, |m| m.header.created());
        // cjson escapes forward slashes, including the ones in the issuer URL.
        let mut plain = if self.codec.plugin {
            serde_json::to_string(&self.data)
        } else {
            serde_json::to_string(&[(&self.data, &config.audience)])
        }
        .map_err(|_| Error::Invalid)?
        .replace('/', "\\/")
        .into_bytes();
        if plain.len() > MAX_DATA {
            return Err(Error::TooLarge);
        }
        let mut compressed = false;
        if config.compression_threshold != 0 && plain.len() > config.compression_threshold {
            let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
            encoder.write_all(&plain).map_err(|_| Error::Invalid)?;
            let deflated = encoder.finish().map_err(|_| Error::Invalid)?;
            if deflated.len() < plain.len() {
                plain = deflated;
                compressed = true;
            }
        }
        Header::seal(
            &self.codec.keys.primary,
            sid,
            created,
            now,
            redis,
            compressed,
            &plain,
        )
    }

    pub fn properties(&self) -> Result<Properties> {
        let meta = self.meta.as_ref().ok_or(Error::Missing)?;
        Ok(self.codec.properties(&meta.header, meta.opened_at))
    }

    /// Update the open session too, so subsequent header and logout operations
    /// see the newly issued SID, timestamp and chunk count.
    pub fn save_and_open(&mut self, now: u64) -> Result<Vec<String>> {
        let (header, mut payload) = self.seal(now, false, crypto::random()?)?;
        let cookies = self.cookies(&header, &payload)?;
        payload.truncate(COOKIE_SIZE - self.codec.config.name.len() - 1 - HEADER_LEN);
        self.meta = Some(Meta {
            header,
            key: &self.codec.keys.primary,
            opened_at: now,
            initial_chunk: payload,
        });
        Ok(cookies)
    }

    /// Return the changed cookies and the properties for session:set_headers().
    pub fn refresh_cookie(&self, now: u64) -> Result<(Vec<String>, Properties)> {
        match self.refresh()? {
            Refresh::Skip => Ok((vec![], self.properties()?)),
            Refresh::Touch => {
                let mut properties = self.properties()?;
                properties.idle = Some(u64::from(self.codec.config.idle));
                Ok((vec![self.touch(now)?], properties))
            }
            Refresh::Save => {
                let (header, payload) = self.seal(now, false, crypto::random()?)?;
                Ok((
                    self.cookies(&header, &payload)?,
                    self.codec.properties(&header, now),
                ))
            }
        }
    }

    pub fn save_cookie(&self, now: u64) -> Result<Vec<String>> {
        let (header, payload) = self.seal(now, false, crypto::random()?)?;
        self.cookies(&header, &payload)
    }

    fn cookies(&self, header: &Header, payload: &str) -> Result<Vec<String>> {
        let count = self.codec.chunks(header)?;
        let mut value = header.encoded();
        if !header.redis() {
            value.push_str(payload);
        }
        let mut attrs = self.codec.config.attributes();
        if self.codec.keys.primary.remember {
            let max_age = match self.codec.config.rolling {
                0 => storage::MAX_TTL,
                n => u64::from(n).min(storage::MAX_TTL),
            };
            let expiry = header.created() + max_age;
            if expiry >= 253_402_300_800 {
                return Err(Error::Expired);
            }
            let date = httpdate::fmt_http_date(
                std::time::UNIX_EPOCH + std::time::Duration::from_secs(expiry),
            );
            attrs.push_str(&format!("; Expires={date}; Max-Age={max_age}"));
        }
        let mut rest = value.as_str();
        let mut cookies = Vec::with_capacity(count);
        for index in 1..=count {
            let name = self.codec.chunk_name(index);
            let (chunk, next) = rest.split_at(rest.len().min(COOKIE_SIZE - name.len() - 1));
            cookies.push(format!("{name}={chunk}{attrs}"));
            rest = next;
        }
        if let Some(meta) = &self.meta {
            for index in count + 1..=self.codec.chunks(&meta.header)? {
                cookies.push(self.codec.expired(index));
            }
        }
        Ok(cookies)
    }

    pub fn expire_cookies(&self) -> Result<Vec<String>> {
        let meta = self.meta.as_ref().ok_or(Error::Missing)?;
        Ok((1..=self.codec.chunks(&meta.header)?)
            .map(|i| self.codec.expired(i))
            .collect())
    }
}

#[cfg(test)]
mod tests;
