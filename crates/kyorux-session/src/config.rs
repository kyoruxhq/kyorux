use openssl::sha::sha256;

use crate::{COOKIE_SIZE, Codec, Error, HEADER_LEN, Result, cookie};

/// Effective admission policy from login.lua, after applying OIDC defaults.
/// Optional URLs and the client ID use the empty string when absent.
pub struct Policy<'a> {
    pub issuer: &'a str,
    pub client_id: &'a str,
    pub discovery_url: &'a str,
    pub jwks_uri: &'a str,
    pub ssl_verify: bool,
    pub http_proxy: &'a str,
    pub https_proxy: &'a str,
    pub allowed_algs: &'a [&'a str],
    pub leeway: u32,
    pub pkce: bool,
}

fn digest(input: &str, bytes: usize) -> String {
    sha256(input.as_bytes())[..bytes]
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Policy<'_> {
    pub fn audience(&self) -> String {
        let mut algs = self.allowed_algs.to_vec();
        algs.sort_unstable();
        let policy = format!(
            "{}|{}|{}|{}|{}|{}|{}|{}",
            self.discovery_url,
            self.jwks_uri,
            self.ssl_verify,
            self.http_proxy,
            self.https_proxy,
            algs.join(","),
            self.leeway,
            self.pkce
        );
        format!(
            "kyorux-oidc|{}|{}|{}",
            self.issuer,
            self.client_id,
            digest(&policy, 8)
        )
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum SameSite {
    Lax,
    Strict,
    None,
    Default,
}

impl SameSite {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Lax => "Lax",
            Self::Strict => "Strict",
            Self::None => "None",
            Self::Default => "Default",
        }
    }
}

#[derive(Clone)]
pub struct Config {
    pub name: String,
    pub audience: String,
    pub secure: bool,
    pub path: String,
    pub domain: Option<String>,
    pub http_only: bool,
    pub same_site: SameSite,
    pub idle: u32,
    pub rolling: u32,
    pub absolute: u32,
    pub touch_threshold: u32,
    pub stale_ttl: u32,
    pub compression_threshold: usize,
}

impl Config {
    pub fn oidc(policy: &Policy<'_>, prefix: &str, idle: u32, absolute: u32) -> Self {
        let audience = policy.audience();
        Self {
            name: format!("{prefix}_oidc_{}", digest(&audience, 4)),
            audience,
            secure: true,
            path: "/".into(),
            domain: None,
            http_only: true,
            same_site: SameSite::Lax,
            idle,
            rolling: absolute.min(3600.max(idle.saturating_mul(4))),
            absolute,
            touch_threshold: 0,
            stale_ttl: idle.max(30),
            compression_threshold: 1024,
        }
    }

    pub fn grant(mut self) -> Self {
        self.name.push_str("_g");
        self.audience.insert_str(0, "kyorux-oidc-grant|");
        self.idle = 0;
        self.rolling = 0;
        self.stale_ttl = 30;
        self
    }

    pub fn pending(mut self) -> Self {
        self.name.push_str("_login");
        self.audience.insert_str(0, "kyorux-oidc-login|");
        self.idle = 300;
        self.rolling = 300;
        self.absolute = 300;
        self.touch_threshold = 60;
        self.stale_ttl = 10;
        self
    }

    /// Only for authenticating a login to end it across routes with different timeouts.
    pub fn retire(mut self) -> Self {
        self.idle = 0;
        self.rolling = 0;
        self.absolute = 0;
        self
    }

    pub fn lid_aad(&self) -> String {
        format!("kyorux-oidc login id|{}", self.audience)
    }

    pub(crate) fn validate(&self) -> Result<()> {
        if self.name.is_empty()
            || self.name.len() + 1 + HEADER_LEN > COOKIE_SIZE
            || !self
                .name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_\x60|~".contains(&b))
        {
            return Err(Error::Config("session_cookie_name"));
        }
        Ok(())
    }

    fn flags(&self) -> (&'static str, &'static str) {
        let same_site = self.same_site.as_str();
        let secure = if self.secure || self.same_site == SameSite::None {
            "; Secure"
        } else {
            ""
        };
        (same_site, secure)
    }

    pub(crate) fn attributes(&self) -> String {
        let (same_site, secure) = self.flags();
        let mut attrs = String::new();
        if let Some(domain) = &self.domain
            && domain != "localhost"
            && !domain.is_empty()
        {
            attrs.push_str(&format!("; Domain={domain}"));
        }
        attrs.push_str(&format!(
            "; Path={}; SameSite={same_site}{secure}",
            self.path
        ));
        if self.http_only {
            attrs.push_str("; HttpOnly");
        }
        attrs
    }
}

impl Codec {
    /// Redis login ID. The plugin writes this cookie itself in a different attribute order.
    pub fn lid_cookie(&self, lid: &str, deadline: u64) -> Result<String> {
        let data = serde_json::json!({"lid": lid, "dl": deadline});
        let sealed = self
            .keys
            .seal_marker(&data, self.config.lid_aad().as_bytes())?;
        let name = &self.config.name;
        if name.len() + 5 + sealed.len() > COOKIE_SIZE {
            return Err(Error::TooLarge);
        }
        let (same_site, secure) = self.config.flags();
        Ok(format!(
            "{name}_lid={sealed}; Path=/; HttpOnly{secure}; SameSite={same_site}"
        ))
    }

    /// The caller checks the login deadline even if its Redis record is gone.
    pub fn open_lid(&self, cookies: &str) -> Result<(String, u64)> {
        let name = format!("{}_lid", self.config.name);
        let raw = cookie(cookies, &name).ok_or(Error::Missing)?;
        if name.len() + 1 + raw.len() > COOKIE_SIZE {
            return Err(Error::TooLarge);
        }
        let data = self
            .keys
            .open_marker(raw, self.config.lid_aad().as_bytes())?;
        let lid = data["lid"].as_str().ok_or(Error::Invalid)?;
        let deadline = data["dl"].as_u64().ok_or(Error::Invalid)?;
        Ok((lid.to_owned(), deadline))
    }
}
