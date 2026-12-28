//! Kong's `headers` setting (`kong/conf_loader/init.lua`): which
//! informational headers the gateway adds to downstream responses.

/// Downstream headers enabled by the `headers` setting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EnabledHeaders {
    pub server: bool,
    pub via: bool,
    pub admin_latency: bool,
    pub proxy_latency: bool,
    pub response_latency: bool,
    pub upstream_latency: bool,
    pub request_id: bool,
}

impl EnabledHeaders {
    /// Parses a comma separated list as Kong does. A leading `off` disables all.
    pub fn parse(value: &str) -> Result<Self, String> {
        let mut h = Self::default();
        let mut tokens = value.split(',').map(str::trim).peekable();
        if value.trim().is_empty() {
            return Ok(h);
        }
        let off = tokens.peek() == Some(&"off");
        for token in tokens {
            if token == "off" {
                continue;
            }
            match token.to_ascii_lowercase().as_str() {
                "server_tokens" => {
                    h.server = true;
                    h.via = true;
                }
                "latency_tokens" => {
                    h.admin_latency = true;
                    h.proxy_latency = true;
                    h.response_latency = true;
                    h.upstream_latency = true;
                }
                "server" => h.server = true,
                "via" => h.via = true,
                "x-kong-proxy-latency" => h.proxy_latency = true,
                "x-kong-response-latency" => h.response_latency = true,
                "x-kong-upstream-latency" => h.upstream_latency = true,
                "x-kong-request-id" => h.request_id = true,
                "x-kong-admin-latency" => h.admin_latency = true,
                "x-kong-upstream-status" => {}
                _ => return Err(format!("headers: invalid entry '{token}'")),
            }
        }
        Ok(if off { Self::default() } else { h })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kong_tokens() {
        assert_eq!(
            EnabledHeaders::parse("off").unwrap(),
            EnabledHeaders::default()
        );
        let all = EnabledHeaders::parse("server_tokens, latency_tokens,X-Kong-Request-Id").unwrap();
        assert!(
            all.server && all.via && all.proxy_latency && all.upstream_latency && all.request_id
        );
        let rid = EnabledHeaders::parse("x-kong-request-id").unwrap();
        assert!(rid.request_id && !rid.server);
        assert!(EnabledHeaders::parse("bogus").is_err());
    }
}
