//! Bundled plugins ported to native Rust and their registry.

use std::{fmt::Write, sync::Arc};

use http::HeaderValue;
use kyorux_pdk::{DefaultsProfile, PluginFactory};

pub mod acl;
pub mod acme;
pub mod ai;
pub mod auth;
pub mod aws_lambda;
pub mod azure_functions;
pub mod basic_auth;
#[cfg(feature = "bench-header-auth")]
mod bench_header_auth;
pub mod bot_detection;
pub mod correlation_id;
pub mod cors;
pub mod grpc;
pub mod hmac_auth;
mod http_util;
pub mod ip_restriction;
pub mod jwt;
pub mod key_auth;
pub mod ldap_auth;
pub mod lua_function;
pub mod oidc;
pub mod prometheus;
pub mod proxy_cache;
pub mod rate_limiting;
pub mod redirect;
mod redis_pool;
pub mod request_size_limiting;
pub mod request_termination;
pub mod request_transformer;
pub mod response_ratelimiting;
pub mod response_transformer;
mod serverless;
pub mod session;
pub mod standard_webhooks;
pub mod traces;
mod transform;

pub use serverless::{FunctionRequest, FunctionResponse};

/// Kong version reported as plugin `VERSION` (`kong/meta.lua`).
pub const KONG_VERSION: &str = "3.9.4";

/// All bundled plugins available in this build.
pub fn registry(defaults: DefaultsProfile) -> Vec<Arc<dyn PluginFactory>> {
    registry_with_metrics(
        defaults,
        Arc::default(),
        Arc::default(),
        &Default::default(),
    )
}

pub fn registry_with_metrics(
    defaults: DefaultsProfile,
    metrics: Arc<prometheus::Metrics>,
    proxy_cache: Arc<proxy_cache::ProxyCacheFactory>,
    dicts: &kyorux_pdk::SharedDicts,
) -> Vec<Arc<dyn PluginFactory>> {
    vec![
        #[cfg(feature = "bench-header-auth")]
        Arc::new(bench_header_auth::Factory),
        Arc::new(correlation_id::CorrelationIdFactory),
        Arc::new(cors::CorsFactory),
        Arc::new(bot_detection::BotDetectionFactory),
        Arc::new(ip_restriction::IpRestrictionFactory),
        Arc::new(redirect::RedirectFactory),
        Arc::new(request_size_limiting::RequestSizeLimitingFactory),
        Arc::new(session::SessionFactory),
        Arc::new(hmac_auth::HmacAuthFactory::new(defaults)),
        Arc::new(standard_webhooks::StandardWebhooksFactory),
        Arc::new(response_transformer::ResponseTransformerFactory),
        Arc::new(jwt::JwtFactory::new(defaults)),
        Arc::new(key_auth::KeyAuthFactory::new(defaults)),
        Arc::new(ldap_auth::LdapAuthFactory(defaults)),
        Arc::new(oidc::OidcFactory(dicts.get("kyorux_oidc_state"))),
        Arc::new(basic_auth::BasicAuthFactory::new(defaults)),
        Arc::new(acl::AclFactory),
        Arc::new(acme::AcmeFactory),
        Arc::new(ai::Factory::Proxy),
        Arc::new(ai::Factory::RequestTransformer),
        Arc::new(ai::Factory::ResponseTransformer),
        Arc::new(ai::Factory::Decorator),
        Arc::new(ai::Factory::Guard),
        Arc::new(ai::Factory::Template),
        Arc::new(aws_lambda::AwsLambdaFactory),
        Arc::new(azure_functions::AzureFunctionsFactory),
        Arc::new(grpc::GatewayFactory),
        Arc::new(grpc::WebFactory),
        Arc::new(rate_limiting::RateLimitingFactory::default()),
        Arc::new(response_ratelimiting::ResponseRateLimitingFactory::default()),
        Arc::new(traces::OpenTelemetryFactory(metrics.node_id())),
        Arc::new(traces::ZipkinFactory(metrics.node_id())),
        Arc::new(prometheus::PrometheusFactory(metrics)),
        Arc::new(proxy_cache.with_defaults(defaults)),
        Arc::new(request_termination::RequestTerminationFactory),
        Arc::new(request_transformer::RequestTransformerFactory),
        Arc::new(lua_function::Factory::Pre),
        Arc::new(lua_function::Factory::Post),
    ]
}

/// OpenResty percent-escapes HTTP control characters other than tabs.
pub fn escape_header_value(value: &str) -> HeaderValue {
    if let Ok(value) = HeaderValue::from_str(value) {
        return value;
    }
    let mut escaped = String::with_capacity(value.len());
    for ch in value.chars() {
        if ch.is_ascii_control() && ch != '\t' {
            write!(escaped, "%{:02X}", u32::from(ch)).expect("writing to a String");
        } else {
            escaped.push(ch);
        }
    }
    // `from_str` only accepts ASCII; OpenResty passes bytes of 0x80 and above through.
    HeaderValue::from_bytes(escaped.as_bytes()).expect("valid escaped header value")
}

/// LuaJIT's tostring uses 14 significant digits with general format.
fn number_header(value: f64) -> HeaderValue {
    if !value.is_finite() {
        return HeaderValue::from_static(if value.is_nan() {
            "nan"
        } else if value.is_sign_negative() {
            "-inf"
        } else {
            "inf"
        });
    }
    if value.abs() < 1e14 && value.fract() == 0.0 {
        return if value == 0.0 && value.is_sign_negative() {
            HeaderValue::from_static("-0")
        } else {
            HeaderValue::from(value as i64)
        };
    }

    let scientific = format!("{value:.13e}");
    let (mantissa, exponent) = scientific.split_once('e').expect("scientific notation");
    let exponent: i32 = exponent.parse().expect("numeric exponent");
    let trim = |number: &str| {
        number
            .trim_end_matches('0')
            .trim_end_matches('.')
            .to_owned()
    };
    let text = if !(-4..14).contains(&exponent) {
        format!("{}e{exponent:+03}", trim(mantissa))
    } else {
        let precision = (13 - exponent) as usize;
        if precision == 0 {
            format!("{value:.0}")
        } else {
            trim(&format!("{value:.precision$}"))
        }
    };
    HeaderValue::from_str(&text).expect("valid numeric header")
}

/// Kong's path typedef accepts RFC 3986 path characters and valid escapes.
fn validate_path(path: &str) -> Result<(), String> {
    if path.is_empty() {
        return Err("length must be at least 1".into());
    }
    if !path.starts_with('/') {
        return Err("should start with: /".into());
    }
    if path.contains("//") {
        return Err("must not have empty segments".into());
    }
    if !path
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"/.-_~%:@!$&'()*+,;=".contains(&b))
    {
        return Err(format!(
            "invalid path: '{path}' (characters outside of the reserved list of RFC 3986 found)"
        ));
    }
    if path.contains('%') {
        let mut remaining = path.as_bytes();
        let mut masked = String::new();
        while let [byte, rest @ ..] = remaining {
            if let [b'%', a, b, suffix @ ..] = remaining
                && a.is_ascii_hexdigit()
                && b.is_ascii_hexdigit()
            {
                masked.push_str("___");
                remaining = suffix;
            } else {
                masked.push(char::from(*byte));
                remaining = rest;
            }
        }
        if let Some(i) = masked.find('%') {
            return Err(format!("invalid url-encoded value: '{}'", &masked[i..]));
        }
    }
    Ok(())
}

#[cfg(test)]
mod body_tests;

#[cfg(test)]
mod traffic_plugin_tests;

#[cfg(test)]
mod header_value_tests {
    use super::escape_header_value;

    #[test]
    fn escapes_controls_and_keeps_non_ascii_bytes() {
        // Found by fuzzing: a non-ASCII configured header name panicked.
        assert_eq!(
            escape_header_value("x-auth\u{48b}ok").as_bytes(),
            "x-auth\u{48b}ok".as_bytes()
        );
        assert_eq!(
            escape_header_value("a\r\n\u{7f}b\t\u{48b}").as_bytes(),
            "a%0D%0A%7Fb\t\u{48b}".as_bytes()
        );
    }
}
