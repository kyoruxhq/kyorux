//! Kong ACL access rules and consumer group headers.

#[cfg(test)]
mod tests;

use std::collections::HashSet;
use std::fmt::Write;
use std::sync::Arc;

use async_trait::async_trait;
use http::{HeaderValue, StatusCode};
use kyorux_pdk::schema::{ConfigReader, ERR_REQUIRED};
use kyorux_pdk::{
    ConfigError, Flow, HttpCtx, LocalResponse, PdkError, PdkResult, PluginFactory, PluginInstance,
    PluginScope,
};
use serde_json::Value;

use crate::{
    KONG_VERSION,
    auth::{X_AUTHENTICATED_GROUPS, X_CONSUMER_GROUPS},
};

/// A trusted authentication plugin can set this in `HttpCtx::shared`.
/// A present, empty list still takes precedence over anonymous groups.
#[derive(Clone, Debug)]
pub struct AuthenticatedGroups(pub Vec<String>);

#[derive(Default)]
pub struct AclFactory;

impl PluginFactory for AclFactory {
    fn name(&self) -> &'static str {
        "acl"
    }

    fn priority(&self) -> i32 {
        950
    }

    fn no_consumer(&self) -> bool {
        true
    }

    fn version(&self) -> &'static str {
        KONG_VERSION
    }

    fn build(
        &self,
        config: &Value,
        scope: PluginScope,
    ) -> Result<Arc<dyn PluginInstance>, Vec<ConfigError>> {
        let mut reader = ConfigReader::new(config);
        let allow = group_list(&mut reader, "allow");
        let deny = group_list(&mut reader, "deny");
        match (allow.is_empty(), deny.is_empty()) {
            (true, true) => reader.error(
                "",
                "at least one of these fields must be non-empty: 'config.allow', 'config.deny'",
            ),
            (false, false) => reader.error(
                "",
                "exactly one of these fields must be non-empty: 'config.allow', 'config.deny'",
            ),
            _ => {}
        }
        for field in ["hide_groups_header", "always_use_authenticated_groups"] {
            if reader.value(field).is_some_and(Value::is_null) {
                reader.error(field, ERR_REQUIRED);
            }
        }
        let hide_groups_header = reader
            .bool("hide_groups_header", Some(false))
            .unwrap_or_default();
        let always_use_authenticated_groups = reader
            .bool("always_use_authenticated_groups", Some(false))
            .unwrap_or_default();
        if reader.bool("include_consumer_groups", Some(false)) == Some(true) {
            reader.error(
                "include_consumer_groups",
                "not supported by the Rust engine yet",
            );
        }
        reader.finish()?;
        if scope.consumer_id.is_some() {
            return Err(vec![ConfigError::new("consumer", "value must be null")]);
        }
        let deny_rule = !deny.is_empty();
        let groups = if deny_rule { deny } else { allow };
        Ok(Arc::new(Acl {
            groups: groups.into_iter().collect(),
            deny_rule,
            hide_groups_header,
            always_use_authenticated_groups,
        }))
    }
}

fn group_list(reader: &mut ConfigReader<'_>, field: &'static str) -> Vec<String> {
    // Kong's Lua schema treats an empty table as an empty sequence.
    if matches!(reader.value(field), Some(Value::Object(map)) if map.is_empty()) {
        return Vec::new();
    }
    reader.string_array(field, Some(&[]), |group| {
        if group.is_empty() {
            Err("length must be at least 1".into())
        } else {
            Ok(())
        }
    })
}

struct Acl {
    groups: HashSet<String>,
    deny_rule: bool,
    hide_groups_header: bool,
    always_use_authenticated_groups: bool,
}

fn missing_groups(has_credential: bool) -> Flow {
    if has_credential {
        forbidden()
    } else {
        Flow::Exit(LocalResponse::error(StatusCode::UNAUTHORIZED, None))
    }
}

fn forbidden() -> Flow {
    Flow::Exit(LocalResponse::error(
        StatusCode::FORBIDDEN,
        Some("You cannot consume this service"),
    ))
}

fn groups_header(groups: &[String]) -> PdkResult<HeaderValue> {
    let joined = groups.join(", ");
    if let Ok(value) = HeaderValue::from_bytes(joined.as_bytes()) {
        return Ok(value);
    }

    // OpenResty percent-escapes ASCII controls in header values except HTAB.
    let mut escaped = String::with_capacity(joined.len());
    for ch in joined.chars() {
        if ch.is_ascii_control() && ch != '\t' {
            write!(escaped, "%{:02X}", ch as u32).expect("writing to a String cannot fail");
        } else {
            escaped.push(ch);
        }
    }
    HeaderValue::try_from(escaped.into_bytes())
        .map_err(|_| PdkError::Internal("invalid ACL groups header value".into()))
}

#[async_trait]
impl PluginInstance for Acl {
    fn instrumented_phases(&self) -> kyorux_pdk::InstrumentedPhases {
        kyorux_pdk::InstrumentedPhases {
            access: true,
            header_filter: false,
        }
    }

    async fn access(&self, ctx: &mut HttpCtx) -> PdkResult<Flow> {
        let credential = ctx.client.credential();
        let consumer_id = ctx
            .client
            .consumer()
            .map(|consumer| consumer.id.as_str())
            .or_else(|| credential.and_then(|cred| cred.consumer_id.as_deref()));
        let authenticated_groups = ctx.shared.get::<AuthenticatedGroups>();
        let use_authenticated = consumer_id.is_none()
            || !ctx.client.is_authenticated()
            || self.always_use_authenticated_groups;

        let (groups, header) =
            if use_authenticated && let Some(authenticated) = authenticated_groups {
                (authenticated.0.as_slice(), X_AUTHENTICATED_GROUPS)
            } else if let Some(consumer_id) = consumer_id {
                let groups = ctx.entities().acl_groups(consumer_id);
                if groups.is_empty() && !self.deny_rule {
                    return Ok(missing_groups(ctx.client.is_authenticated()));
                }
                (groups, X_CONSUMER_GROUPS)
            } else {
                return Ok(missing_groups(ctx.client.is_authenticated()));
            };

        if groups.iter().any(|group| self.groups.contains(group)) == self.deny_rule {
            return Ok(forbidden());
        }
        if !self.hide_groups_header {
            let value = groups_header(groups)?;
            ctx.upstream
                .clear_header_variants(std::slice::from_ref(&header), false);
            ctx.upstream.set_header(header, value);
        }
        Ok(Flow::Continue)
    }
}
