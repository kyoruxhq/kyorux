//! Read-only Admin responses follow kong/kyorux/redact.lua.
use std::collections::HashSet;

use kyorux_pdk::schema::descriptor::{field, field_definitions, fields, sensitive};
use std::sync::LazyLock;

use http::{Method, Response, StatusCode, header};
use kyorux_wasm::PluginSet;
use serde_json::Value;

use super::{audit, entities, message, schema};

const MASK: &str = "<redacted>";
const WITHHELD: &str = "response withheld for a read-only token";

pub(super) fn denied(route: &str) -> bool {
    matches!(
        route,
        "/config"
            | "/cache/:key"
            | "/acme_storage"
            | "/acme_storage/:acme_storage"
            | "/sessions"
            | "/sessions/:sessions"
            | "/proxy-cache"
            | "/proxy-cache/:cache_key"
            | "/proxy-cache/:plugin_id/caches/:cache_key"
    )
}

const CONTAINERS: [&str; 3] = ["elements", "keys", "values"];

fn encrypted(spec: &Value) -> bool {
    spec["encrypted"] == true
        || CONTAINERS
            .iter()
            .any(|key| spec.get(key).is_some_and(encrypted))
}

fn collect<'a>(
    schema: &'a Value,
    names: &mut HashSet<&'a str>,
    shorthands: &mut Vec<(&'a str, &'a Value, &'a Value)>,
) {
    for (name, spec) in fields(schema) {
        if encrypted(spec) {
            names.insert(name);
        }
        collect(spec, names, shorthands);
    }
    for child in CONTAINERS.iter().filter_map(|key| schema.get(key)) {
        collect(child, names, shorthands);
    }
    shorthands.extend(
        field_definitions(schema, "shorthand_fields").map(|(name, spec)| (name, spec, schema)),
    );
}

fn secret_path(mut schema: &Value, path: &Value, names: &HashSet<&str>) -> bool {
    for segment in path.as_array().into_iter().flatten() {
        let Some((name, spec)) = segment
            .as_str()
            .and_then(|name| field(schema, name).map(|spec| (name, spec)))
        else {
            return false;
        };
        if names.contains(name) {
            return true;
        }
        schema = spec;
    }
    false
}

fn secret_fields<'a>(schemas: impl IntoIterator<Item = &'a Value>) -> HashSet<&'a str> {
    let mut names = HashSet::from([
        "key",
        "secret",
        "password",
        "client_secret",
        "provision_key",
        "access_token",
        "refresh_token",
        "code",
        "private_key",
        "gcp_service_account_json",
    ]);
    let mut shorthands = Vec::new();
    for schema in schemas {
        collect(schema, &mut names, &mut shorthands);
    }
    for (name, spec, schema) in shorthands {
        if encrypted(spec)
            || spec["deprecation"]["replaced_with"]
                .as_array()
                .into_iter()
                .flatten()
                .any(|replacement| secret_path(schema, &replacement["path"], &names))
        {
            names.insert(name);
        }
    }
    names
}

static SECRET_FIELDS: LazyLock<HashSet<&str>> = LazyLock::new(|| {
    secret_fields(
        schema::SCHEMAS
            .values()
            .chain(schema::ALTERNATE_SCHEMAS.values()),
    )
});

fn mask(value: &mut Value) {
    if !value.is_null() {
        *value = MASK.into();
    }
}

fn mask_values(value: &mut Value) {
    match value {
        Value::Array(values) => values.iter_mut().for_each(mask),
        Value::Object(values) => values.values_mut().for_each(mask),
        _ => mask(value),
    }
}

fn plugin_config(value: &mut Value) {
    let transform_fields: &[&str] = match value["name"].as_str() {
        Some("request-transformer") => &["headers", "querystring", "body"],
        Some("response-transformer") => &["headers", "json"],
        Some("http-log" | "opentelemetry") => {
            if let Some(headers) = value.pointer_mut("/config/headers") {
                mask_values(headers);
            }
            return;
        }
        Some("pre-function" | "post-function") => {
            if let Some(config) = value.get_mut("config").and_then(Value::as_object_mut) {
                config.values_mut().for_each(mask_values);
            }
            return;
        }
        _ => return,
    };
    for operation in ["add", "append", "replace"] {
        for field in transform_fields {
            if let Some(entries) = value
                .get_mut("config")
                .and_then(|config| config.get_mut(operation))
                .and_then(|operation| operation.get_mut(*field))
                .and_then(Value::as_array_mut)
            {
                for entry in entries.iter_mut().filter(|entry| !entry.is_null()) {
                    *entry = entry
                        .as_str()
                        .and_then(|text| text.split_once(':'))
                        .filter(|(name, _)| !name.is_empty())
                        .map_or_else(|| MASK.into(), |(name, _)| format!("{name}:{MASK}").into());
                }
            }
        }
    }
    if let Some(uri) = value.pointer_mut("/config/replace/uri") {
        mask(uri);
    }
}

fn walk(value: &mut Value, names: &HashSet<&str>) {
    if value.is_object() {
        plugin_config(value);
        if let Some(headers) = value
            .pointer_mut("/healthchecks/active/headers")
            .and_then(Value::as_object_mut)
        {
            headers.values_mut().for_each(mask_values);
        }
    }
    match value {
        Value::Array(values) => values.iter_mut().for_each(|value| walk(value, names)),
        Value::Object(map) => {
            for (name, value) in map {
                if names.contains(name.as_str()) {
                    mask(value);
                } else {
                    walk(value, names);
                }
            }
        }
        _ => {}
    }
}

fn folder_config(value: &mut Value, spec: &Value) {
    if sensitive(spec) {
        mask(value);
        return;
    }
    match (spec["type"].as_str(), value) {
        (Some("record"), Value::Object(record)) => {
            for (name, value) in record {
                match field(spec, name) {
                    Some(child) => folder_config(value, child),
                    None => mask(value),
                }
            }
        }
        (Some("array" | "set"), Value::Array(values)) => {
            for value in values {
                folder_config(value, &spec["elements"]);
            }
        }
        (Some("map"), value) if sensitive(&spec["keys"]) => mask(value),
        (Some("map"), Value::Object(map)) => {
            for value in map.values_mut() {
                folder_config(value, &spec["values"]);
            }
        }
        (Some("record" | "map" | "array" | "set"), value) => mask(value),
        _ => {}
    }
}

fn folder_or_unknown_plugin(row: &mut Value, folder: &PluginSet) -> bool {
    let name = row["name"].as_str().unwrap_or_default();
    let schema = folder.schema(name);
    if schema.is_none()
        && schema::bundled_plugin_schema(name, kyorux_pdk::DefaultsProfile::Kyorux).is_some()
    {
        return false;
    }
    if let Some(config) = row.get_mut("config") {
        match schema.and_then(|schema| field(schema, "config")) {
            Some(spec) => folder_config(config, spec),
            None => mask(config),
        }
    }
    true
}

fn plugin_entity(row: &mut Value, folder: &PluginSet) {
    if folder_or_unknown_plugin(row, folder) {
        for (name, value) in row.as_object_mut().into_iter().flatten() {
            if SECRET_FIELDS.contains(name.as_str()) {
                mask(value);
            } else if name != "config" {
                walk(value, &SECRET_FIELDS);
            }
        }
    } else {
        walk(row, &SECRET_FIELDS);
    }
}

fn schema_secrets(spec: &mut Value, private: bool) {
    let private = private || sensitive(spec);
    for key in ["default", "eq"] {
        if let Some(mut value) = spec.as_object_mut().and_then(|spec| spec.remove(key)) {
            if private {
                mask(&mut value);
            } else {
                folder_config(&mut value, spec);
            }
            spec[key] = value;
        }
    }
    if let Some(mut choices) = spec.as_object_mut().and_then(|spec| spec.remove("one_of")) {
        if private {
            mask_values(&mut choices);
        } else if let Some(choices) = choices.as_array_mut() {
            for value in choices {
                folder_config(value, spec);
            }
        }
        spec["one_of"] = choices;
    }
    if private && let Some(value) = spec.get_mut("between") {
        mask_values(value);
    }
    for field in spec
        .get_mut("fields")
        .and_then(Value::as_array_mut)
        .into_iter()
        .flatten()
    {
        for child in field
            .as_object_mut()
            .into_iter()
            .flat_map(|field| field.values_mut())
        {
            schema_secrets(child, private);
        }
    }
    for key in CONTAINERS {
        if let Some(child) = spec.get_mut(key) {
            schema_secrets(child, private);
        }
    }
}

pub(super) fn rejected_entity(row: &mut Value, collection: &str, folder: &PluginSet) {
    if collection == "plugins" {
        folder_or_unknown_plugin(row, folder);
        return;
    }
    for (child, children) in row.as_object_mut().into_iter().flatten() {
        if matches!(
            child.as_str(),
            "services" | "routes" | "consumers" | "plugins"
        ) {
            for row in children.as_array_mut().into_iter().flatten() {
                rejected_entity(row, child, folder);
            }
        }
    }
}

pub(super) fn filter(
    response: &mut Response<Vec<u8>>,
    path: &str,
    method: &Method,
    folder: &PluginSet,
) {
    let route = audit::route(path);
    let json = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("json"));
    if json {
        response.headers_mut().remove(header::CONTENT_LENGTH);
        if response.body().is_empty() {
            return;
        }
        match serde_json::from_slice::<Value>(response.body()) {
            Ok(mut value) if value.is_object() || value.is_array() => {
                if response.status().is_success()
                    && matches!(route, "/schemas/plugins/:name" | "/plugins/schema/:name")
                    && path
                        .trim_end_matches('/')
                        .rsplit('/')
                        .next()
                        .is_some_and(|name| folder.contains(&entities::decode(name)))
                {
                    schema_secrets(&mut value, false);
                } else if response.status().is_success()
                    && (route.ends_with("/plugins") || route.ends_with("/plugins/:plugins"))
                {
                    if let Some(data) = value.get_mut("data").and_then(Value::as_array_mut) {
                        for row in data {
                            plugin_entity(row, folder);
                        }
                    } else {
                        plugin_entity(&mut value, folder);
                    }
                } else {
                    walk(&mut value, &SECRET_FIELDS);
                }
                *response.body_mut() = value.to_string().into_bytes();
            }
            _ => *response = message(response.status(), WITHHELD),
        }
    } else if route != "/metrics"
        && method != Method::HEAD
        && !matches!(
            response.status(),
            StatusCode::NO_CONTENT | StatusCode::NOT_MODIFIED
        )
    {
        *response = message(StatusCode::FORBIDDEN, WITHHELD);
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use serde_json::json;

    #[test]
    fn folder_masking_uses_schema_positions_and_masks_unknown_configs() {
        let spec = json!({"type":"record", "fields":[
            {"key":{"type":"string"}},
            {"nested":{"type":"array","elements":{"type":"record","fields":[
                {"key":{"type":"string","referenceable":true}}
            ]}}}
        ]});
        let mut config = json!({"key":"public", "nested":[{"key":"secret"}]});
        folder_config(&mut config, &spec);
        assert_eq!(config, json!({"key":"public", "nested":[{"key":MASK}]}));

        let mut row = json!({"name":"missing-folder-plugin","config":{"arbitrary":"secret"}});
        plugin_entity(&mut row, &PluginSet::default());
        assert_eq!(row["config"], MASK);
    }

    #[test]
    fn folder_schema_masks_sensitive_values_inside_choices() {
        let mut spec = json!({"type":"record", "fields":[
            {"key":{"type":"string"}},
            {"secret":{"type":"string","referenceable":true}}
        ], "one_of":[{"key":"public","secret":"private"}]});
        schema_secrets(&mut spec, false);
        assert_eq!(spec["one_of"], json!([{"key":"public","secret":MASK}]));
    }

    #[test]
    fn bundled_plugin_schemas_cover_credential_like_fields() {
        let allowlist = BTreeSet::from([
            "acl.config.always_use_authenticated_groups",
            "acme.config.account_key",
            "acme.config.account_key.key_id",
            "acme.config.account_key.key_set",
            "acme.config.rsa_key_size",
            "acme.config.storage_config.vault.auth_method",
            "acme.config.storage_config.vault.auth_path",
            "acme.config.storage_config.vault.auth_role",
            "ai-proxy.config.auth",
            "ai-proxy.config.model.options.max_tokens",
            "ai-request-transformer.config.llm.auth",
            "ai-request-transformer.config.llm.model.options.max_tokens",
            "ai-response-transformer.config.llm.auth",
            "ai-response-transformer.config.llm.model.options.max_tokens",
            "basic-auth.config.hide_credentials",
            "cors.config.credentials",
            "cors.config.private_network",
            "hmac-auth.config.hide_credentials",
            "jwt.config.key_claim_name",
            "jwt.config.secret_is_base64",
            "key-auth.config.hide_credentials",
            "key-auth.config.key_in_body",
            "key-auth.config.key_in_header",
            "key-auth.config.key_in_query",
            "key-auth.config.key_names",
            "kyorux-oidc.config.auth_methods",
            "kyorux-oidc.config.client_auth_method",
            "kyorux-oidc.config.forward_access_token",
            "kyorux-oidc.config.forward_id_token",
            "kyorux-oidc.config.hide_credentials",
            "kyorux-oidc.config.logout_id_token_hint",
            "kyorux-oidc.config.max_token_size",
            "kyorux-oidc.config.refresh_tokens",
            "kyorux-oidc.config.revoke_token_types",
            "kyorux-oidc.config.revoke_tokens_on_logout",
            "kyorux-oidc.config.token_types",
            "kyorux-oidc.config.unauth_redirect_methods",
            "ldap-auth.config.hide_credentials",
            "oauth2.config.auth_header_name",
            "oauth2.config.enable_authorization_code",
            "oauth2.config.enable_client_credentials",
            "oauth2.config.enable_password_grant",
            "oauth2.config.global_credentials",
            "oauth2.config.hide_credentials",
            "oauth2.config.refresh_token_ttl",
            "oauth2.config.reuse_refresh_token",
            "oauth2.config.token_expiration",
            "proxy-cache.config.respect_authorization",
            "proxy-cache.config.response_headers.X-Cache-Key",
            "zipkin.config.include_credential",
        ]);
        let bundled = super::super::node::PLUGINS.keys().map(String::as_str);
        let captured = schema::SCHEMAS
            .keys()
            .filter_map(|key| key.strip_prefix("plugins/"));
        assert_eq!(
            bundled.collect::<BTreeSet<_>>(),
            captured.collect::<BTreeSet<_>>()
        );

        fn inspect(
            schema: &Value,
            path: &str,
            names: &HashSet<&str>,
            unredacted: &mut BTreeSet<String>,
        ) {
            const CREDENTIAL_WORDS: &[&str] = &[
                "password",
                "secret",
                "token",
                "auth",
                "key",
                "credential",
                "private",
                "lua",
            ];
            for (name, spec) in fields(schema).chain(field_definitions(schema, "shorthand_fields"))
            {
                let path = format!("{path}.{name}");
                if encrypted(spec)
                    || CREDENTIAL_WORDS
                        .iter()
                        .any(|word| name.to_ascii_lowercase().contains(word))
                {
                    let mut sample = json!({ (name): "sample" });
                    walk(&mut sample, names);
                    if sample[name] != MASK {
                        unredacted.insert(path.clone());
                    }
                }
                inspect(spec, &path, names, unredacted);
            }
            for (container, suffix) in [("elements", "[]"), ("keys", "{key}"), ("values", "{}")] {
                if let Some(child) = schema.get(container) {
                    inspect(child, &format!("{path}{suffix}"), names, unredacted);
                }
            }
        }

        let mut unredacted = BTreeSet::new();
        for (key, schema) in schema::SCHEMAS
            .iter()
            .chain(schema::ALTERNATE_SCHEMAS.iter())
        {
            if let Some(plugin) = key.strip_prefix("plugins/") {
                inspect(schema, plugin, &secret_fields([schema]), &mut unredacted);
            }
        }
        let actual: BTreeSet<_> = unredacted.iter().map(String::as_str).collect();
        let missing: Vec<_> = actual.difference(&allowlist).collect();
        let stale: Vec<_> = allowlist.difference(&actual).collect();
        assert!(
            missing.is_empty() && stale.is_empty(),
            "unredacted fields: {missing:?}; unused allowlist entries: {stale:?}"
        );
    }

    #[test]
    fn masks_nested_schema_markers_and_legacy_fields() {
        let schema = json!({
            "fields": [
                {"nested": {
                    "type": "array",
                    "elements": {
                        "type": "record",
                        "fields": [{"credential": {"encrypted": true}}, {"hostname": {}}],
                        "shorthand_fields": [
                            {"old_value": {"deprecation": {"replaced_with": [{"path": ["credential"]}]}}},
                            {"old_host": {"deprecation": {"replaced_with": [{"path": ["hostname"]}]}}}
                        ]
                    }
                }},
                {"nested_values": {"values": {"elements": {"encrypted": true}}}}
            ]
        });
        let mut body = json!({
            "nested": [{"credential": null, "old_value": "sample", "old_host": "example.test"}],
            "nested_values": {"entry": ["sample"]}
        });
        walk(&mut body, &secret_fields([&schema]));
        assert_eq!(
            body,
            json!({
                "nested": [{"credential": null, "old_value": MASK, "old_host": "example.test"}],
                "nested_values": MASK
            })
        );
    }

    #[test]
    fn masks_configuration_values_in_nested_admin_responses() {
        let mut body = json!({"data": [
            {"name": "acme", "config": {"storage_config": {
                "consul": {"token": "sample", "host": "consul.test"},
                "vault": {"token": "sample", "auth_role": "acme"}}}},
            {"name": "kyorux-oidc", "config": {"extra_auth_params": {"example":"sample"}}},
            {"name": "rate-limiting", "config": {"redis_password": "sample"}},
            {"name": "request-transformer", "config": {
                "add": {"querystring": ["name:sample"], "body": ["value:sample"]},
                "replace": {"uri": "/sample"}, "remove": {"body": ["field"]}}},
            {"name": "response-transformer", "config": {
                "append": {"headers": ["X-Example:sample"], "json": ["value:sample", null]}}},
            {"name": "pre-function", "config": {"access": ["sample", "sample"], "body_filter": []}},
            {"name": "post-function", "config": {"log": ["sample"]}},
            {"name": "file-log", "config": {"custom_fields_by_lua": {"field": "sample"}}},
            {"healthchecks": {"active": {"headers": {"Authorization": ["sample", null]}, "http_path": "/status"}}}
        ]});
        walk(&mut body, &SECRET_FIELDS);
        assert!(!body.to_string().contains("sample"), "{body}");
        let rows = body["data"].as_array().unwrap();
        assert_eq!(
            rows[0]["config"]["storage_config"]["vault"]["auth_role"],
            "acme"
        );
        assert_eq!(
            rows[3]["config"],
            json!({
                "add": {"querystring": ["name:<redacted>"], "body": ["value:<redacted>"]},
                "replace": {"uri": MASK}, "remove": {"body": ["field"]}
            })
        );
        assert_eq!(
            rows[4]["config"]["append"]["json"],
            json!(["value:<redacted>", null])
        );
        assert_eq!(
            rows[5]["config"],
            json!({"access": [MASK, MASK], "body_filter": []})
        );
        assert_eq!(
            rows[8]["healthchecks"]["active"],
            json!({
                "headers": {"Authorization": [MASK, null]}, "http_path": "/status"
            })
        );
    }

    #[test]
    fn masks_schema_secrets_and_credential_headers_only() {
        let mut body = json!({"data": [
            {"key": "hidden", "password": null, "key_alt": "hidden", "client_secret": "hidden"},
            {"name":"http-log", "config": {"http_endpoint":"hidden", "headers": {"X-Key": "hidden"}}},
            {"name":"opentelemetry", "config": {"headers": {"X-Key": "hidden"}}},
            {"name":"request-transformer", "config": {
                "replace": {"headers": ["X-Key:hidden:more"]},
                "add": {"headers": ["hidden"]}, "append": {"headers": ["X-Key:hidden"]},
                "rename": {"headers": ["X-Old:X-New"]}}},
            {"name":"cors", "config": {"headers": ["X-Test"]}},
            {"name":"ai-proxy", "config": {"auth":{"header_value":"hidden","gcp_service_account_json":"hidden"}}}
        ]});
        walk(&mut body, &SECRET_FIELDS);
        assert!(!body.to_string().contains("hidden"));
        assert!(body["data"][0]["password"].is_null());
        assert_eq!(body["data"][1]["config"]["headers"]["X-Key"], MASK);
        assert_eq!(
            body["data"][3]["config"]["replace"]["headers"][0],
            "X-Key:<redacted>"
        );
        assert_eq!(
            body["data"][3]["config"]["rename"]["headers"][0],
            "X-Old:X-New"
        );
        assert_eq!(body["data"][4]["config"]["headers"][0], "X-Test");
    }

    #[test]
    fn withholds_unparseable_json_and_unknown_text() {
        for (mime, status) in [("application/json", 200), ("text/html", 403)] {
            let mut response = Response::builder()
                .header(header::CONTENT_TYPE, mime)
                .body(b"private".to_vec())
                .unwrap();
            filter(
                &mut response,
                "default_route",
                &Method::GET,
                &PluginSet::default(),
            );
            assert_eq!(response.status(), status);
            assert_eq!(
                serde_json::from_slice::<Value>(response.body()).unwrap()["message"],
                WITHHELD
            );
        }
    }
}
