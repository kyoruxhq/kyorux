use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use kyorux_config::{Config, Protocol, RouterFlavor};
use kyorux_pdk::{DefaultsProfile, SharedDicts};
use kyorux_proxy::Revision;
use regex::Regex;
use serde_norway::Value;

use crate::harvest::Document;

pub fn infer_flavor(root: &Value) -> RouterFlavor {
    let routes: Vec<_> = entries(root, "routes")
        .chain(entries(root, "services").flat_map(|service| entries(service, "routes")))
        .collect();
    if routes.iter().any(|route| {
        ["expression", "priority"]
            .iter()
            .any(|key| route.get(key).is_some())
    }) {
        RouterFlavor::Expressions
    } else if routes
        .iter()
        .any(|route| route.get("path_handling").and_then(Value::as_str) == Some("v1"))
    {
        RouterFlavor::Traditional
    } else {
        RouterFlavor::TraditionalCompatible
    }
}

fn entries<'a>(node: &'a Value, key: &str) -> impl Iterator<Item = &'a Value> {
    node.get(key)
        .and_then(Value::as_sequence)
        .into_iter()
        .flatten()
}

#[derive(Default)]
pub struct Validation {
    pub diagnostics: Vec<String>,
    pub sidecar: BTreeSet<String>,
    pub blockers: BTreeSet<(&'static str, String)>,
}

pub fn check(document: &Document, root: &Value, flavor: RouterFlavor) -> Validation {
    let parsed = match &document.file {
        Some(file) => Config::from_file_with_flavor(file, flavor),
        None => Config::parse_with_flavor(&document.contents, flavor),
    };
    let config = match parsed {
        Ok(config) => config,
        Err(errors) => {
            let mut result = Validation::default();
            for error in errors.errors() {
                result
                    .diagnostics
                    .push(format!("{}: {}", error.path, error.message));
                if error.path.ends_with(".protocols")
                    && at_path(root, &error.path)
                        .and_then(Value::as_sequence)
                        .is_some_and(|entries| !entries.is_empty())
                    && error.message == "length must be at least 1"
                {
                    // The individual protocol diagnostics carry the values.
                    continue;
                }
                result
                    .blockers
                    .insert(blocker(root, &error.path, &error.message));
            }
            return result;
        }
    };

    let dicts = Arc::new(SharedDicts::new());
    let defaults = DefaultsProfile::Kyorux;
    let mut settings = kyorux_proxy::RevisionSettings::default();
    // These source specs explicitly install mocksocket and select it through
    // kong.conf. The compatibility fixture provides the same secret and
    // absence behavior without the reference test's external HTTP server.
    if document
        .source
        .starts_with("spec/02-integration/02-cmd/02-start_stop_spec.lua:")
        && document.contents.contains("{vault://mocksocket/")
    {
        let root =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/fixtures/vaults");
        let path = format!("{}/?.lua;{}/?/init.lua", root.display(), root.display());
        match kyorux_proxy::load_vaults(
            BTreeSet::from(["mocksocket".into()]),
            path,
            Default::default(),
            Default::default(),
        ) {
            Ok(vaults) => settings.pdk.custom_vaults = vaults,
            Err(error) => {
                return Validation {
                    diagnostics: vec![error],
                    ..Default::default()
                };
            }
        }
    }
    let Err(diagnostics) =
        Revision::build_configured(&config, defaults, dicts.clone(), false, &settings)
    else {
        return Validation::default();
    };
    let mut result = Validation {
        diagnostics,
        ..Validation::default()
    };
    let mut required = BTreeSet::new();
    let mut only_delegation_errors = true;
    for diagnostic in &result.diagnostics {
        let (path, message) = diagnostic.split_once(": ").unwrap_or((diagnostic, ""));
        let plugin = path
            .strip_prefix("plugins[")
            .and_then(|path| path.split_once("] ("))
            .and_then(|(index, _)| index.parse::<usize>().ok())
            .and_then(|index| config.plugins().get(index));
        if let Some(plugin) = plugin {
            if message == "plugin not supported by the Rust engine yet"
                || message.ends_with(" requires --lua-sidecar")
            {
                result.blockers.insert(("Plugin", plugin.name.clone()));
                if plugin.enabled
                    && plugin.protocols.iter().any(|protocol| {
                        matches!(
                            protocol,
                            Protocol::Http | Protocol::Https | Protocol::Grpc | Protocol::Grpcs
                        )
                    })
                {
                    required.insert(plugin.name.clone());
                    continue;
                }
            } else if let Some((field, reason)) = message.split_once(": ") {
                result.blockers.insert(
                    vault_blocker(reason)
                        .unwrap_or_else(|| ("Field", format!("plugins.{}.{field}", plugin.name))),
                );
            } else {
                result.blockers.insert(("Plugin", plugin.name.clone()));
            }
        } else {
            result.blockers.insert(blocker(root, path, message));
        }
        only_delegation_errors = false;
    }
    // A second library build checks whether delegation actually clears every
    // error, including validation of disabled native schemas in that mode.
    if only_delegation_errors
        && !required.is_empty()
        && Revision::build_configured(&config, defaults, dicts, true, &settings).is_ok()
    {
        result.sidecar = required;
    }
    result
}

static INDEX: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[\d+\]").unwrap());

fn vault_blocker(message: &str) -> Option<(&'static str, String)> {
    let backend = message
        .strip_prefix("unsupported vault backend '")
        .and_then(|name| name.strip_suffix('\''))
        .or_else(|| {
            message
                .strip_prefix("could not find vault (")
                .and_then(|name| name.strip_suffix(')'))
        })?;
    Some(("Vault backend", backend.to_owned()))
}

fn at_path<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    path.trim_start_matches('$')
        .split(['.', '[', ']'])
        .filter(|part| !part.is_empty())
        .try_fold(root, |value, part| {
            if let Ok(index) = part.parse::<usize>() {
                value.get(index)
            } else {
                value.get(part)
            }
        })
}

fn blocker(root: &Value, path: &str, message: &str) -> (&'static str, String) {
    if let Some(blocker) = vault_blocker(message) {
        return blocker;
    }
    let normalized = INDEX.replace_all(path, "[]");
    let field = normalized.rsplit('.').next().unwrap_or(&normalized);
    if matches!(field, "protocol" | "protocols[]" | "protocols") {
        let protocol = at_path(root, path).and_then(Value::as_str).or_else(|| {
            message
                .strip_prefix("protocol ")
                .and_then(|message| message.strip_suffix(" is not supported"))
        });
        if let Some(protocol) = protocol {
            return ("Protocol", protocol.to_owned());
        }
    }
    if field == "url"
        && message == "unsupported service URL protocol"
        && let Some((scheme, _)) = at_path(root, path)
            .and_then(Value::as_str)
            .and_then(|url| url.split_once("://"))
    {
        return ("Protocol", scheme.to_owned());
    }
    if message == "unknown or unsupported field"
        && (field.ends_with("_credentials")
            || at_path(root, path).is_some_and(|value| {
                value
                    .as_sequence()
                    .is_some_and(|items| items.iter().all(Value::is_mapping))
            })
            || (!path.starts_with('_') && !path.contains(['.', '['])))
    {
        return ("Entity", field.to_owned());
    }
    if path.starts_with("route ") {
        return ("Field", "routes matcher".into());
    }
    // Fold equivalent fields in flat and nested entity layouts.
    let field_path = normalized
        .match_indices('.')
        .map(|(index, _)| &normalized[index + 1..])
        .rfind(|tail| {
            matches!(
                tail.split('.').next().unwrap_or(tail),
                "routes[]"
                    | "plugins[]"
                    | "targets[]"
                    | "snis[]"
                    | "keyauth_credentials[]"
                    | "basicauth_credentials[]"
                    | "hmacauth_credentials[]"
                    | "jwt_secrets[]"
                    | "acls[]"
            )
        })
        .unwrap_or(&normalized);
    ("Field", field_path.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validate(contents: &str) -> Validation {
        let document = Document {
            source: "test".into(),
            contents: contents.into(),
            file: None,
            group: "test",
        };
        let root = document.yaml();
        check(&document, &root, infer_flavor(&root))
    }

    #[test]
    fn classifies_native_sidecar_and_other_errors() {
        let native = validate(
            "_format_version: '3.0'\nplugins: [{name: ip-restriction, config: {allow: [127.0.0.1]}}]",
        );
        assert!(native.diagnostics.is_empty());

        let delegated = validate(
            "_format_version: '3.0'\nplugins: [{name: ai-proxy, config: {route_type: llm/v1/chat, model: {provider: openai}}}, {name: request-validator}]",
        );
        assert_eq!(
            delegated.sidecar,
            BTreeSet::from(["request-validator".into()])
        );

        let rejected = validate(
            "_format_version: '3.0'\nplugins: [{name: ai-proxy}, {name: ip-restriction, config: {unknown: true}}]",
        );
        assert!(rejected.sidecar.is_empty());
        assert!(
            rejected
                .diagnostics
                .iter()
                .any(|error| error.contains("config.unknown"))
        );
        assert!(
            rejected
                .diagnostics
                .iter()
                .any(|error| error.contains("ai-proxy"))
        );

        let inactive =
            validate("_format_version: '3.0'\nplugins: [{name: ai-proxy, protocols: []}]");
        assert!(inactive.sidecar.is_empty());
        assert!(!inactive.diagnostics.is_empty());
    }

    #[test]
    fn validates_with_the_inferred_router_flavor() {
        for route in [
            "{paths: [/foo], path_handling: v1}",
            r#"{expression: 'http.path == "/foo"', priority: 5}"#,
        ] {
            let result = validate(&format!("_format_version: '3.0'\nroutes: [{route}]"));
            assert!(result.diagnostics.is_empty(), "{:?}", result.diagnostics);
        }
    }

    #[test]
    fn ranks_unsupported_vault_backends_in_references_and_entities() {
        for yaml in [
            "vaults: [{name: custom, prefix: application}]",
            "plugins: [{name: session, config: {secret: '{vault://custom/cookie-key}'}}]",
        ] {
            let result = validate(&format!("_format_version: '3.0'\n{yaml}"));
            assert_eq!(
                result.blockers,
                BTreeSet::from([("Vault backend", "custom".into())])
            );
            assert!(result.sidecar.is_empty());
            assert!(!result.diagnostics.is_empty());
        }
    }

    #[test]
    fn ranks_entities_fields_and_protocol_values() {
        let invalid = validate(
            r#"
_format_version: '3.0'
consumer_groups: []
services:
  - url: unknown-service://localhost:9000
    routes:
      - expression: 'http.path == "/"'
        protocols: [unknown-route]
"#,
        );
        for (kind, item) in [
            ("Entity", "consumer_groups"),
            ("Field", "services[].host"),
            ("Protocol", "unknown-service"),
            ("Protocol", "unknown-route"),
        ] {
            assert!(
                invalid.blockers.contains(&(kind, item.into())),
                "{:?}",
                invalid.blockers
            );
        }
    }
}
