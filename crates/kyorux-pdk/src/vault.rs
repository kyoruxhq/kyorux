//! Secret reference resolution subset of kong/pdk/vault.lua and kong/vaults/env at 8721e38d9.
//! Never propagate environment values, JSON parser errors or full references.
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use percent_encoding::percent_decode_str;
use serde_json::Value;

/// A loaded custom vault registry. Missing secrets are distinguished from invalid
/// references so consumers can preserve Kong's unresolved-reference behavior.
pub trait CustomVaults: Send + Sync {
    fn contains(&self, backend: &str) -> bool;
    fn names(&self) -> &BTreeSet<String>;
    fn get(&self, reference: &str) -> Result<String, VaultError>;
    fn cached(&self, reference: &str) -> Result<String, VaultError>;
    fn properties(&self) -> &BTreeSet<String>;
}

#[derive(Clone, Debug, thiserror::Error)]
pub enum VaultError {
    #[error("{0}")]
    Unavailable(String),
    #[error("{0}")]
    Invalid(String),
}

pub fn custom_reference<'a>(value: &'a str, settings: &crate::BuildSettings) -> Option<&'a str> {
    let reference = value.strip_prefix("{vault://")?.strip_suffix('}')?;
    let (backend, _) = reference.split_once('/')?;
    settings
        .custom_vaults
        .as_ref()?
        .contains(backend)
        .then_some(reference)
}

/// The error for an environment variable that this process does not have.
pub const MISSING: &str = "env vault variable missing or not UTF-8";

type Aliases = BTreeMap<String, Option<String>>;

thread_local! {
    static ENV_VAULTS: RefCell<Option<Arc<Aliases>>> = const { RefCell::new(None) };
}

/// Supply named env vaults during a synchronous plugin factory call.
pub fn with_env_vaults<T>(aliases: Arc<Aliases>, build: impl FnOnce() -> T) -> T {
    struct Restore(Option<Arc<Aliases>>);

    impl Drop for Restore {
        fn drop(&mut self) {
            ENV_VAULTS.replace(self.0.take());
        }
    }

    let _restore = Restore(ENV_VAULTS.replace(Some(aliases)));
    build()
}

pub(crate) fn resolve(value: String) -> Result<String, String> {
    resolve_with(value, &crate::BuildSettings::current())
}

pub(crate) fn resolve_with(
    value: String,
    settings: &crate::BuildSettings,
) -> Result<String, String> {
    let Some(reference) = value
        .strip_prefix("{vault://")
        .and_then(|s| s.strip_suffix('}'))
    else {
        return Ok(value);
    };
    if let Some(reference) = custom_reference(&value, settings) {
        return settings
            .custom_vaults
            .as_ref()
            .unwrap()
            .get(reference)
            .map_err(|e| e.to_string());
    }
    ENV_VAULTS.with_borrow(|aliases| {
        lookup(reference, settings, aliases.as_deref(), |name| {
            std::env::var(name).ok()
        })
    })
}

fn lookup(
    reference: &str,
    settings: &crate::BuildSettings,
    aliases: Option<&Aliases>,
    get: impl FnOnce(&str) -> Option<String>,
) -> Result<String, String> {
    let invalid = "invalid env vault reference";
    let (backend, path) = reference.split_once('/').ok_or("invalid vault reference")?;
    let default_prefix = if backend == "env" {
        settings
            .env_prefix
            .as_deref()
            .filter(|prefix| valid_prefix(prefix))
    } else if let Some(prefix) = aliases.and_then(|aliases| aliases.get(backend)) {
        prefix.as_deref()
    } else {
        if backend.is_empty()
            || !backend
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        {
            return Err("invalid vault backend".into());
        }
        return Err(format!("could not find vault ({backend})"));
    };
    if !settings.env_vault {
        return Err("vault 'env' is not enabled".into());
    }
    let (path, version) = match path.split_once('#') {
        Some((path, v)) => (path, v.parse::<u32>().map_err(|_| invalid)?),
        None => (path, 1),
    };
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    let mut prefix = None;
    for (field, value) in form_urlencoded::parse(query.as_bytes()) {
        if field != "prefix" || prefix.is_some() {
            return Err("unsupported env vault option (expected a single prefix)".into());
        }
        if !valid_prefix(&value) {
            return Err("invalid env vault prefix".into());
        }
        prefix = Some(value);
    }
    // The last segment selects one flat JSON field. A trailing slash
    // designates the entire resource, including any embedded slashes.
    let (resource, key) = match path.rsplit_once('/') {
        Some((resource, "")) => (resource, None),
        Some((resource, key)) => (resource, Some(key)),
        None => (path, None),
    };
    let resource = percent_decode_str(resource)
        .decode_utf8()
        .map_err(|_| invalid)?;
    if resource.is_empty() || resource.contains(['=', '\0']) {
        return Err(invalid.into());
    }
    let prefix = prefix.as_deref().or(default_prefix).unwrap_or_default();
    let mut name = format!("{prefix}{resource}").replace('-', "_");
    name.make_ascii_uppercase();
    if version == 2 {
        name.push_str("_PREVIOUS");
    }
    let value = get(&name).ok_or(MISSING)?;
    let Some(key) = key else { return Ok(value) };
    let key = percent_decode_str(key).decode_utf8().map_err(|_| invalid)?;
    let doc: Value = serde_json::from_str(&value).map_err(|_| "invalid env vault JSON")?;
    doc.get(key.as_ref())
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| "env vault JSON field missing or not a string".into())
}

fn valid_prefix(prefix: &str) -> bool {
    !prefix.is_empty()
        && !prefix.as_bytes()[0].is_ascii_digit()
        && prefix
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_each_build_and_selects_only_flat_strings() {
        let settings = crate::BuildSettings::default();
        for secret in ["first", "second"] {
            let result = lookup("env/my-var/a%2Fb?prefix=test-#2", &settings, None, |name| {
                assert_eq!(name, "TEST_MY_VAR_PREVIOUS");
                Some(serde_json::json!({"a/b":secret}).to_string())
            });
            assert_eq!(result.unwrap(), secret);
        }
        assert_eq!(
            lookup("env/empty", &settings, None, |_| Some(String::new())).unwrap(),
            ""
        );
        assert_eq!(
            resolve("literal {vault://env/x}".into()).unwrap(),
            "literal {vault://env/x}"
        );
        for value in [
            "secret",
            r#"{"key":42,"other":"secret"}"#,
            r#"{"key":{"nested":"secret"}}"#,
            r#"{"other":"secret"}"#,
        ] {
            let err = lookup("env/x/key", &settings, None, |_| Some(value.into())).unwrap_err();
            assert!(!err.contains("secret"));
        }
    }

    #[test]
    fn rejects_invalid_and_unsupported_references_before_lookup() {
        let settings = crate::BuildSettings::default();
        for reference in [
            "env/",
            "env/%00",
            "env/x#bad",
            "env/x?ttl=3",
            "env/x?prefix=1",
            "other/x",
        ] {
            assert!(lookup(reference, &settings, None, |_| panic!()).is_err());
        }
        assert!(lookup("env/missing", &settings, None, |_| None).is_err());
    }

    #[test]
    fn resolves_node_and_named_prefixes_with_reference_overrides() {
        let settings = crate::BuildSettings {
            env_prefix: Some("node-".into()),
            ..Default::default()
        };
        let aliases = BTreeMap::from([
            ("app-vault".into(), Some("old-".into())),
            ("global-vault".into(), None),
        ]);
        for (reference, expected) in [
            ("env/key", "NODE_KEY"),
            ("env/key?prefix=new_", "NEW_KEY"),
            ("app-vault/key#2", "OLD_KEY_PREVIOUS"),
            ("app-vault/key?prefix=new_", "NEW_KEY"),
            ("global-vault/key", "KEY"),
        ] {
            lookup(reference, &settings, Some(&aliases), |name| {
                assert_eq!(name, expected);
                Some(String::new())
            })
            .unwrap();
        }
    }
}
