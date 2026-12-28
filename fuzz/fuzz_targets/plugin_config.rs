#![no_main]
//! Plugin config schema validation and instance construction.

use arbitrary::Arbitrary;
use kyorux_pdk::{DefaultsProfile, PluginScope};
use libfuzzer_sys::fuzz_target;
use std::sync::LazyLock;

const PLUGINS: [&str; 4] = ["request-transformer", "rate-limiting", "cors", "openid-connect"];

#[derive(Arbitrary, Debug)]
struct Input<'a> {
    plugin: u8,
    kong_defaults: bool,
    scoped: bool,
    config: &'a str,
}

static REGISTRY: LazyLock<[Vec<std::sync::Arc<dyn kyorux_pdk::PluginFactory>>; 2]> =
    LazyLock::new(|| {
        [
            kyorux_plugins::registry(DefaultsProfile::Kyorux),
            kyorux_plugins::registry(DefaultsProfile::Kong),
        ]
    });

fuzz_target!(|input: Input| {
    let Ok(config) = serde_json::from_str::<serde_json::Value>(input.config) else {
        return;
    };
    let name = PLUGINS[input.plugin as usize % PLUGINS.len()];
    let registry = &REGISTRY[usize::from(input.kong_defaults)];
    let Some(factory) = registry.iter().find(|factory| factory.name() == name) else {
        return;
    };
    let scope = if input.scoped {
        PluginScope {
            route_id: Some("00000000-0000-0000-0000-000000000001".into()),
            ..PluginScope::default()
        }
    } else {
        PluginScope::default()
    };
    let _ = factory.build(&config, scope.clone());
    let _ = factory.build_for_revision(&config, scope, "plugin-id", &["http", "https"]);
});
