use super::*;

const SCHEMA: &str = r#"
return { name = "fixture", fields = {{ config = { type = "record", fields = {
  { prefix = {type = "string", match = "^[%a_]+$", required = true, default = "DEFAULT_"} },
  { ttl = {type = "integer"} },
  { min_ttl = {type = "integer"} },
  { max_ttl = {type = "integer"} },
  { neg_ttl = {type = "integer"} },
  { resurrect_ttl = {type = "integer"} },
}} }}}
"#;

fn module(code: &str) -> Module {
    Module::compile(
        "fixture",
        code,
        SCHEMA,
        &LuaSettings::default(),
        &BTreeMap::new(),
    )
    .unwrap()
}

fn retrieve(module: &Module, reference: &str) -> Result<Retrieved, VaultError> {
    module.retrieve(reference, "init", &mut RotationBatch::default())
}

#[test]
fn installed_module_initializes_and_uses_node_config_query_and_version() {
    let root =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/fixtures/vaults");
    let path = format!("{}/?.lua;{}/?/init.lua", root.display(), root.display());
    let registry = load(
        BTreeSet::from(["mocksocket".into()]),
        path.clone(),
        LuaSettings::default(),
        BTreeMap::from([("vault_mocksocket_prefix".into(), "TEST_".into())]),
    )
    .unwrap()
    .unwrap();
    assert!(registry.properties().contains("vault_mocksocket_prefix"));
    assert_eq!(
        registry.get("mocksocket/session/key#2").unwrap(),
        "top-secret-value"
    );
    assert_eq!(
        registry.cached("mocksocket/session/key#2").unwrap(),
        "top-secret-value"
    );
    assert_eq!(
        registry
            .get("mocksocket/session/key?prefix=OTHER_#2")
            .unwrap_err()
            .to_string(),
        "could not get value from external vault (no value found (missing secret))"
    );
    let settings = kyorux_pdk::BuildSettings {
        custom_vaults: Some(registry),
        ..Default::default()
    };
    assert_eq!(
        settings
            .resolve_reference("{vault://other/key}".into())
            .unwrap_err(),
        "could not find vault (other)"
    );
    let error = load(
        BTreeSet::from(["missing-vault-fixture".into()]),
        path,
        LuaSettings::default(),
        BTreeMap::new(),
    )
    .err()
    .unwrap();
    assert!(error.contains("missing-vault-fixture vault is enabled but not installed"));
}

#[test]
fn reference_parsing_schema_and_provider_errors() {
    let module = module(
        r#"
        local initialized
        return { init = function() initialized = true end,
          get = function(conf, resource, version)
            assert(initialized and ngx.get_phase() == "init")
            if resource == "wrong" then return 42 end
            if resource == "missing" then return nil, "missing value" end
            if resource == "bad-json" then return "not JSON" end
            return '{"a/b":"' .. (conf.prefix or "NONE") .. resource .. tostring(version) .. '","num":123}', nil, 7
          end }
    "#,
    );
    let result = retrieve(
        &module,
        "fixture/nested/resource/a%2Fb?prefix=APP_&max_ttl=3#2",
    )
    .unwrap();
    assert_eq!(result.value.unwrap(), "APP_nested/resource2");
    assert_eq!(result.ttl, 3.0);
    let result = retrieve(&module, "fixture/resource/a%2Fb?min_ttl=20").unwrap();
    assert_eq!(result.value.unwrap(), "DEFAULT_resourcenil");
    assert_eq!(result.ttl, 20.0);
    let result = retrieve(&module, "fixture/resource/a%2Fb?prefix=123").unwrap();
    assert_eq!(result.value.unwrap(), "NONEresourcenil");
    for (reference, expected) in [
        (
            "fixture/missing",
            "could not get value from external vault (no value found (missing value))",
        ),
        (
            "fixture/wrong",
            "could not get value from external vault (value returned from vault has invalid type (number), string expected)",
        ),
        (
            "fixture/resource/num",
            "could not get value from external vault (could not get subfield value: unexpected number value in JSON secret for subfield num)",
        ),
        (
            "fixture/resource/absent",
            "could not get value from external vault (could not get subfield value: subfield absent not found in JSON secret)",
        ),
    ] {
        assert_eq!(
            retrieve(&module, reference)
                .unwrap()
                .value
                .unwrap_err()
                .to_string(),
            expected
        );
    }
    assert!(retrieve(&module, "fixture/resource#invalid").is_err());
    assert!(retrieve(&module, "fixture/").is_err());
    assert!(
        retrieve(&module, "fixture/bad-json/key")
            .unwrap()
            .value
            .is_err()
    );
}

#[test]
fn rotation_refreshes_subfields_together_and_resurrects_on_failure() {
    let module = module(
        r#"
        local count = 0
        return {get = function(conf, resource)
          count = count + 1
          if ngx.get_phase() == "timer" and count == 4 then return nil, "offline" end
          local value = tostring(count)
          return '{"first":"' .. value .. '","second":"' .. value .. '"}', nil, 1
        end }
    "#,
    );
    let modules = BTreeMap::from([("fixture".into(), module)]);
    let cache = Mutex::new(Cache::new());
    let interval = Duration::from_secs(1);
    for (key, value) in [("first", "1"), ("second", "2")] {
        let reference = format!("fixture/resource/{key}");
        let entry = fetch(
            &modules,
            &reference,
            interval,
            "init",
            &mut RotationBatch::default(),
        );
        assert_eq!(cache.lock().unwrap().put(reference, entry).unwrap(), value);
    }
    let expire = || {
        for (_, entry) in cache.lock().unwrap().entries.iter_mut() {
            entry.refresh = Instant::now();
        }
    };
    expire();
    rotate(&modules, &cache, interval);
    for reference in ["fixture/resource/first", "fixture/resource/second"] {
        assert_eq!(cache.lock().unwrap().get(reference).unwrap().unwrap(), "3");
    }
    expire();
    rotate(&modules, &cache, interval);
    for reference in ["fixture/resource/first", "fixture/resource/second"] {
        assert_eq!(cache.lock().unwrap().get(reference).unwrap().unwrap(), "3");
    }
    expire();
    rotate(&modules, &cache, interval);
    for reference in ["fixture/resource/first", "fixture/resource/second"] {
        assert_eq!(cache.lock().unwrap().get(reference).unwrap().unwrap(), "5");
    }
}

#[test]
fn negative_cache_recovers_at_rotation() {
    let module = module(
        r#"
        return {get = function()
            if ngx.get_phase() == "init" then return nil end
            return "available", nil, 5
        end }
    "#,
    );
    let modules = BTreeMap::from([("fixture".into(), module)]);
    let cache = Mutex::new(Cache::new());
    let interval = Duration::from_secs(1);
    let reference = "fixture/key?neg_ttl=10";
    let mut entry = fetch(
        &modules,
        reference,
        interval,
        "init",
        &mut RotationBatch::default(),
    );
    assert!(entry.expire > Instant::now() + Duration::from_secs(9));
    entry.refresh = Instant::now();
    assert!(cache.lock().unwrap().put(reference.into(), entry).is_err());
    assert!(cache.lock().unwrap().get(reference).unwrap().is_err());
    rotate(&modules, &cache, interval);
    assert_eq!(
        cache.lock().unwrap().get(reference).unwrap().unwrap(),
        "available"
    );
}

#[test]
fn vault_init_and_get_share_serverless_sandbox_and_limits() {
    let error = Module::compile(
        "fixture",
        "require 'ffi'",
        SCHEMA,
        &LuaSettings::default(),
        &BTreeMap::new(),
    )
    .err()
    .unwrap();
    assert!(error.contains("require 'ffi' not allowed within sandbox"));
    let error = Module::compile(
        "fixture",
        "while true do end",
        SCHEMA,
        &LuaSettings::default(),
        &BTreeMap::new(),
    )
    .err()
    .unwrap();
    assert!(error.contains("Lua instruction or time limit exceeded"));
    let module = module(
        r#"
        return { get = function(_, resource)
          assert(io == nil and debug == nil and os.execute == nil)
          if resource == "loop" then pcall(function() while true do end end) end
          if resource == "large" then return string.rep("a", 10 * 1024 * 1024) end
          return "ok"
        end }
    "#,
    );
    assert!(
        retrieve(&module, "fixture/loop")
            .err()
            .unwrap()
            .to_string()
            .contains("limit exceeded")
    );
    assert!(retrieve(&module, "fixture/large").is_err());
    assert_eq!(
        retrieve(&module, "fixture/key").unwrap().value.unwrap(),
        "ok"
    );
}
