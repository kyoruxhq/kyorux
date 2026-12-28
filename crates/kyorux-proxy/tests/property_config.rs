use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock};

use kyorux_config::{Config, RouterFlavor};
use kyorux_pdk::{DefaultsProfile, SharedDicts};
use kyorux_proxy::Revision;
use proptest::prelude::*;
use proptest::test_runner::TestCaseResult;
use serde_json::{Value, json};

const FLAVORS: [RouterFlavor; 3] = [
    RouterFlavor::Traditional,
    RouterFlavor::TraditionalCompatible,
    RouterFlavor::Expressions,
];
const VERSIONS: [&str; 3] = ["1.1", "2.1", "3.0"];

fn values() -> impl Strategy<Value = Value> {
    prop_oneof![
        Just(Value::Null),
        any::<bool>().prop_map(Value::from),
        any::<i64>().prop_map(Value::from),
        ".{0,32}".prop_map(Value::from),
    ]
    .prop_recursive(3, 32, 4, |inner| {
        prop_oneof![
            prop::collection::vec(inner.clone(), 0..4).prop_map(Value::Array),
            prop::collection::btree_map("[a-z_]{1,12}", inner, 0..4)
                .prop_map(|fields| Value::Object(fields.into_iter().collect())),
        ]
    })
}

fn check(snapshot: Result<Config, kyorux_config::ConfigErrors>) -> TestCaseResult {
    match snapshot {
        Ok(config) => {
            for defaults in [DefaultsProfile::Kong, DefaultsProfile::Kyorux] {
                if let Err(errors) = Revision::build(&config, defaults, Arc::default()) {
                    prop_assert!(!errors.is_empty());
                    prop_assert!(errors.iter().all(|error| !error.is_empty()));
                }
            }
        }
        Err(errors) => {
            prop_assert!(!errors.errors().is_empty());
            for error in errors.errors() {
                prop_assert!(!error.path.is_empty() && !error.message.is_empty());
            }
        }
    }
    Ok(())
}

fn check_encodings(doc: &Value, flavor: RouterFlavor) -> TestCaseResult {
    check(Config::parse_with_flavor(&doc.to_string(), flavor))?;
    check(Config::parse_with_flavor(
        &serde_norway::to_string(doc).unwrap(),
        flavor,
    ))
}

fn case_files(dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(case_files(&path));
        } else if path
            .extension()
            .is_some_and(|ext| ext == "yaml" || ext == "yml")
        {
            files.push(path);
        }
    }
    files.sort_unstable();
    files
}

fn fixture_values(value: &mut Value, proto_dir: &str) {
    match value {
        Value::String(text)
            if text.ends_with("_PORT}")
                && text.starts_with("${")
                && text.matches("${").count() == 1 =>
        {
            // Standalone harness port placeholders become numbers.
            *value = json!(8000);
        }
        Value::String(text) => {
            *text = text
                .replace("${ECHO_HOST}", "echo.test")
                .replace("${ECHO_HOST_APP}", "echo")
                .replace("${ECHO_HOST_DOMAIN}", "test")
                .replace("${ECHO_PORT}", "8000")
                .replace("${PROTO_DIR}", proto_dir)
                .replace("${STREAM_PORT}", "8001")
                .replace("${STREAM_BACKEND_1_PORT}", "8002")
                .replace("${STREAM_BACKEND_2_PORT}", "8003");
        }
        Value::Object(fields) => fields
            .values_mut()
            .for_each(|v| fixture_values(v, proto_dir)),
        Value::Array(items) => items.iter_mut().for_each(|v| fixture_values(v, proto_dir)),
        _ => {}
    }
}

static CASES: LazyLock<Vec<(PathBuf, RouterFlavor, Value)>> = LazyLock::new(|| {
    let compat = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat");
    let proto_dir = compat.join("fixtures/grpc").canonicalize().unwrap();
    case_files(&compat.join("cases"))
        .into_iter()
        .map(|path| {
            let mut case: Value = serde_norway::from_slice(&fs::read(&path).unwrap())
                .unwrap_or_else(|error| panic!("{}: {error}", path.display()));
            let flavor = FLAVORS
                .iter()
                .copied()
                .find(|f| case["router_flavor"] == f.as_str())
                .unwrap_or_default();
            let mut config = case["config"].take();
            fixture_values(&mut config, proto_dir.to_str().unwrap());
            (
                path.strip_prefix(&compat).unwrap().to_owned(),
                flavor,
                config,
            )
        })
        .collect()
});

fn mutate(target: &mut Value, path: &[usize], replacement: Value) {
    if let Some((&index, rest)) = path.split_first() {
        let child = match target {
            Value::Object(fields) if !fields.is_empty() => {
                let index = index % fields.len();
                fields.values_mut().nth(index)
            }
            Value::Array(items) if !items.is_empty() => {
                let index = index % items.len();
                items.get_mut(index)
            }
            _ => None,
        };
        if let Some(child) = child {
            mutate(child, rest, replacement);
            return;
        }
    }
    *target = replacement;
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(96))]

    #[test]
    fn prop_declarative_text(input in ".{0,512}", yaml_lines in prop::collection::vec(
        "[a-z_]{1,12}: [ &*!>\\[\\]{}0-9a-z]{0,40}", 0..8
    )) {
        let yaml = yaml_lines.join("\n");
        for flavor in FLAVORS {
            check(Config::parse_with_flavor(&input, flavor))?;
            check(Config::parse_with_flavor(&yaml, flavor))?;
            check(Config::parse_with_flavor(&format!("{{{input}}}"), flavor))?;
        }
    }

    #[test]
    fn prop_declarative_versions(
        segment in "[a-z]{1,12}",
        field in prop::sample::select(vec!["services", "routes", "consumers", "plugins", "_transform"]),
        value in values(),
        flavor in prop::sample::select(FLAVORS.to_vec()),
    ) {
        for version in VERSIONS {
            let mut config = json!({
                "_format_version": version,
                "services": [{
                    "name": "local",
                    "url": "http://127.0.0.1:8000",
                    "routes": [{"paths": [format!("/{segment}")]}],
                }],
            });
            for input in [config.to_string(), serde_norway::to_string(&config).unwrap()] {
                let snapshot = Config::parse_with_flavor(&input, flavor)
                    .map_err(|error| TestCaseError::fail(error.to_string()))?;
                prop_assert_eq!(snapshot.routes().len(), 1);
                let revision = Revision::build(&snapshot, DefaultsProfile::Kyorux,
                    Arc::new(SharedDicts::new()));
                prop_assert!(revision.is_ok(), "{:?}", revision.err());
            }
            config[field] = value.clone();
            check_encodings(&config, flavor)?;
        }
    }

    #[test]
    fn prop_declarative_corpus_mutations(
        case in 0..CASES.len(),
        path in prop::collection::vec(any::<usize>(), 1..8),
        replacement in values(),
    ) {
        let (file, flavor, original) = &CASES[case];
        let mut document = original.clone();
        mutate(&mut document, &path, replacement);
        check_encodings(&document, *flavor)
            .map_err(|error| TestCaseError::fail(format!("{}: {error}", file.display())))?;
    }
}
