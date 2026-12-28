//! The indexed migrations in Kyorux 1.0, in subsystem and execution order.

use super::{Action, Migration, Step, Subsystem};

macro_rules! up_sql {
    ($path:literal) => {
        include_str!(concat!("sql/", $path, ".up.sql"))
    };
}

macro_rules! teardown_sql {
    ($path:literal) => {
        include_str!(concat!("sql/", $path, ".teardown.sql"))
    };
}

macro_rules! migration {
    ($name:literal, $up:expr, $up_action:expr) => {
        Migration {
            name: $name,
            up: Step {
                sql: $up,
                action: $up_action,
            },
            teardown: None,
        }
    };
    ($name:literal, $up:expr, $up_action:expr, $teardown:expr, $action:expr) => {
        Migration {
            teardown: Some(Step {
                sql: $teardown,
                action: $action,
            }),
            ..migration!($name, $up, $up_action)
        }
    };
}

pub(super) const SUBSYSTEMS: &[Subsystem] = &[
    Subsystem {
        name: "core",
        namespace: "kong.db.migrations.core",
        migrations: &[
            migration!("000_base", up_sql!("core/000_base"), None),
            migration!("003_100_to_110", up_sql!("core/003_100_to_110"), None),
            migration!("004_110_to_120", up_sql!("core/004_110_to_120"), None),
            migration!(
                "005_120_to_130",
                up_sql!("core/005_120_to_130"),
                None,
                "",
                Some(Action::UpstreamAlgorithm)
            ),
            migration!("006_130_to_140", up_sql!("core/006_130_to_140"), None),
            migration!("007_140_to_150", up_sql!("core/007_140_to_150"), None),
            migration!(
                "008_150_to_200",
                up_sql!("core/008_150_to_200"),
                None,
                teardown_sql!("core/008_150_to_200"),
                None
            ),
            migration!(
                "009_200_to_210",
                up_sql!("core/009_200_to_210"),
                None,
                teardown_sql!("core/009_200_to_210"),
                Some(Action::CertificateDigests)
            ),
            migration!("010_210_to_211", up_sql!("core/010_210_to_211"), None),
            migration!("011_212_to_213", up_sql!("core/011_212_to_213"), None),
            migration!(
                "012_213_to_220",
                up_sql!("core/012_213_to_220"),
                None,
                teardown_sql!("core/012_213_to_220"),
                None
            ),
            migration!("013_220_to_230", up_sql!("core/013_220_to_230"), None),
            migration!("014_230_to_270", up_sql!("core/014_230_to_270"), None),
            migration!("015_270_to_280", up_sql!("core/015_270_to_280"), None),
            migration!(
                "016_280_to_300",
                up_sql!("core/016_280_to_300"),
                Some(Action::RoutePaths),
                teardown_sql!("core/016_280_to_300"),
                None
            ),
            migration!("017_300_to_310", up_sql!("core/017_300_to_310"), None),
            migration!("018_310_to_320", up_sql!("core/018_310_to_320"), None),
            migration!("019_320_to_330", up_sql!("core/019_320_to_330"), None),
            migration!("020_330_to_340", up_sql!("core/020_330_to_340"), None),
            migration!("021_340_to_350", up_sql!("core/021_340_to_350"), None),
            migration!("022_350_to_360", up_sql!("core/022_350_to_360"), None),
            migration!("023_360_to_370", up_sql!("core/023_360_to_370"), None),
            migration!("024_380_to_390", up_sql!("core/024_380_to_390"), None),
        ],
    },
    Subsystem {
        name: "acl",
        namespace: "kong.plugins.acl.migrations",
        migrations: &[
            migration!("000_base_acl", up_sql!("acl/000_base_acl"), None),
            migration!("002_130_to_140", up_sql!("acl/002_130_to_140"), None),
            migration!(
                "003_200_to_210",
                up_sql!("acl/003_200_to_210"),
                None,
                teardown_sql!("acl/003_200_to_210"),
                Some(Action::AllowDeny)
            ),
            migration!(
                "004_212_to_213",
                "",
                None,
                teardown_sql!("acl/004_212_to_213"),
                None
            ),
        ],
    },
    Subsystem {
        name: "acme",
        namespace: "kong.plugins.acme.migrations",
        migrations: &[
            migration!("000_base_acme", up_sql!("acme/000_base_acme"), None),
            migration!("001_280_to_300", up_sql!("acme/001_280_to_300"), None),
            migration!("002_320_to_330", up_sql!("acme/002_320_to_330"), None),
            migration!(
                "003_350_to_360",
                up_sql!("acme/003_350_to_360"),
                None,
                teardown_sql!("acme/003_350_to_360"),
                None
            ),
        ],
    },
    Subsystem {
        name: "ai-proxy",
        namespace: "kong.plugins.ai-proxy.migrations",
        migrations: &[migration!(
            "001_360_to_370",
            "",
            None,
            "",
            Some(Action::AiStatistics)
        )],
    },
    Subsystem {
        name: "basic-auth",
        namespace: "kong.plugins.basic-auth.migrations",
        migrations: &[
            migration!(
                "000_base_basic_auth",
                up_sql!("basic-auth/000_base_basic_auth"),
                None
            ),
            migration!("002_130_to_140", up_sql!("basic-auth/002_130_to_140"), None),
            migration!(
                "003_200_to_210",
                up_sql!("basic-auth/003_200_to_210"),
                None,
                teardown_sql!("basic-auth/003_200_to_210"),
                None
            ),
        ],
    },
    Subsystem {
        name: "bot-detection",
        namespace: "kong.plugins.bot-detection.migrations",
        migrations: &[migration!(
            "001_200_to_210",
            "",
            None,
            "",
            Some(Action::AllowDeny)
        )],
    },
    Subsystem {
        name: "hmac-auth",
        namespace: "kong.plugins.hmac-auth.migrations",
        migrations: &[
            migration!(
                "000_base_hmac_auth",
                up_sql!("hmac-auth/000_base_hmac_auth"),
                None
            ),
            migration!("002_130_to_140", up_sql!("hmac-auth/002_130_to_140"), None),
            migration!(
                "003_200_to_210",
                up_sql!("hmac-auth/003_200_to_210"),
                None,
                teardown_sql!("hmac-auth/003_200_to_210"),
                None
            ),
        ],
    },
    Subsystem {
        name: "http-log",
        namespace: "kong.plugins.http-log.migrations",
        migrations: &[migration!(
            "001_280_to_300",
            "",
            None,
            "",
            Some(Action::HttpLogHeaders)
        )],
    },
    Subsystem {
        name: "ip-restriction",
        namespace: "kong.plugins.ip-restriction.migrations",
        migrations: &[migration!(
            "001_200_to_210",
            "",
            None,
            "",
            Some(Action::AllowDeny)
        )],
    },
    Subsystem {
        name: "jwt",
        namespace: "kong.plugins.jwt.migrations",
        migrations: &[
            migration!("000_base_jwt", up_sql!("jwt/000_base_jwt"), None),
            migration!("002_130_to_140", up_sql!("jwt/002_130_to_140"), None),
            migration!(
                "003_200_to_210",
                up_sql!("jwt/003_200_to_210"),
                None,
                teardown_sql!("jwt/003_200_to_210"),
                None
            ),
        ],
    },
    Subsystem {
        name: "key-auth",
        namespace: "kong.plugins.key-auth.migrations",
        migrations: &[
            migration!(
                "000_base_key_auth",
                up_sql!("key-auth/000_base_key_auth"),
                None
            ),
            migration!("002_130_to_140", up_sql!("key-auth/002_130_to_140"), None),
            migration!(
                "003_200_to_210",
                up_sql!("key-auth/003_200_to_210"),
                None,
                teardown_sql!("key-auth/003_200_to_210"),
                None
            ),
            migration!("004_320_to_330", up_sql!("key-auth/004_320_to_330"), None),
        ],
    },
    Subsystem {
        name: "oauth2",
        namespace: "kong.plugins.oauth2.migrations",
        migrations: &[
            migration!("000_base_oauth2", up_sql!("oauth2/000_base_oauth2"), None),
            migration!("003_130_to_140", up_sql!("oauth2/003_130_to_140"), None),
            migration!(
                "004_200_to_210",
                up_sql!("oauth2/004_200_to_210"),
                None,
                teardown_sql!("oauth2/004_200_to_210"),
                None
            ),
            migration!("005_210_to_211", up_sql!("oauth2/005_210_to_211"), None),
            migration!("006_320_to_330", up_sql!("oauth2/006_320_to_330"), None),
            migration!("007_320_to_330", up_sql!("oauth2/007_320_to_330"), None),
        ],
    },
    Subsystem {
        name: "opentelemetry",
        namespace: "kong.plugins.opentelemetry.migrations",
        migrations: &[migration!(
            "001_331_to_332",
            "",
            None,
            "",
            Some(Action::TelemetryQueue)
        )],
    },
    Subsystem {
        name: "post-function",
        namespace: "kong.plugins.post-function.migrations",
        migrations: &[migration!(
            "001_280_to_300",
            "",
            Some(Action::ServerlessAccess),
            "",
            Some(Action::ServerlessFunctions)
        )],
    },
    Subsystem {
        name: "pre-function",
        namespace: "kong.plugins.pre-function.migrations",
        migrations: &[migration!(
            "001_280_to_300",
            "",
            Some(Action::ServerlessAccess),
            "",
            Some(Action::ServerlessFunctions)
        )],
    },
    Subsystem {
        name: "rate-limiting",
        namespace: "kong.plugins.rate-limiting.migrations",
        migrations: &[
            migration!(
                "000_base_rate_limiting",
                up_sql!("rate-limiting/000_base_rate_limiting"),
                None
            ),
            migration!(
                "003_10_to_112",
                up_sql!("rate-limiting/003_10_to_112"),
                None
            ),
            migration!(
                "004_200_to_210",
                up_sql!("rate-limiting/004_200_to_210"),
                None
            ),
            migration!(
                "005_320_to_330",
                up_sql!("rate-limiting/005_320_to_330"),
                None
            ),
            migration!(
                "006_350_to_360",
                up_sql!("rate-limiting/006_350_to_360"),
                None,
                teardown_sql!("rate-limiting/006_350_to_360"),
                None
            ),
        ],
    },
    Subsystem {
        name: "response-ratelimiting",
        namespace: "kong.plugins.response-ratelimiting.migrations",
        migrations: &[
            migration!(
                "000_base_response_rate_limiting",
                up_sql!("response-ratelimiting/000_base_response_rate_limiting"),
                None
            ),
            migration!(
                "001_350_to_360",
                up_sql!("response-ratelimiting/001_350_to_360"),
                None,
                teardown_sql!("response-ratelimiting/001_350_to_360"),
                None
            ),
        ],
    },
    Subsystem {
        name: "session",
        namespace: "kong.plugins.session.migrations",
        migrations: &[
            migration!(
                "000_base_session",
                up_sql!("session/000_base_session"),
                None
            ),
            migration!(
                "001_add_ttl_index",
                up_sql!("session/001_add_ttl_index"),
                None
            ),
            migration!("002_320_to_330", up_sql!("session/002_320_to_330"), None),
        ],
    },
];
