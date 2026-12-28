use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::SocketAddr;
use std::thread;

use kyorux_test_support::{EPHEMERAL, Gateway, Listen, listen_tcp, serve_command};
use serde_json::{Value, json};

mod support;
use support::{Docker, IMAGE, PG, Response, admin, database, published, request, wait};
const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";
const REDIRECT: &str = "https://example.test/finish?keep=1";
const OTHER_REDIRECT: &str = "https://example.test/other";

fn form(addr: SocketAddr, path: &str, args: &[(&str, &str)], headers: &[(&str, &str)]) -> Response {
    let body = form_urlencoded::Serializer::new(String::new())
        .extend_pairs(args)
        .finish();
    let mut headers = headers.to_vec();
    headers.push(("x-forwarded-proto", "https"));
    request(
        addr,
        "POST",
        path,
        Some(("application/x-www-form-urlencoded", body)),
        &headers,
    )
}

fn field<'a>(body: &'a Value, name: &str) -> &'a str {
    body[name]
        .as_str()
        .unwrap_or_else(|| panic!("missing {name} in {body}"))
}

fn redirect_arg(body: &Value, sep: char, name: &str) -> String {
    let (_, args) = field(body, "redirect_uri").split_once(sep).unwrap();
    form_urlencoded::parse(args.as_bytes())
        .find_map(|(key, value)| (key == name).then(|| value.into_owned()))
        .unwrap_or_else(|| panic!("missing redirect argument {name}"))
}

fn grant(addr: SocketAddr, app: &str, grant: &str, fields: &[(&str, &str)]) -> Response {
    let mut args = vec![
        ("grant_type", grant),
        ("client_id", app),
        ("client_secret", "fixture"),
    ];
    args.extend_from_slice(fields);
    form(addr, "/oauth/oauth2/token", &args, &[])
}

fn redeem(addr: SocketAddr, app: &str, code: &str) -> Response {
    grant(
        addr,
        app,
        "authorization_code",
        &[("code", code), ("code_verifier", VERIFIER)],
    )
}

fn protected(addr: SocketAddr, path: &str, token: &str) -> Response {
    request(
        addr,
        "GET",
        path,
        None,
        &[("authorization", &format!("Bearer {token}"))],
    )
}

fn echo(gateway: std::net::IpAddr) -> SocketAddr {
    let listener = listen_tcp("0.0.0.0");
    let addr = SocketAddr::new(gateway, listener.local_addr().unwrap().port());
    thread::spawn(move || {
        for socket in listener.incoming() {
            let Ok(socket) = socket else { break };
            let mut reader = BufReader::new(socket);
            let mut line = String::new();
            if reader.read_line(&mut line).unwrap_or_default() == 0 {
                continue;
            }
            let target = line
                .split_whitespace()
                .nth(1)
                .unwrap_or_default()
                .to_owned();
            let mut headers = BTreeMap::new();
            loop {
                line.clear();
                if reader.read_line(&mut line).unwrap_or_default() == 0 || line == "\r\n" {
                    break;
                }
                if let Some((name, value)) = line.split_once(':') {
                    headers.insert(name.to_ascii_lowercase(), value.trim().to_owned());
                }
            }
            let length = headers
                .get("content-length")
                .and_then(|value| value.parse::<usize>().ok())
                .unwrap_or_default();
            let mut body = vec![0; length];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            let body = json!({"target": target, "headers": headers, "body": String::from_utf8_lossy(&body)}).to_string();
            let _ = write!(
                reader.get_mut(),
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    addr
}

struct Fixture {
    _docker: Docker,
    _rust: Gateway,
    lua_admin: SocketAddr,
    lua_proxy: SocketAddr,
    rust_admin: SocketAddr,
    rust_proxy: SocketAddr,
    echo: SocketAddr,
}

impl Fixture {
    fn start() -> Self {
        let mut docker_net = Docker::new();
        let echo = echo(docker_net.gateway());
        let (_, db) = database(&mut docker_net);
        let mut args = PG.to_vec();
        args.extend([
            "-d",
            "-p",
            "127.0.0.1::8000",
            "-p",
            "127.0.0.1::8001",
            "-e",
            "KONG_NGINX_WORKER_PROCESSES=1",
            "-e",
            "KONG_PROXY_LISTEN=0.0.0.0:8000",
            "-e",
            "KONG_ADMIN_LISTEN=0.0.0.0:8001",
            "-e",
            "KONG_DB_UPDATE_FREQUENCY=0.2",
            "-e",
            "KONG_TRUSTED_IPS=0.0.0.0/0,::/0",
            IMAGE,
        ]);
        let lua = docker_net.run(&args);
        let lua_proxy = published(&lua, "8000/tcp");
        let lua_admin = published(&lua, "8001/tcp");
        wait("Lua node", || {
            admin(lua_admin, "GET", "/status", Value::Null).status == 200
        });
        let rust = Gateway::start(
            serve_command(env!("CARGO_BIN_EXE_kyorux"), &[Listen::Http, Listen::Admin])
                .args(["--listen", EPHEMERAL, "--admin-listen", EPHEMERAL])
                .env("KONG_DATABASE", "postgres")
                .env("KONG_PG_HOST", db.ip().to_string())
                .env("KONG_PG_PORT", db.port().to_string())
                .env("KONG_PG_PASSWORD", "test")
                .env("KONG_DB_UPDATE_FREQUENCY", "0.2")
                .env("KONG_TRUSTED_IPS", "0.0.0.0/0,::/0"),
        );
        Self {
            rust_admin: rust.addr("admin"),
            rust_proxy: rust.addr("proxy"),
            _rust: rust,
            _docker: docker_net,
            lua_admin,
            lua_proxy,
            echo,
        }
    }

    fn setup(&self) {
        admin(
            self.lua_admin,
            "POST",
            "/services",
            json!({
                "name": "echo", "url": format!("http://{}", self.echo)
            }),
        )
        .expect(201);
        admin(
            self.lua_admin,
            "POST",
            "/services",
            json!({"name":"other","url":format!("http://{}",self.echo)}),
        )
        .expect(201);
        for (route, service) in [
            ("oauth", "echo"),
            ("optional", "echo"),
            ("persistent", "echo"),
            ("global", "echo"),
            ("global-peer", "other"),
        ] {
            admin(
                self.lua_admin,
                "POST",
                &format!("/services/{service}/routes"),
                json!({"name":route,"paths":[format!("/{route}")]}),
            )
            .expect(201);
            let mut config = json!({
                "enable_authorization_code": true, "enable_implicit_grant": true,
                "enable_client_credentials": true, "enable_password_grant": true,
                "provision_key": "provision", "scopes": ["read", "write"], "realm": "OAuth tests",
                "accept_http_if_already_terminated": true, "refresh_token_ttl": 60
            });
            if route == "optional" {
                config["anonymous"] = json!("guest");
            } else if route == "persistent" {
                config["reuse_refresh_token"] = json!(true);
            } else if route.starts_with("global") {
                config["global_credentials"] = json!(true);
            }
            admin(
                self.lua_admin,
                "POST",
                &format!("/routes/{route}/plugins"),
                json!({"name":"oauth2","config":config}),
            )
            .expect(201);
        }
        admin(
            self.lua_admin,
            "POST",
            "/consumers",
            json!({"username": "app"}),
        )
        .expect(201);
        admin(
            self.lua_admin,
            "POST",
            "/consumers",
            json!({"username": "guest"}),
        )
        .expect(201);
        for (addr, id) in [(self.lua_admin, "lua-app"), (self.rust_admin, "rust-app")] {
            let row = admin(
                addr,
                "POST",
                "/consumers/app/oauth2",
                json!({
                    "name": id, "client_id": id, "client_secret": "fixture",
                    "hash_secret": true, "redirect_uris": [REDIRECT, OTHER_REDIRECT]
                }),
            )
            .expect(201);
            assert!(field(&row, "client_secret").starts_with("$pbkdf2-sha512$"));
        }
        admin(
            self.rust_admin,
            "POST",
            "/consumers/app/oauth2",
            json!({
                "name": "public", "client_id": "public-app", "client_type": "public",
                "redirect_uris": [REDIRECT]
            }),
        )
        .expect(201);
        wait("OAuth2 on both proxies", || {
            [self.rust_proxy, self.lua_proxy]
                .into_iter()
                .all(|addr| request(addr, "GET", "/oauth/resource", None, &[]).status == 401)
        });
    }
}

fn authorize(addr: SocketAddr, app: &str, flow: &str) -> Response {
    form(
        addr,
        "/oauth/oauth2/authorize",
        &[
            ("response_type", flow),
            ("client_id", app),
            ("provision_key", "provision"),
            ("authenticated_userid", "fixture-user"),
            ("scope", "read write"),
            ("state", "test-state"),
            ("code_challenge", CHALLENGE),
            ("code_challenge_method", "s256"),
        ],
        &[],
    )
}

fn check_auth(addr: SocketAddr, token: &str, user: bool, app: &str) {
    let echo = protected(addr, "/oauth/resource", token).expect(200);
    let headers = &echo["headers"];
    assert_eq!(headers["x-consumer-username"], "app");
    assert_eq!(headers["x-credential-identifier"], app);
    assert_eq!(headers["x-authenticated-scope"], "read write");
    assert_eq!(
        headers["x-authenticated-userid"],
        if user {
            json!("fixture-user")
        } else {
            Value::Null
        }
    );
    assert!(headers.get("authorization").is_none());
}

#[test]
#[ignore = "requires local Docker, curl, the Kyorux oracle and postgres:16-alpine"]
fn oauth2_grants_and_admin_interoperate() {
    let fixture = Fixture::start();
    fixture.setup();
    let lua = fixture.lua_proxy;
    let rust = fixture.rust_proxy;
    for (issuer, other, app) in [(lua, rust, "rust-app"), (rust, lua, "lua-app")] {
        let basic = format!(
            "Basic {}",
            openssl::base64::encode_block(format!("{app}:fixture").as_bytes())
        );
        let client_credentials = form(
            issuer,
            "/oauth/oauth2/token",
            &[
                ("grant_type", "client_credentials"),
                ("scope", "read write"),
            ],
            &[("authorization", &basic)],
        );
        assert_eq!(client_credentials.headers["cache-control"], "no-store");
        let token = client_credentials.expect(200);
        assert!(token.get("refresh_token").is_none());
        let access = field(&token, "access_token");
        check_auth(other, access, false, app);
        assert_eq!(
            protected(other, "/global-peer/resource", access).status,
            401
        );
        let global = form(
            issuer,
            "/global/oauth2/token",
            &[("grant_type", "client_credentials")],
            &[("authorization", &basic)],
        )
        .expect(200);
        let global = field(&global, "access_token");
        assert_eq!(
            protected(other, "/global-peer/resource", global).status,
            200
        );
        assert_eq!(
            protected(other, "/oauth/resource", global).expect(401)["error_description"],
            "The access token is global, but the current plugin is configured without 'global_credentials'",
        );
        let echo = form(
            other,
            "/oauth/resource?access_token=invalid&query=yes",
            &[("access_token", access), ("body", "yes")],
            &[],
        )
        .expect(200);
        assert_eq!(echo["target"], "/resource?query=yes");
        assert_eq!(echo["body"], "body=yes");

        let code = authorize(issuer, app, "code").expect(200);
        assert_eq!(redirect_arg(&code, '?', "keep"), "1");
        assert_eq!(redirect_arg(&code, '?', "state"), "test-state");
        let code = redirect_arg(&code, '?', "code");
        assert_eq!(
            grant(other, app, "authorization_code", &[("code", &code)]).expect(400)["error_description"],
            "code_verifier is required for PKCE authorization requests"
        );
        let exchanged = if issuer == lua {
            // Legacy codes may use any registered redirect at exchange.
            assert!(!code.starts_with("r1."));
            assert_eq!(
                grant(
                    other,
                    app,
                    "authorization_code",
                    &[
                        ("code", &code),
                        ("code_verifier", VERIFIER),
                        ("redirect_uri", "https://example.test/unregistered"),
                    ]
                )
                .expect(400)["error_description"],
                "Invalid redirect_uri that does not match with any redirect_uri created with the application"
            );
            grant(
                other,
                app,
                "authorization_code",
                &[
                    ("code", &code),
                    ("code_verifier", VERIFIER),
                    ("redirect_uri", OTHER_REDIRECT),
                ],
            )
            .expect(200)
        } else {
            // The Lua node accepts the complete native code from the shared database.
            assert!(code.starts_with("r1."));
            assert_eq!(code.len(), 79);
            assert!(
                code.bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            );
            assert_eq!(
                grant(
                    issuer,
                    app,
                    "authorization_code",
                    &[
                        ("code", &code),
                        ("code_verifier", VERIFIER),
                        ("redirect_uri", OTHER_REDIRECT),
                    ]
                )
                .expect(400)["error_description"],
                "Invalid redirect_uri that does not match with any redirect_uri created with the application"
            );
            redeem(other, app, &code).expect(200)
        };
        check_auth(issuer, field(&exchanged, "access_token"), true, app);
        assert_eq!(
            redeem(other, app, &code).expect(400)["error_description"],
            "Invalid code"
        );

        let implicit = authorize(issuer, app, "token").expect(200);
        assert!(!field(&implicit, "redirect_uri").contains("refresh_token"));
        let implicit = redirect_arg(&implicit, '#', "access_token");
        check_auth(other, &implicit, true, app);

        let password = grant(
            issuer,
            app,
            "password",
            &[
                ("provision_key", "provision"),
                ("authenticated_userid", "fixture-user"),
                ("scope", "read write"),
            ],
        )
        .expect(200);
        let old_access = field(&password, "access_token");
        let old_refresh = field(&password, "refresh_token");
        check_auth(other, old_access, true, app);
        let rotated = grant(
            other,
            app,
            "refresh_token",
            &[("refresh_token", old_refresh)],
        )
        .expect(200);
        check_auth(issuer, field(&rotated, "access_token"), true, app);
        assert_ne!(field(&rotated, "refresh_token"), old_refresh);
        wait("refresh invalidation on issuing node", || {
            protected(issuer, "/oauth/resource", old_access).status == 401
        });
        assert_eq!(
            grant(
                other,
                app,
                "refresh_token",
                &[("refresh_token", old_refresh)]
            )
            .expect(400)["error_description"],
            "Invalid refresh_token"
        );

        let reused = form(
            issuer,
            "/persistent/oauth2/token",
            &[
                ("grant_type", "refresh_token"),
                ("client_id", app),
                ("client_secret", "fixture"),
                ("refresh_token", field(&rotated, "refresh_token")),
            ],
            &[],
        )
        .expect(200);
        assert_eq!(reused["refresh_token"], rotated["refresh_token"]);
        check_auth(other, field(&reused, "access_token"), true, app);
        wait("anonymous consumer", || {
            request(issuer, "GET", "/optional/resource", None, &[]).body["headers"]["x-anonymous-consumer"]
                == "true"
        });
    }

    let code = authorize(lua, "public-app", "code").expect(200);
    let code = redirect_arg(&code, '?', "code");
    let (one, two) = thread::scope(|scope| {
        let redeem_public = || {
            form(
                rust,
                "/oauth/oauth2/token",
                &[
                    ("grant_type", "authorization_code"),
                    ("client_id", "public-app"),
                    ("code", &code),
                    ("code_verifier", VERIFIER),
                ],
                &[],
            )
            .status
        };
        let one = scope.spawn(redeem_public);
        let two = redeem_public();
        (one.join().unwrap(), two)
    });
    assert!(matches!((one, two), (200, 400) | (400, 200)));

    // Rust-only: rotation consumes the old token in the issuance transaction.
    let token = grant(
        rust,
        "rust-app",
        "password",
        &[
            ("provision_key", "provision"),
            ("authenticated_userid", "fixture-user"),
            ("scope", "read write"),
        ],
    )
    .expect(200);
    let refresh_token = field(&token, "refresh_token");
    let start = std::sync::Barrier::new(2);
    let mut replies = thread::scope(|scope| {
        let rotate = || {
            start.wait();
            grant(
                rust,
                "rust-app",
                "refresh_token",
                &[("refresh_token", refresh_token)],
            )
        };
        let one = scope.spawn(rotate);
        [rotate(), one.join().unwrap()]
    });
    replies.sort_by_key(|response| response.status);
    let [accepted, rejected] = replies;
    let accepted = accepted.expect(200);
    assert_eq!(
        rejected.expect(400)["error_description"],
        "Invalid refresh_token"
    );
    assert_ne!(field(&accepted, "refresh_token"), refresh_token);
    check_auth(rust, field(&accepted, "access_token"), true, "rust-app");

    let rust_admin = fixture.rust_admin;
    let app = admin(
        rust_admin,
        "GET",
        "/consumers/app/oauth2/rust-app",
        Value::Null,
    )
    .expect(200);
    let service = admin(rust_admin, "GET", "/services/echo", Value::Null).expect(200);
    let token = admin(
        rust_admin,
        "POST",
        "/oauth2_tokens",
        json!({
            "credential": {"id":app["id"]}, "service":{"id":service["id"]},
            "expires_in": 0, "scope":"read write",
        }),
    )
    .expect(201);
    let access = field(&token, "access_token");
    let by_access = format!("/oauth2_tokens/{access}");
    assert_eq!(
        admin(fixture.lua_admin, "GET", &by_access, Value::Null).expect(200),
        token
    );
    assert_eq!(
        admin(rust_admin, "GET", &by_access, Value::Null).expect(200),
        token
    );
    let nested = format!(
        "/oauth2/{}/oauth2_tokens/{}",
        app["id"].as_str().unwrap(),
        token["id"].as_str().unwrap()
    );
    assert_eq!(
        admin(rust_admin, "GET", &nested, Value::Null).expect(200),
        token
    );
    check_auth(lua, access, false, "rust-app");
    let patched = admin(
        rust_admin,
        "PATCH",
        &by_access,
        json!({"authenticated_userid":"fixture-user"}),
    )
    .expect(200);
    assert_eq!(patched["authenticated_userid"], "fixture-user");
    check_auth(rust, access, true, "rust-app");
    wait("Lua receives Rust Admin patch", || {
        protected(lua, "/oauth/resource", access).body["headers"]["x-authenticated-userid"]
            == "fixture-user"
    });
    admin(rust_admin, "DELETE", &by_access, Value::Null).expect(204);
    assert_eq!(protected(rust, "/oauth/resource", access).status, 401);
    wait("Lua receives Rust Admin revocation", || {
        protected(lua, "/oauth/resource", access).status == 401
    });

    let expiring = admin(
        fixture.lua_admin,
        "POST",
        "/oauth2_tokens",
        json!({
            "credential":{"id":app["id"]}, "service":{"id":service["id"]}, "expires_in":0, "ttl":2
        }),
    )
    .expect(201);
    let expired = field(&expiring, "access_token");
    assert_eq!(protected(rust, "/oauth/resource", expired).status, 200);
    wait("token row TTL", || {
        protected(rust, "/oauth/resource", expired).status == 401
    });
    admin(
        rust_admin,
        "GET",
        &format!("/oauth2_tokens/{expired}"),
        Value::Null,
    )
    .expect(404);
}
