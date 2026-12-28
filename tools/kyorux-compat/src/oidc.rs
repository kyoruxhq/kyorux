//! Per-case HTTPS provider for both managed engines. Keys never leave memory.
//! The first JWKS read exposes A. Subsequent reads expose only B.
mod browser;
use crate::case::{Authorization, Case, Concurrent, Refresh};
use anyhow::{Context, Result, ensure};
use base64::{
    Engine,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as B64},
};
pub use browser::Browser;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Request, Response,
    body::{Bytes, Incoming},
    server::conn::http1,
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use openssl::{
    asn1::Asn1Time,
    hash::MessageDigest,
    pkey::{PKey, Private},
    rsa::Rsa,
    sign::Signer,
    ssl::{Ssl, SslAcceptor, SslMethod},
    x509::{X509, X509NameBuilder},
};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, task::JoinHandle, time::timeout};
use tokio_openssl::SslStream;

pub struct Mock {
    task: JoinHandle<()>,
    state: Arc<State>,
}
impl Drop for Mock {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn tls(key: &PKey<Private>) -> Result<SslAcceptor> {
    let mut name = X509NameBuilder::new()?;
    name.append_entry_by_text("CN", "oidc.test")?;
    let name = name.build();
    let mut cert = X509::builder()?;
    cert.set_subject_name(&name)?;
    cert.set_issuer_name(&name)?;
    cert.set_pubkey(key)?;
    cert.set_not_before(Asn1Time::days_from_now(0)?.as_ref())?;
    cert.set_not_after(Asn1Time::days_from_now(1)?.as_ref())?;
    cert.sign(key, MessageDigest::sha256())?;
    let mut ssl = SslAcceptor::mozilla_intermediate(SslMethod::tls_server())?;
    ssl.set_private_key(key)?;
    ssl.set_certificate(&cert.build())?;
    Ok(ssl.build())
}

fn key(kid: &str) -> Result<(Value, String, PKey<Private>)> {
    let rsa = Rsa::generate(2048)?;
    let jwk = json!({"kid":kid,"kty":"RSA","use":"sig","alg":"RS256","key_ops":["verify"],"n":B64.encode(rsa.n().to_vec()),"e":B64.encode(rsa.e().to_vec())});
    let key = PKey::from_rsa(rsa)?;
    let header = B64.encode(json!({"alg":"RS256","kid":kid,"typ":"at+jwt"}).to_string());
    let claims=B64.encode(json!({"iss":"https://issuer.test","aud":["other","api"],"sub":"alice","exp":4102444800u64,"scope":"read write","groups":["blue","red"]}).to_string());
    let input = format!("{header}.{claims}");
    let sig = Signer::new(MessageDigest::sha256(), &key)?.sign_oneshot_to_vec(input.as_bytes())?;
    Ok((jwk, format!("{input}.{}", B64.encode(sig)), key))
}

const ENTRA_SCOPE: &str = "openid offline_access api://qa/read";

struct Code {
    nonce: String,
    challenge: String,
    outcome: Authorization,
}

struct State {
    signer: PKey<Private>,
    client_auth: String,
    codes: Mutex<HashMap<String, Code>>,
    revoked: Mutex<Vec<String>>,
    last_id: Mutex<Option<String>>,
    base: String,
    keys: [Value; 2],
    reads: AtomicUsize,
    calls: AtomicUsize,
    refreshes: AtomicUsize,
    refresh: Mutex<(Refresh, Option<Concurrent>)>,
    refresh_started: tokio::sync::Notify,
    logged_out: tokio::sync::Notify,
    entra: bool,
}

impl State {
    fn redirect(&self, path: &str, query: &str, outcome: Authorization) -> Result<String> {
        let fields = form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect::<HashMap<_, _>>();
        let get = |k: &str| fields.get(k).map(String::as_str);
        ensure!(get("client_id") == Some("gw"), "wrong client");
        if matches!(path, "/logout" | "/end_session") {
            let param = if path == "/logout" {
                "logout_uri"
            } else {
                "post_logout_redirect_uri"
            };
            ensure!(
                get(param) == Some("https://app.test/out"),
                "unexpected logout destination"
            );
            if path == "/logout" {
                ensure!(get("id_token_hint").is_none(), "unexpected ID token hint");
                return Ok(get("logout_uri").context("missing logout_uri")?.to_owned());
            }
            ensure!(
                get("id_token_hint").is_some()
                    && self.last_id.lock().unwrap().as_deref() == get("id_token_hint"),
                "wrong ID token hint"
            );
            return Ok(get("post_logout_redirect_uri")
                .context("missing redirect")?
                .to_owned());
        }
        ensure!(
            matches!(path, "/authorize" | "/oauth2/authorize"),
            "unexpected authorization endpoint"
        );
        ensure!(
            get("redirect_uri") == Some("https://app.test/callback")
                && get("response_type") == Some("code")
                && get("scope")
                    == Some(if self.entra {
                        ENTRA_SCOPE
                    } else {
                        "openid read"
                    })
                && get("code_challenge_method") == Some("S256"),
            "bad authorization parameters"
        );
        let secure = |k: &str| -> Result<&str> {
            let v = get(k).context("missing authorization parameter")?;
            ensure!(
                B64.decode(v).is_ok_and(|b| b.len() == 32),
                "expected 256 bits"
            );
            Ok(v)
        };
        let state = secure("state")?;
        let nonce = secure("nonce")?;
        let challenge = secure("code_challenge")?;
        ensure!(
            state != nonce && nonce != challenge && challenge != state,
            "repeated random parameters"
        );
        let mut bytes = [0; 16];
        openssl::rand::rand_bytes(&mut bytes)?;
        let code = B64.encode(bytes);
        let result = if matches!(outcome, Authorization::Denied) {
            "error=access_denied".to_owned()
        } else {
            let mut codes = self.codes.lock().unwrap();
            ensure!(codes.len() < 64, "too many pending codes");
            codes.insert(
                code.clone(),
                Code {
                    nonce: nonce.into(),
                    challenge: challenge.into(),
                    outcome,
                },
            );
            format!("code={code}")
        };
        Ok(format!(
            "https://app.test/callback?{result}&state={state}&iss=https%3A%2F%2Fissuer.test"
        ))
    }

    fn tokens(&self, code: Code) -> Result<Value> {
        let nonce = if matches!(code.outcome, Authorization::BadNonce) {
            "wrong".into()
        } else {
            code.nonce
        };
        let id = self.id_token("a", "alice", Some(nonce))?;
        *self.last_id.lock().unwrap() = Some(id.clone());
        let expires = if matches!(code.outcome, Authorization::Expired) {
            "0"
        } else {
            "300"
        };
        Ok(
            json!({"id_token":id,"access_token":"at-1","refresh_token":"rt-1","token_type":"Bearer","expires_in":expires}),
        )
    }

    fn id_token(&self, kid: &str, sub: &str, nonce: Option<String>) -> Result<String> {
        let header = B64.encode(json!({"kid":kid,"alg":"RS256","typ":"JWT"}).to_string());
        let mut claims = json!({
            "iss": "https://issuer.test", "sub": sub, "aud": "gw",
            "exp": 4102444800u64, "iat": 1700000000, "groups": ["blue", "red"]
        });
        if let Some(nonce) = nonce {
            claims["nonce"] = nonce.into();
        }
        let claims = B64.encode(claims.to_string());
        let input = format!("{header}.{claims}");
        let mut signer = Signer::new(MessageDigest::sha256(), &self.signer)?;
        let id = format!(
            "{input}.{}",
            B64.encode(signer.sign_oneshot_to_vec(input.as_bytes())?)
        );
        Ok(id)
    }

    async fn refresh(&self, form: &HashMap<String, String>, status: &mut u16) -> Result<Value> {
        self.refreshes.fetch_add(1, Ordering::SeqCst);
        let (reply, concurrent) = *self.refresh.lock().unwrap();
        if let Some(action) = concurrent {
            self.refresh_started.notify_one();
            match action {
                Concurrent::Logout => {
                    timeout(Duration::from_secs(4), self.logged_out.notified()).await?
                }
                Concurrent::Replay => tokio::time::sleep(Duration::from_millis(350)).await,
            }
        }
        ensure!(
            form.get("scope").map(String::as_str) == self.entra.then_some(ENTRA_SCOPE),
            "wrong refresh scope"
        );
        let next = form
            .get("refresh_token")
            .and_then(|rt| rt.strip_prefix("rt-"))
            .and_then(|s| s.parse::<u8>().ok())
            .filter(|n| (1..=9).contains(n))
            .context("unexpected refresh token")?
            + 1;
        let mut tokens = json!({"access_token":format!("at-{next}"), "refresh_token":format!("rt-{next}"), "expires_in":300, "token_type":"Bearer"});
        match reply {
            Refresh::Rotate => (),
            Refresh::Keep => {
                tokens.as_object_mut().unwrap().remove("refresh_token");
                tokens["expires_in"] = 2.into();
            }
            Refresh::Narrow => tokens["scope"] = "openid admin".into(),
            Refresh::Expired => tokens["expires_in"] = 0.into(),
            Refresh::Throttle => {
                *status = 429;
                return Ok(json!({"error":"slow_down"}));
            }
            Refresh::Rejected => {
                *status = 400;
                return Ok(json!({"error":"invalid_grant"}));
            }
            Refresh::Malformed => tokens["id_token"] = "broken".into(),
            Refresh::ChangedSubject => tokens["id_token"] = self.id_token("a", "bob", None)?.into(),
            Refresh::UnknownKey => tokens["id_token"] = self.id_token("new", "alice", None)?.into(),
        }
        Ok(tokens)
    }
}

async fn serve(req: Request<Incoming>, state: Arc<State>) -> Result<Response<Full<Bytes>>> {
    let mut status = 200;
    let body = match (req.method().as_str(), req.uri().path()) {
        ("GET", "/authorize" | "/oauth2/authorize" | "/end_session" | "/logout") => {
            let location = state.redirect(
                req.uri().path(),
                req.uri().query().unwrap_or_default(),
                Authorization::Success,
            )?;
            return Ok(Response::builder()
                .status(302)
                .header("location", location)
                .body(Full::new(Bytes::new()))?);
        }
        ("GET", "/browser" | "/cognito") => {
            let mut d = json!({"issuer":"https://issuer.test","jwks_uri":format!("{}/keys",state.base),
                "token_endpoint":format!("{}/token",state.base),
                "authorization_response_iss_parameter_supported":true,
                "revocation_endpoint":format!("{}/revoke",state.base)});
            if req.uri().path() == "/cognito" {
                d["authorization_endpoint"] = format!("{}/oauth2/authorize", state.base).into();
            } else {
                d["authorization_endpoint"] = format!("{}/authorize", state.base).into();
                d["end_session_endpoint"] = format!("{}/end_session", state.base).into();
            }
            d
        }
        ("POST", "/token" | "/revoke") => {
            let revoke = req.uri().path() == "/revoke";
            let unauthenticated = !req.headers().contains_key("authorization");
            let basic = req
                .headers()
                .get("authorization")
                .is_some_and(|v| v == format!("Basic {}", STANDARD.encode("gw:secret")).as_str());
            let bytes = Limited::new(req.into_body(), 65536)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid form"))?
                .to_bytes();
            let form = form_urlencoded::parse(&bytes)
                .into_owned()
                .collect::<HashMap<_, _>>();
            let value = |k: &str| form.get(k).map(String::as_str);
            let client_ok = match state.client_auth.as_str() {
                "client_secret_basic" => {
                    basic && value("client_id").is_none() && value("client_secret").is_none()
                }
                "client_secret_post" => {
                    unauthenticated
                        && value("client_id") == Some("gw")
                        && value("client_secret") == Some("secret")
                }
                "none" => {
                    unauthenticated
                        && value("client_id") == Some("gw")
                        && value("client_secret").is_none()
                }
                _ => false,
            };
            ensure!(client_ok, "incorrect client authentication");
            if revoke {
                let hint = match (value("token_type_hint"), value("token")) {
                    (Some("refresh_token"), Some("rt-1")) => "refresh_token",
                    (Some("access_token"), Some("at-1")) => "access_token",
                    (Some("refresh_token"), Some("rt-2")) => "rotated_refresh_token",
                    (Some("access_token"), Some("at-2")) => "rotated_access_token",
                    _ => anyhow::bail!("unexpected revocation"),
                };
                {
                    let mut revoked = state.revoked.lock().unwrap();
                    ensure!(revoked.len() < 128, "too many revocations");
                    revoked.push(hint.into());
                }
                if hint == "access_token" {
                    status = 400;
                    json!({"error":"unsupported_token_type"})
                } else {
                    json!({})
                }
            } else if value("grant_type") == Some("refresh_token") {
                state.refresh(&form, &mut status).await?
            } else {
                let code = state
                    .codes
                    .lock()
                    .unwrap()
                    .remove(value("code").unwrap_or_default());
                if let Some(code) = code {
                    let verifier = value("code_verifier").unwrap_or_default();
                    ensure!(
                        verifier.len() == 43
                            && B64.encode(openssl::sha::sha256(verifier.as_bytes()))
                                == code.challenge,
                        "bad verifier"
                    );
                    ensure!(
                        value("redirect_uri") == Some("https://app.test/callback")
                            && value("grant_type") == Some("authorization_code"),
                        "bad grant"
                    );
                    match code.outcome {
                        Authorization::Down => {
                            status = 500;
                            json!({"error":"temporarily_unavailable"})
                        }
                        Authorization::Rejected => {
                            status = 400;
                            json!({"error":"invalid_grant"})
                        }
                        _ => state.tokens(code)?,
                    }
                } else {
                    status = 400;
                    json!({"error":"invalid_grant"})
                }
            }
        }
        ("GET", "/.well-known/openid-configuration") => {
            json!({"issuer":"https://issuer.test","jwks_uri":format!("{}/keys",state.base),"introspection_endpoint":format!("{}/inspect",state.base)})
        }
        ("GET", "/keys") => {
            json!({"keys":[state.keys[state.reads.fetch_add(1,Ordering::Relaxed).min(1)]]})
        }
        ("GET", "/_count") => {
            json!({"jwks":state.reads.load(Ordering::Relaxed),"introspection":state.calls.load(Ordering::Relaxed)})
        }
        ("POST", "/inspect") => {
            let auth = req.headers().get("authorization").cloned();
            let bytes = Limited::new(req.into_body(), 65536)
                .collect()
                .await
                .map_err(|_| anyhow::anyhow!("invalid form"))?
                .to_bytes();
            let fields = form_urlencoded::parse(&bytes)
                .into_owned()
                .collect::<std::collections::HashMap<_, _>>();
            let value = |k: &str| fields.get(k).map(String::as_str);
            let token = value("token").unwrap_or_default();
            let good = match token {
                "post" => {
                    auth.is_none()
                        && value("client_id") == Some("gw")
                        && value("client_secret") == Some("secret")
                }
                "public" => {
                    auth.is_none()
                        && value("client_id") == Some("gw")
                        && value("client_secret").is_none()
                }
                _ => {
                    auth.as_ref().is_some_and(|v| {
                        v == format!("Basic {}", STANDARD.encode("gw:secret")).as_str()
                    }) && value("client_secret").is_none()
                        && value("client_id").is_none()
                }
            };
            if !good || value("token_type_hint") != Some("access_token") {
                status = 401;
                json!({})
            } else {
                let call = state.calls.fetch_add(1, Ordering::Relaxed);
                match token {
                    "down" => {
                        status = 500;
                        json!({})
                    }
                    "broken" => json!({"active":"true"}),
                    "inactive" => json!({"active":false}),
                    "wrong" => json!({"active":true,"aud":"other","exp":4102444800u64}),
                    "missing" => json!({"active":true,"aud":"api"}),
                    "limited" => {
                        json!({"active":true,"aud":"api","exp":4102444800u64,"scope":"write"})
                    }
                    "once" if call != 0 => json!({"active":false}),
                    _ => {
                        json!({"active":true,"aud":"api","exp":4102444800u64,"client_id":"service","user":42,"scope":"read"})
                    }
                }
            }
        }
        _ => {
            status = 404;
            json!({})
        }
    };
    Ok(Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(body.to_string())))?)
}

impl Mock {
    pub async fn start(case: &mut Case, host: &str) -> Result<Self> {
        let listener = TcpListener::bind(("0.0.0.0", 0)).await?;
        let base = format!("https://{host}:{}", listener.local_addr()?.port());
        let acceptor = tls(&PKey::from_rsa(Rsa::generate(2048)?)?)?;
        let (a, first, signer) = key("a")?;
        let (b, second, _) = key("b")?;
        fn substitute(v: &mut Value, base: &str) {
            match v {
                Value::String(s) => *s = s.replace("${OIDC_PROVIDER}", base),
                Value::Array(a) => a.iter_mut().for_each(|v| substitute(v, base)),
                Value::Object(m) => m.values_mut().for_each(|v| substitute(v, base)),
                _ => (),
            }
        }
        substitute(&mut case.config, &base);
        for step in &mut case.steps {
            for (_, v) in &mut step.request.headers {
                *v = v
                    .replace("${OIDC_JWT_A}", &first)
                    .replace("${OIDC_JWT_B}", &second);
            }
        }
        let state = Arc::new(State {
            signer,
            client_auth: case.config["services"][0]["plugins"][0]["config"]["client_auth_method"]
                .as_str()
                .unwrap_or("client_secret_basic")
                .to_owned(),
            codes: Mutex::default(),
            revoked: Mutex::default(),
            last_id: Mutex::default(),
            base,
            keys: [a, b],
            reads: AtomicUsize::new(0),
            calls: AtomicUsize::new(0),
            refreshes: AtomicUsize::new(0),
            refresh: Mutex::default(),
            refresh_started: Default::default(),
            logged_out: Default::default(),
            entra: case.config["services"][0]["plugins"][0]["config"]["provider"] == "entra",
        });
        let shared = state.clone();
        Ok(Self {
            task: tokio::spawn(async move {
                while let Ok((tcp, _)) = listener.accept().await {
                    let state = state.clone();
                    let Ok(mut stream) =
                        Ssl::new(acceptor.context()).and_then(|ssl| SslStream::new(ssl, tcp))
                    else {
                        continue;
                    };
                    tokio::spawn(async move {
                        let _ = timeout(Duration::from_secs(30), async move {
                            if Pin::new(&mut stream).accept().await.is_ok() {
                                let _ = http1::Builder::new()
                                    .serve_connection(
                                        TokioIo::new(stream),
                                        service_fn(move |req| serve(req, state.clone())),
                                    )
                                    .await;
                            }
                        })
                        .await;
                    });
                }
            }),
            state: shared,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use openssl::{bn::BigNum, sign::Verifier};

    #[test]
    fn issued_fixture_matches_only_its_advertised_key() {
        let (a, jwt, _) = key("a").unwrap();
        let (b, _, _) = key("b").unwrap();
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        for (jwk, valid) in [(a, true), (b, false)] {
            let number = |field: &str| {
                BigNum::from_slice(&B64.decode(jwk[field].as_str().unwrap()).unwrap()).unwrap()
            };
            let public =
                PKey::from_rsa(Rsa::from_public_components(number("n"), number("e")).unwrap())
                    .unwrap();
            let mut verifier = Verifier::new(MessageDigest::sha256(), &public).unwrap();
            assert_eq!(
                verifier
                    .verify_oneshot(&B64.decode(sig).unwrap(), input.as_bytes())
                    .unwrap(),
                valid
            );
        }
    }

    #[tokio::test]
    async fn mock_renders_the_oracle_host_and_distinct_tokens() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../compat/cases");
        let mut case = crate::case::load_all(&path)
            .unwrap()
            .into_iter()
            .find(|case| case.id == "oidc-bearer")
            .unwrap();
        let _provider = Mock::start(&mut case, "host.docker.internal")
            .await
            .unwrap();
        assert!(
            case.config
                .to_string()
                .contains("https://host.docker.internal:")
        );
        let tokens: Vec<_> = case
            .steps
            .iter()
            .flat_map(|step| &step.request.headers)
            .filter(|(_, v)| v.starts_with("Bearer ey"))
            .map(|(_, v)| v)
            .collect();
        assert_eq!(tokens.len(), 3);
        assert_ne!(tokens[0], tokens[1]);
        assert_eq!(tokens[0], tokens[2]);
    }
}
