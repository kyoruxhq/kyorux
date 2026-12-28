//! Strict compact JWS and provider key selection (token.lua and bearer.lua).
use super::{
    Failure::{self, Invalid},
    provider::{Digest, Provider},
    schema::Config,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use kyorux_config::jwt::JwtAlgorithm;
use kyorux_pdk::state::{Capacity, Store};
use openssl::{
    bn::BigNum,
    ec::{EcGroup, EcKey},
    nid::Nid,
    pkey::{Id, PKey, Public},
    rsa::Rsa,
    sha::Sha256,
};
use serde_json::Value;
use std::{
    hash::{Hash, Hasher},
    sync::{Arc, LazyLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use subtle::ConstantTimeEq;

#[derive(Clone, Eq)]
pub(super) struct TokenKey(Digest);
impl PartialEq for TokenKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Hash for TokenKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.0.hash(state);
    }
}
impl TokenKey {
    pub fn new(namespace: &[u8], raw: &str) -> Self {
        let mut h = Sha256::new();
        h.update(namespace);
        h.update(raw.as_bytes());
        Self(h.finish())
    }
}
struct Hit {
    generation: u64,
    deadline: f64,
    claims: Vec<u8>,
}
static VERIFIED: LazyLock<Store<TokenKey, Hit>> =
    LazyLock::new(|| Store::new(10000, Capacity::EvictLru));
static KEYS: LazyLock<Store<(u64, usize), PKey<Public>>> =
    LazyLock::new(|| Store::new(512, Capacity::EvictLru));

pub(super) fn now() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs_f64()
}

pub(super) fn validate(
    c: &Config,
    d: &Value,
    introspection: bool,
    now: f64,
) -> Result<(), Failure> {
    if (!introspection || d.get("iss").is_some()) && d["iss"] != c.issuer {
        return Err(Invalid);
    }
    let matches = |v: &Value| {
        v.as_str()
            .is_some_and(|s| c.audiences.iter().any(|a| a == s))
    };
    let aud = &d[&c.audience_claim];
    if !(matches(aud) || aud.as_array().is_some_and(|arr| arr.iter().any(matches)))
        || c.required_claims.iter().any(|f| d[f].is_null())
    {
        return Err(Invalid);
    }
    for f in ["exp", "nbf", "iat"] {
        if introspection && f == "iat" {
            continue;
        }
        if let Some(t) = d.get(f) {
            let t = t.as_f64().ok_or(Invalid)?;
            let invalid = if f == "exp" {
                now >= t + c.leeway
            } else {
                now + c.leeway < t
            };
            if invalid {
                return Err(Invalid);
            }
        }
    }
    Ok(())
}

pub(super) fn compact(s: &str) -> bool {
    let mut parts = s.split('.');
    (0..3).all(|_| {
        parts.next().is_some_and(|p| {
            !p.is_empty()
                && p.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
        })
    }) && parts.next().is_none()
}

struct Jwt<'a> {
    header: Value,
    claims: Value,
    raw_claims: Vec<u8>,
    signature: Vec<u8>,
    input: &'a [u8],
}

fn parse<'a>(c: &Config, raw: &'a str) -> Result<Jwt<'a>, Failure> {
    let jwt = decode(raw)?;
    check_alg(c, &jwt)?;
    if !c.token_types.is_empty() {
        let typ = jwt.header["typ"].as_str().ok_or(Invalid)?;
        if !c.token_types.iter().any(|t| {
            typ.eq_ignore_ascii_case(t) || typ.eq_ignore_ascii_case(&format!("application/{t}"))
        }) {
            return Err(Invalid);
        }
    }
    Ok(jwt)
}

fn check_alg(c: &Config, jwt: &Jwt<'_>) -> Result<(), Failure> {
    if jwt.header.get("kid").is_some_and(|v| !v.is_string()) {
        return Err(Invalid);
    }
    c.allowed_algs
        .iter()
        .any(|alg| jwt.header["alg"] == *alg)
        .then_some(())
        .ok_or(Invalid)
}

fn decode(raw: &str) -> Result<Jwt<'_>, Failure> {
    let (input, s) = raw.rsplit_once('.').ok_or(Invalid)?;
    let (h, p) = input.split_once('.').ok_or(Invalid)?;
    let decode = |s: &str| URL_SAFE_NO_PAD.decode(s).map_err(|_| Invalid);
    let header: Value = serde_json::from_slice(&decode(h)?).map_err(|_| Invalid)?;
    let raw_claims = decode(p)?;
    let claims: Value = serde_json::from_slice(&raw_claims).map_err(|_| Invalid)?;
    let signature = decode(s)?;
    if signature.is_empty()
        || !header.is_object()
        || !claims.is_object()
        || header.get("crit").is_some()
        || !header["alg"].is_string()
    {
        return Err(Invalid);
    }
    Ok(Jwt {
        header,
        claims,
        raw_claims,
        signature,
        input: input.as_bytes(),
    })
}

fn usable(k: &Value, alg: &str) -> bool {
    let family = match alg {
        "RS256" | "RS384" | "RS512" | "PS256" | "PS384" | "PS512" => k["kty"] == "RSA",
        "EdDSA" => k["kty"] == "OKP" && matches!(k["crv"].as_str(), Some("Ed25519" | "Ed448")),
        "ES256" | "ES384" | "ES512" => {
            k["kty"] == "EC"
                && k["crv"]
                    == match alg {
                        "ES256" => "P-256",
                        "ES384" => "P-384",
                        _ => "P-521",
                    }
        }
        _ => false,
    };
    family
        && k.get("use").is_none_or(|v| v == "sig")
        && k.get("alg").is_none_or(|v| v == alg)
        && k.get("key_ops").is_none_or(|ops| {
            ops.as_array()
                .is_some_and(|a| a.iter().any(|op| op == "verify"))
        })
        && ["d", "p", "q", "dp", "dq", "qi", "oth", "k"]
            .iter()
            .all(|f| k.get(*f).is_none())
}

fn select<'a>(doc: &'a Value, alg: &str, kid: Option<&str>) -> Option<(usize, &'a Value)> {
    let mut keys = doc["keys"]
        .as_array()?
        .iter()
        .enumerate()
        .filter(|(_, k)| kid.is_none_or(|id| k["kid"] == id) && usable(k, alg));
    let first = keys.next()?;
    (kid.is_some() || keys.next().is_none()).then_some(first)
}

fn load(k: &Value) -> Option<PKey<Public>> {
    let bytes = |field: &str| {
        URL_SAFE_NO_PAD
            .decode(k[field].as_str()?)
            .ok()
            .filter(|v| !v.is_empty() && v.len() <= 2048)
    };
    let bn = |field: &str| BigNum::from_slice(&bytes(field)?).ok();
    match k["kty"].as_str()? {
        "RSA" => PKey::from_rsa(Rsa::from_public_components(bn("n")?, bn("e")?).ok()?).ok(),
        "EC" => {
            let nid = match k["crv"].as_str()? {
                "P-256" => Nid::X9_62_PRIME256V1,
                "P-384" => Nid::SECP384R1,
                "P-521" => Nid::SECP521R1,
                _ => return None,
            };
            let group = EcGroup::from_curve_name(nid).ok()?;
            let x = bn("x")?;
            let y = bn("y")?;
            let key = EcKey::from_public_key_affine_coordinates(&group, &x, &y).ok()?;
            key.check_key().ok()?;
            PKey::from_ec_key(key).ok()
        }
        "OKP" => PKey::public_key_from_raw_bytes(
            &bytes("x")?,
            match k["crv"].as_str()? {
                "Ed25519" => Id::ED25519,
                "Ed448" => Id::ED448,
                _ => return None,
            },
        )
        .ok(),
        _ => None,
    }
}

// login.lua checks the ID token against the client and every co-audience.
// Bearer token_types, required_claims and audience_claim do not apply here.
fn id_audience(c: &Config, d: &Value) -> bool {
    let aud = match &d["aud"] {
        v @ Value::String(_) => std::slice::from_ref(v),
        Value::Array(a) => a.as_slice(),
        _ => return false,
    };
    d["iss"] == c.issuer
        && aud.iter().any(|a| *a == c.client_id)
        && aud
            .iter()
            .all(|a| *a == c.client_id || c.audiences.iter().any(|s| *a == *s))
        && ((aud.len() == 1 && d["azp"].is_null()) || d["azp"] == c.client_id)
}

fn validate_id(
    c: &Config,
    d: &Value,
    nonce: &str,
    subject: Option<&str>,
    now: f64,
) -> Result<(), Failure> {
    if !id_audience(c, d)
        || d["sub"].as_str().is_none_or(str::is_empty)
        || d["exp"].as_f64().is_none_or(|t| now >= t + c.leeway)
        || d["iat"].as_f64().is_none_or(|t| now + c.leeway < t)
        || d.get("nbf")
            .is_some_and(|v| v.as_f64().is_none_or(|t| now + c.leeway < t))
        || subject.is_some_and(|s| !equal(d["sub"].as_str().unwrap_or_default(), s))
        || ((subject.is_none() || !d["nonce"].is_null())
            && !equal(d["nonce"].as_str().ok_or(Invalid)?, nonce))
    {
        return Err(Invalid);
    }
    Ok(())
}

pub(super) fn equal(a: &str, b: &str) -> bool {
    a.as_bytes().ct_eq(b.as_bytes()).into()
}

pub(super) fn session_claims(c: &Config, raw: &str) -> Option<Value> {
    let claims = decode(raw).ok()?.claims;
    id_audience(c, &claims).then_some(claims)
}

pub(super) fn expiry(raw: &str) -> Option<f64> {
    decode(raw).ok()?.claims["exp"].as_f64()
}

impl Provider {
    async fn signature(
        &self,
        jwt: &Jwt<'_>,
        uri: &str,
        mut doc: Arc<super::provider::Document>,
        bad_signature: Failure,
    ) -> Result<u64, Failure> {
        let alg = jwt.header["alg"].as_str().ok_or(Invalid)?;
        let kid = jwt.header["kid"].as_str();
        let (index, jwk) = match select(&doc.doc, alg, kid) {
            Some(found) => found,
            None if kid.is_some() => {
                doc = self.document(uri, false, true).await?;
                select(&doc.doc, alg, kid).ok_or(Invalid)?
            }
            None => return Err(Invalid),
        };
        // Generations are process-unique and change whenever the document
        // bytes change, including key reordering. No JWK serialization needed.
        let id = (doc.generation, index);
        let public = if let Some(k) = KEYS.get(&id) {
            k
        } else {
            let k = Arc::new(load(jwk).ok_or(Invalid)?);
            KEYS.compare_exchange(id, None, k.clone(), Duration::from_secs(3600));
            k
        };
        let algorithm = JwtAlgorithm::parse(alg).ok_or(Invalid)?;
        if !crate::jwt::token::verify_signature(algorithm, &public, jwt.input, &jwt.signature, true)
            .unwrap_or(false)
        {
            return Err(bad_signature);
        }

        Ok(doc.generation)
    }

    pub async fn verify_id(
        &self,
        raw: &str,
        nonce: &str,
        subject: Option<&str>,
    ) -> Result<Value, Failure> {
        let jwt = decode(raw)?;
        check_alg(&self.c, &jwt)?;
        let uri = self.endpoint(true).await?;
        let doc = self.document(&uri, false, false).await?;
        // A missing signing key can be a rotation. Only an actual bad
        // signature or invalid claims constitute rejection on refresh (#227).
        self.signature(&jwt, &uri, doc, Failure::Missing).await?;
        validate_id(&self.c, &jwt.claims, nonce, subject, now().floor())
            .map_err(|_| Failure::Missing)?;
        Ok(jwt.claims)
    }

    pub async fn verify(&self, raw: &str) -> Result<Value, Failure> {
        let c = &self.c;
        let key = (c.jwt_ttl > 0).then(|| TokenKey::new(&self.instance.to_be_bytes(), raw));
        let hit = key.as_ref().and_then(|key| VERIFIED.get(key));
        // Reject untrusted syntax and algorithms before any network access.
        let jwt = if hit.is_none() {
            Some(parse(c, raw)?)
        } else {
            None
        };
        let uri = self.endpoint(true).await?;
        let doc = self.document(&uri, false, false).await?;
        if let Some(hit) = &hit
            && hit.generation == doc.generation
            && hit.deadline > now()
        {
            // Like bearer.lua, keep the bounded JSON and give plugins fresh claims.
            let claims = serde_json::from_slice(&hit.claims).map_err(|_| Invalid)?;
            validate(c, &claims, false, now().floor())?;
            return Ok(claims);
        }
        let jwt = match jwt {
            Some(jwt) => jwt,
            None => parse(c, raw)?,
        };
        let generation = self.signature(&jwt, &uri, doc, Invalid).await?;
        let time = now();
        validate(c, &jwt.claims, false, time.floor())?;
        if let Some(key) = key
            && jwt.raw_claims.len() <= 4096
            && let Some(exp) = jwt.claims["exp"].as_f64().filter(|t| *t > time)
        {
            let deadline = exp.min(time + c.jwt_ttl as f64);
            let value = Hit {
                generation,
                deadline,
                claims: jwt.raw_claims,
            };
            VERIFIED.compare_exchange(
                key,
                hit.as_ref(),
                Arc::new(value),
                Duration::from_secs_f64(deadline - time),
            );
        }
        Ok(jwt.claims)
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::config;
    use super::*;
    use crate::jwt::token::verify_signature;
    use openssl::{
        hash::MessageDigest,
        rsa::Padding,
        sign::{RsaPssSaltlen, Signer},
    };
    use serde_json::json;

    #[test]
    fn id_claims_require_all_audiences_azp_subject_times_and_nonce() {
        let c = config(json!({"client_id":"web","audiences":["api"],"leeway":0}));
        let mut d = json!({"iss":"https://idp.test","sub":"alice","aud":"web","exp":101,"iat":100,"nonce":"abc"});
        let valid = |v: &Value| validate_id(&c, v, "abc", None, 100.0).is_ok();
        assert!(valid(&d));
        let refresh = |v: &Value| validate_id(&c, v, "abc", Some("alice"), 100.0).is_ok();
        assert!(refresh(&d));
        let mut rotated = d.clone();
        rotated.as_object_mut().unwrap().remove("nonce");
        assert!(refresh(&rotated));
        assert!(!valid(&rotated));
        rotated["nonce"] = json!("changed");
        assert!(!refresh(&rotated));
        rotated["nonce"] = json!("abc");
        rotated["sub"] = json!("other");
        assert!(!refresh(&rotated));
        for (key, value) in [
            ("iss", json!("wrong")),
            ("aud", json!(["api"])),
            ("aud", json!(["web", "api"])),
            ("azp", json!("api")),
            ("iat", Value::Null),
            ("iat", json!(101)),
            ("exp", json!(100)),
            ("nbf", json!(101)),
            ("sub", json!("")),
            ("nonce", json!("abd")),
            ("nonce", Value::Null),
        ] {
            let mut bad = d.clone();
            bad[key] = value;
            assert!(!valid(&bad), "{key}");
        }
        d["aud"] = json!(["api", "web"]);
        d["azp"] = json!("web");
        assert!(valid(&d));
        for aud in [json!(["web", "other"]), json!(["web", 42]), json!([])] {
            d["aud"] = aud;
            assert!(!valid(&d));
        }
    }

    #[test]
    fn canonical_segments_objects_and_header_checks() {
        let c = config(json!({"token_types":["at+jwt"]}));
        let encoded = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let header = encoded(json!({"alg":"RS256","typ":"application/AT+JWT"}));
        assert!(parse(&c, &format!("{header}.e30.AA")).is_ok());
        for body in ["e30.AB", "e30.AA=", "e30.A+", "W10.AA", "e30.AA.AA", "e30."] {
            assert!(parse(&c, &format!("{header}.{body}")).is_err());
        }
        for h in [
            json!({"alg":"RS256"}),
            json!({"alg":"RS512","typ":"at+jwt"}),
            json!({"alg":"none","typ":"at+jwt"}),
            json!({"alg":"HS256","typ":"at+jwt"}),
            json!({"alg":"RS256","typ":"at+jwt","kid":null}),
            json!({"alg":"RS256","typ":"at+jwt","crit":null}),
            json!([]),
        ] {
            assert!(parse(&c, &format!("{}.e30.AA", encoded(h))).is_err());
        }
    }

    #[test]
    fn candidate_constraints_and_ambiguous_kid() {
        let mut key = json!({"kty":"RSA","kid":"a"});
        for (f, v) in [
            ("use", json!("enc")),
            ("key_ops", json!(["sign"])),
            ("alg", json!("PS256")),
            ("key_ops", json!("verify")),
            ("kty", json!("EC")),
        ] {
            let mut k = key.clone();
            k[f] = v;
            assert!(!usable(&k, "RS256"));
        }
        for f in ["d", "p", "q", "dp", "dq", "qi", "oth", "k"] {
            let mut k = key.clone();
            k[f] = Value::Null;
            assert!(!usable(&k, "RS256"));
        }
        key["key_ops"] = json!(["verify"]);
        let mut doc = json!({"keys":[key,{"kty":"EC","crv":"P-256"}]});
        assert!(select(&doc, "ES384", None).is_none());
        assert!(select(&doc, "ES256", None).is_some());
        assert!(select(&doc, "RS256", None).is_some());
        doc["keys"][1] = json!({"kty":"RSA","kid":"b"});
        assert!(select(&doc, "RS256", None).is_none());
        assert!(select(&doc, "RS256", Some("a")).is_some());
    }

    #[test]
    fn pss_uses_digest_length_and_never_accepts_another_message() {
        let rsa = Rsa::generate(2048).unwrap();
        let k=load(&json!({"kty":"RSA","n":URL_SAFE_NO_PAD.encode(rsa.n().to_vec()),"e":URL_SAFE_NO_PAD.encode(rsa.e().to_vec())})).unwrap();
        let private = PKey::from_rsa(rsa).unwrap();
        for (bits, md) in [
            (256, MessageDigest::sha256()),
            (384, MessageDigest::sha384()),
            (512, MessageDigest::sha512()),
        ] {
            for salt in [0, bits / 8] {
                let mut signer = Signer::new(md, &private).unwrap();
                signer.set_rsa_padding(Padding::PKCS1_PSS).unwrap();
                signer
                    .set_rsa_pss_saltlen(RsaPssSaltlen::custom(salt as i32))
                    .unwrap();
                let sig = signer.sign_oneshot_to_vec(b"test").unwrap();
                let alg = JwtAlgorithm::Pss(bits);
                assert_eq!(
                    verify_signature(alg, &k, b"test", &sig, true).unwrap(),
                    salt != 0
                );
                assert!(!verify_signature(alg, &k, b"other", &sig, true).unwrap());
            }
        }
    }

    #[test]
    fn public_ec_and_edwards_keys() {
        use openssl::{bn::BigNumContext, ecdsa::EcdsaSig};
        for (curve, nid, bits, md) in [
            ("P-256", Nid::X9_62_PRIME256V1, 256, MessageDigest::sha256()),
            ("P-384", Nid::SECP384R1, 384, MessageDigest::sha384()),
            ("P-521", Nid::SECP521R1, 512, MessageDigest::sha512()),
        ] {
            let group = EcGroup::from_curve_name(nid).unwrap();
            let ec = EcKey::generate(&group).unwrap();
            let mut x = BigNum::new().unwrap();
            let mut y = BigNum::new().unwrap();
            ec.public_key()
                .affine_coordinates_gfp(&group, &mut x, &mut y, &mut BigNumContext::new().unwrap())
                .unwrap();
            let k=load(&json!({"kty":"EC","crv":curve,"x":URL_SAFE_NO_PAD.encode(x.to_vec()),"y":URL_SAFE_NO_PAD.encode(y.to_vec())})).unwrap();
            let private = PKey::from_ec_key(ec).unwrap();
            let der = Signer::new(md, &private)
                .unwrap()
                .sign_oneshot_to_vec(b"abc")
                .unwrap();
            let sig = EcdsaSig::from_der(&der).unwrap();
            let width = if bits == 512 { 66 } else { (bits / 8) as i32 };
            let raw = [
                sig.r().to_vec_padded(width).unwrap(),
                sig.s().to_vec_padded(width).unwrap(),
            ]
            .concat();
            assert!(verify_signature(JwtAlgorithm::Ecdsa(bits), &k, b"abc", &raw, true).unwrap());
        }
        for (curve, private) in [
            ("Ed25519", PKey::generate_ed25519().unwrap()),
            ("Ed448", PKey::generate_ed448().unwrap()),
        ] {
            let k=load(&json!({"kty":"OKP","crv":curve,"x":URL_SAFE_NO_PAD.encode(private.raw_public_key().unwrap())})).unwrap();
            let sig = Signer::new_without_digest(&private)
                .unwrap()
                .sign_oneshot_to_vec(b"abc")
                .unwrap();
            assert!(verify_signature(JwtAlgorithm::EdDsa, &k, b"abc", &sig, true).unwrap());
        }
    }
}
