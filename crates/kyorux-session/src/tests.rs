use super::*;
use openssl::sha::sha256;
use serde_json::json;
use std::fmt::Write as _;

const NOW: u64 = 1_700_000_000;
const SECRET: &[u8] = &[b's'; 32];

fn keys() -> Keys {
    Keys::new(SECRET, &[]).unwrap()
}

fn rotated() -> Keys {
    Keys::new(&[b'x'; 32], &[b"short", &[0; 32], SECRET]).unwrap()
}

fn config() -> Config {
    Config::oidc(
        &Policy {
            issuer: "https://idp.test",
            client_id: "web",
            discovery_url: "",
            jwks_uri: "",
            ssl_verify: true,
            http_proxy: "",
            https_proxy: "",
            allowed_algs: &["RS256", "ES256"],
            leeway: 60,
            pkce: true,
        },
        "kyorux",
        900,
        86400,
    )
}

fn request(set: &[String]) -> String {
    set.iter()
        .map(|s| s.split_once(';').unwrap().0)
        .collect::<Vec<_>>()
        .join("; ")
}

fn fixtures() -> impl Iterator<Item = (u8, Value)> {
    (1..).zip(
        include_str!("../tests/oracle.jsonl")
            .lines()
            .map(|s| serde_json::from_str(s).unwrap()),
    )
}

fn sample(index: u8, row: &Value) -> (Config, Value, Vec<String>) {
    let kind = row["kind"].as_str().unwrap();
    let mut cfg = match kind {
        "g" => config().grant(),
        "p" => config().pending(),
        _ => config(),
    };
    cfg.compression_threshold = row["threshold"].as_u64().unwrap() as usize;
    let value = match index {
        1 | 5 => "login/one".to_owned(),
        2 | 6 => "a".repeat(4800),
        3 | 7 => "b".repeat(4800),
        4 | 8 => {
            let mut noise = String::new();
            for i in 1..=120 {
                for b in sha256(i.to_string().as_bytes()) {
                    write!(noise, "{b:02x}").unwrap();
                }
            }
            noise
        }
        9 => "pending".to_owned(),
        _ => unreachable!(),
    };
    let data = match kind {
        "u" => json!({"u":{"lid":value}}),
        "g" => json!({"g":{"at":value}}),
        _ => json!({"p":[{"state":value}]}),
    };
    (
        cfg,
        data,
        serde_json::from_value(row["cookies"].clone()).unwrap(),
    )
}

fn marker_aad(index: u8) -> String {
    match index {
        10 => config().lid_aad(),
        11 => "refreshed|test".into(),
        _ => unreachable!(),
    }
}

fn check_lid(sealed: &str) {
    let codec = Codec::new(config(), rotated()).unwrap();
    let input = format!("{}_lid={sealed}", codec.config.name);
    assert_eq!(
        codec.open_lid(&input).unwrap(),
        ("example".into(), NOW + 300)
    );
    assert!(
        Codec::new(config().grant(), keys())
            .unwrap()
            .open_lid(&input)
            .is_err()
    );
}

#[test]
fn lua_golden_vectors() {
    assert_eq!(fixtures().count(), 11);
    for (index, row) in fixtures() {
        if let Some(sealed) = row["sealed"].as_str() {
            let aad = marker_aad(index);
            if index == 10 {
                check_lid(sealed);
                continue;
            }
            let data = json!({"lid":"example"});
            assert_eq!(rotated().open_marker(sealed, aad.as_bytes()).unwrap(), data);
            assert!(keys().open_marker(sealed, b"wrong").is_err());
            assert_eq!(
                keys()
                    .marker_with_iv(&data, aad.as_bytes(), [index; 12])
                    .unwrap(),
                sealed
            );
            continue;
        }
        let (cfg, data, cookies) = sample(index, &row);
        let reader = Codec::new(cfg.clone(), rotated()).unwrap();
        let input = request(&cookies);
        let redis = row["key"].is_string();
        let opened = if redis {
            let meta = reader.authenticate(&input, NOW, true).unwrap();
            reader
                .decode_record(meta, row["record"].as_str().unwrap().as_bytes())
                .unwrap()
        } else {
            reader.open_cookie(&input, NOW).unwrap()
        };
        assert_eq!(opened.data, data);
        let writer = Codec::new(cfg, keys()).unwrap();
        if let Some(touch) = row["touch"].as_str() {
            assert_eq!(opened.touch(NOW + 95).unwrap(), touch);
            let meta = writer.authenticate(&input, NOW, redis).unwrap();
            let original = Session {
                codec: &writer,
                data: data.clone(),
                meta: Some(meta),
            };
            let (header, payload) = original.seal(NOW + 2710, redis, [index + 20; 32]).unwrap();
            assert_eq!(
                original.cookies(&header, &payload).unwrap()[0],
                row["rolled"]
            );
        }
        let session = writer.create(data);
        let (header, payload) = session.seal(NOW, redis, [index; 32]).unwrap();
        assert_eq!(header.compressed(), matches!(index, 3 | 4 | 7 | 8));
        assert!(
            session.cookies(&header, &payload).unwrap() == cookies,
            "cookie vector {index}"
        );
        if redis {
            assert_eq!(header.redis_key(&writer.config.name), row["key"]);
            assert!(
                format!(r#"["{payload}"]"#) == row["record"],
                "record vector {index}"
            );
        }
    }
}

#[test]
fn timeouts_rotation_and_refresh_boundaries() {
    let mut cfg = config();
    cfg.idle = 10;
    cfg.rolling = 17;
    cfg.absolute = 24;
    let original = Codec::new(cfg.clone(), keys()).unwrap();
    let reader = Codec::new(cfg.clone(), rotated()).unwrap();
    let initial = request(&original.create(json!({"u":{}})).save_cookie(NOW).unwrap());
    assert_eq!(
        reader.open_cookie(&initial, NOW).unwrap().refresh(),
        Ok(Refresh::Skip)
    );
    assert!(matches!(
        reader.open_cookie(&initial, NOW + 11),
        Err(Error::Expired)
    ));
    let opened = reader.open_cookie(&initial, NOW + 10).unwrap();
    let touch = request(&[opened.touch(NOW + 10).unwrap()]);
    assert!(original.open_cookie(&touch, NOW + 11).is_ok());
    assert_eq!(
        reader.open_cookie(&touch, NOW + 13).unwrap().refresh(),
        Ok(Refresh::Touch)
    );
    let due = reader.open_cookie(&touch, NOW + 14).unwrap();
    assert_eq!(due.refresh(), Ok(Refresh::Save));
    assert!(reader.open_cookie(&touch, NOW + 17).is_ok());
    assert!(matches!(
        reader.open_cookie(&touch, NOW + 18),
        Err(Error::Expired)
    ));
    let rolled = request(&due.save_cookie(NOW + 15).unwrap());
    assert!(original.open_cookie(&rolled, NOW + 15).is_err());
    let latest = reader.open_cookie(&rolled, NOW + 24).unwrap();
    assert_eq!(latest.meta.unwrap().header.created(), NOW);
    assert!(matches!(
        reader.open_cookie(&rolled, NOW + 25),
        Err(Error::Expired)
    ));
    let retire = Codec::new(cfg.retire(), rotated()).unwrap();
    assert!(retire.open_cookie(&rolled, NOW + 1000).is_ok());
    assert!(matches!(
        retire.open_cookie(&rolled, u64::MAX),
        Err(Error::Expired)
    ));
}

#[test]
fn nine_chunk_limit_touch_shrink_and_expiry() {
    let mut cfg = config();
    cfg.compression_threshold = 0;
    cfg.secure = false;
    cfg.same_site = SameSite::None;
    let codec = Codec::new(cfg, keys()).unwrap();
    let mut set = codec
        .create(json!({"u":"a".repeat(27000)}))
        .save_cookie(NOW)
        .unwrap();
    assert_eq!(set.len(), 9);
    for chunk in &set[..8] {
        assert_eq!(chunk.split_once(';').unwrap().0.len(), 4096);
        assert!(chunk.ends_with("; Path=/; SameSite=None; Secure; HttpOnly"));
    }
    assert!(set[8].starts_with("kyorux_oidc_e2c0b1529="));
    assert!(codec.open_cookie(&request(&set[..8]), NOW).is_err());
    let session = codec.open_cookie(&request(&set), NOW).unwrap();
    set[0] = session.touch(NOW + 300).unwrap();
    let mut session = codec.open_cookie(&request(&set), NOW + 1100).unwrap();
    let expired = session.expire_cookies().unwrap();
    assert_eq!(expired.len(), 9);
    assert!(expired.iter().all(|c| c.ends_with(EXPIRE)));
    session.data = json!({"u":"small"});
    let shrunk = session.save_cookie(NOW + 1100).unwrap();
    assert_eq!(shrunk[1..], expired[1..]);
    session.data = json!({"u":"x".repeat(28000)});
    assert_eq!(session.save_cookie(NOW + 1100), Err(Error::TooLarge));
}

#[test]
fn rejects_malformed_wrong_audience_and_tampered_cookies() {
    assert!(matches!(
        Keys::new(b"short", &[]),
        Err(Error::Config("session_secret"))
    ));
    let mut cfg = config();
    cfg.name.push_str("\r\n");
    assert!(matches!(
        Codec::new(cfg, keys()),
        Err(Error::Config("session_cookie_name"))
    ));
    let codec = Codec::new(config(), keys()).unwrap();
    let good = request(
        &codec
            .create(json!({"u":{"n":1e15}}))
            .save_cookie(NOW)
            .unwrap(),
    );
    let (name, value) = good.split_once('=').unwrap();
    let mut cfg = config();
    cfg.audience.push('x');
    assert!(
        Codec::new(cfg, keys())
            .unwrap()
            .open_cookie(&good, NOW)
            .is_err()
    );
    assert!(codec.authenticate(&good, NOW, true).is_err());
    assert!(
        codec
            .open_cookie(&format!("{good}; {name}=bad"), NOW)
            .is_ok()
    );
    for bad in [
        format!("{name}=bad; {good}"),
        format!("{good}="),
        format!("{name}={}💡", "x".repeat(109)),
        format!("{good}{}", "x".repeat(65536)),
    ] {
        assert!(codec.open_cookie(&bad, NOW).is_err());
    }
    for end in 0..good.len() {
        assert!(codec.open_cookie(&good[..end], NOW).is_err());
    }
    for offset in [0, 2, 7, 50, 59, 65, 86, 97, 109, 110, value.len() - 2] {
        let mut bad = value.as_bytes().to_vec();
        bad[offset] = if bad[offset] == b'A' { b'B' } else { b'A' };
        assert!(
            codec
                .open_cookie(&format!("{name}={}", String::from_utf8(bad).unwrap()), NOW)
                .is_err()
        );
    }
}

#[test]
fn strict_deflate_and_compression_threshold() {
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&[0; 32000]).unwrap();
    let mut stream = encoder.finish().unwrap();
    assert_eq!(inflate(&stream).unwrap().len(), 32000);
    assert!(inflate(&stream[..stream.len() - 1]).is_err());
    stream.push(0);
    assert!(inflate(&stream).is_err());
    let mut encoder = DeflateEncoder::new(Vec::new(), Compression::default());
    encoder.write_all(&vec![0; MAX_DATA + 1]).unwrap();
    assert_eq!(inflate(&encoder.finish().unwrap()), Err(Error::TooLarge));
    let mut cfg = config();
    cfg.audience = "test".into();
    let data = json!({"u":"a".repeat(1200)});
    let len = serde_json::to_vec(&[(&data, "test")]).unwrap().len();
    for threshold in [0, len - 1, len] {
        cfg.compression_threshold = threshold;
        let codec = Codec::new(cfg.clone(), keys()).unwrap();
        let (header, _) = codec
            .create(data.clone())
            .seal(NOW, false, [0; 32])
            .unwrap();
        assert_eq!(header.compressed(), threshold == len - 1);
    }
}

#[test]
fn retention_respects_issuer_floor_and_login_deadline() {
    let mut cfg = config();
    assert_eq!(cfg.store_ttl(200), 3600);
    cfg.absolute = 2000;
    assert_eq!(cfg.store_ttl(200), 2200);
    assert_eq!(
        Retention::Session {
            deadline: None,
            lifetime: 57600
        }
        .ttl(NOW, 3600),
        Ok(57600)
    );
    assert_eq!(
        Retention::Session {
            deadline: Some(NOW + 7200),
            lifetime: 57600
        }
        .ttl(NOW, 3600),
        Ok(7200)
    );
    let grant = Retention::Grant {
        deadline: Some(NOW + 100),
        keep_alive: 3600,
        legacy: false,
    };
    assert_eq!(grant.ttl(NOW, 10), Ok(100));
    assert_eq!(grant.ttl(NOW + 97, 3600), Ok(3));
    assert_eq!(grant.ttl(NOW + 100, 3600), Err(Error::Expired));
}

#[tokio::test]
#[ignore = "run tests/oracle.sh with Docker and a disposable Redis"]
async fn live_oracle() {
    let dir = std::path::PathBuf::from(std::env::var_os("ORACLE_DIR").unwrap());
    let live = std::fs::read_to_string(dir.join("lua.jsonl")).unwrap();
    let mut conn = redis::Client::open("redis://127.0.0.1:6379/")
        .unwrap()
        .get_multiplexed_async_connection()
        .await
        .unwrap();
    let mut result = Vec::new();
    assert_eq!(live.lines().count(), fixtures().count());
    for ((index, fixture), line) in fixtures().zip(live.lines()) {
        let row: Value = serde_json::from_str(line).unwrap();
        if index == 10 {
            // cjson may serialize dl and lid in either order.
            check_lid(row["sealed"].as_str().unwrap());
            let writer = Codec::new(config(), keys()).unwrap();
            result.push(json!(writer.lid_cookie("example", NOW + 300).unwrap()));
            continue;
        }
        assert_eq!(fixture, row);
        if row["sealed"].is_string() {
            let aad = marker_aad(index);
            let sealed = keys()
                .seal_marker(&json!({"lid":"example"}), aad.as_bytes())
                .unwrap();
            result.push(json!(sealed));
            continue;
        }
        let (cfg, data, lua) = sample(index, &row);
        let codec = Codec::new(cfg, keys()).unwrap();
        let fresh = codec.create(data.clone());
        let cookies = if row["key"].is_string() {
            let retention = if row["kind"] == "g" {
                Retention::Grant {
                    deadline: None,
                    keep_alive: 3600,
                    legacy: false,
                }
            } else {
                Retention::Session {
                    deadline: None,
                    lifetime: 0,
                }
            };
            let session = codec
                .open_redis(&mut conn, retention, &request(&lua), NOW)
                .await
                .unwrap();
            assert_eq!(session.data, data);
            fresh.save_redis(&mut conn, retention, NOW).await.unwrap()
        } else {
            assert_eq!(codec.open_cookie(&request(&lua), NOW).unwrap().data, data);
            fresh.save_cookie(NOW).unwrap()
        };
        result.push(json!(cookies));
    }
    std::fs::write(dir.join("rust.json"), serde_json::to_vec(&result).unwrap()).unwrap();
    redis_retirement(&mut conn).await;
}

async fn redis_retirement(conn: &mut redis::aio::MultiplexedConnection) {
    use redis::cmd;

    let codec = Codec::new(config().grant(), keys()).unwrap();
    let grant = |legacy| Retention::Grant {
        deadline: Some(NOW + 101),
        keep_alive: 3600,
        legacy,
    };
    let cookies = codec
        .create(json!({"g":{"at":"test"}}))
        .save_redis(conn, grant(false), NOW)
        .await
        .unwrap();
    let input = request(&cookies);
    let key = codec
        .authenticate(&input, NOW, true)
        .unwrap()
        .header
        .redis_key(&codec.config.name);
    let mut ttl = cmd("TTL");
    ttl.arg(&key);
    assert!((99..=101).contains(&ttl.query_async::<i64>(conn).await.unwrap()));
    cmd("EXPIRE")
        .arg(&key)
        .arg(27)
        .query_async::<i64>(conn)
        .await
        .unwrap();
    codec
        .open_redis(conn, grant(true), &input, NOW)
        .await
        .unwrap();
    assert!(ttl.query_async::<i64>(conn).await.unwrap() <= 27);
    let old = codec
        .open_redis(conn, grant(false), &input, NOW)
        .await
        .unwrap();
    assert!(ttl.query_async::<i64>(conn).await.unwrap() >= 99);
    let new = old.save_redis(conn, grant(false), NOW + 1).await.unwrap();
    let marker = format!("kyorux_oidc:retired:{key}");
    assert_eq!(
        cmd("GET")
            .arg(&marker)
            .query_async::<String>(conn)
            .await
            .unwrap(),
        "1"
    );
    codec
        .open_redis(conn, grant(false), &input, NOW)
        .await
        .unwrap();
    assert!((28..=30).contains(&ttl.query_async::<i64>(conn).await.unwrap()));
    cmd("EXPIRE")
        .arg(&key)
        .arg(15)
        .query_async::<i64>(conn)
        .await
        .unwrap();
    old.expire_old(conn, grant(false)).await.unwrap();
    assert!(ttl.query_async::<i64>(conn).await.unwrap() <= 15);
    old.delete_redis(conn).await.unwrap();
    assert!(matches!(
        codec.open_redis(conn, grant(false), &input, NOW).await,
        Err(Error::Missing)
    ));
    cmd("LPUSH")
        .arg(&key)
        .arg("wrong type")
        .query_async::<i64>(conn)
        .await
        .unwrap();
    assert!(matches!(
        codec.open_redis(conn, grant(false), &input, NOW).await,
        Err(Error::Storage)
    ));
    let current = codec
        .open_redis(conn, grant(false), &request(&new), NOW + 1)
        .await
        .unwrap();
    current.expire_old(conn, grant(false)).await.unwrap();
    current.delete_redis(conn).await.unwrap();
}

#[test]
fn plugin_refresh_updates_sid_and_timeout_properties() {
    let mut cfg = config();
    cfg.idle = 120;
    cfg.rolling = 200;
    cfg.absolute = 240;
    cfg.touch_threshold = 60;
    let codec = Codec::plugin(cfg.clone(), SECRET, false).unwrap();
    let mut session = codec.create(json!([[
        ["consumer", "credential"],
        cfg.audience,
        "subject"
    ]]));
    let input = request(&session.save_and_open(NOW).unwrap());
    let initial = session.properties().unwrap();
    assert_eq!(initial.id.len(), 43);
    assert_eq!(initial.idle, Some(120));
    assert!(matches!(
        codec.open_cookie(&input, NOW + 121),
        Err(Error::Expired)
    ));
    let opened = codec.open_cookie(&input, NOW + 61).unwrap();
    let (touched, properties) = opened.refresh_cookie(NOW + 61).unwrap();
    assert_eq!(initial.id, properties.id);
    assert_eq!(properties.idle, Some(120));
    assert_eq!(properties.rolling, Some(139));
    let opened = codec.open_cookie(&request(&touched), NOW + 151).unwrap();
    let (rolled, properties) = opened.refresh_cookie(NOW + 151).unwrap();
    assert_ne!(initial.id, properties.id);
    assert_eq!(properties.rolling, Some(200));
    assert_eq!(properties.absolute, Some(89));
    assert!(matches!(
        codec.open_cookie(&request(&rolled), NOW + 241),
        Err(Error::Expired)
    ));
    // A session-plugin payload cannot authenticate as an OIDC object.
    assert!(
        Codec::new(cfg, keys())
            .unwrap()
            .open_cookie(&input, NOW)
            .is_err()
    );
}
