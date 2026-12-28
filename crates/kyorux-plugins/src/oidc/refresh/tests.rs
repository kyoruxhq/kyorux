//! 04-login, 06-login-flow and 07-coordination at 8721e38d9.
use super::*;
use kyorux_session::Keys;
use serde_json::json;
use tokio::time::advance;

#[test]
fn same_login_and_cycle_even_after_an_idle_touch() {
    let grant = json!({"lid":"l1","rt":"rt-1","ae":100});
    let key = refresh_key("aud", &grant).unwrap();
    assert_eq!(
        key,
        "718edd713bc6570f33cefef716d4ec0ee05abf65fe0d2fa723932ecf47484c74"
    );
    let mut copy = grant.clone();
    copy["at"] = "different".into();
    assert_eq!(refresh_key("aud", &copy).unwrap(), key);
    assert_ne!(refresh_key("other", &grant).unwrap(), key);
    for (field, value) in [
        ("ae", json!(400)),
        ("rt", json!("rt-2")),
        ("lid", json!("l2")),
    ] {
        let mut next = grant.clone();
        next[field] = value;
        assert_ne!(refresh_key("aud", &next).unwrap(), key);
    }
}

#[test]
fn scopes_only_narrow_and_entra_keeps_the_issuing_scope() {
    let grant = json!({"lid":"id","sc":"openid profile","rs":"openid api://qa/read","rt":"rt","idr":"id-token","dl":500});
    let mut tokens = json!({"access_token":"opaque"});
    let updated = renewed(&grant, &tokens, 100, 8);
    assert_eq!(updated["ae"], 106);
    assert_eq!(updated["ax"], 108);
    for k in ["lid", "sc", "rs", "rt", "idr", "dl"] {
        assert_eq!(updated[k], grant[k]);
    }
    tokens["scope"] = "admin openid profile\tadmin".into();
    tokens["refresh_token"] = "next".into();
    let next = renewed(&updated, &tokens, 110, 300);
    assert_eq!(next["rt"], "next");
    assert_eq!(next["rs"], grant["rs"]);
    assert_eq!(next["sc"], "openid");
    assert_eq!(next["ae"], 400);
    tokens["scope"] = "profile".into();
    assert_eq!(renewed(&next, &tokens, 110, 0)["sc"], "");
}

#[tokio::test(start_paused = true)]
async fn owner_timeout_margin_and_stale_release() {
    let id = "exclusive";
    let lease = Lease::acquire(None, id, Duration::from_millis(100))
        .await
        .unwrap();
    assert!(
        Lease::acquire(None, id, Duration::from_millis(100))
            .await
            .is_err()
    );
    assert!(lease.owns().await);
    advance(Duration::from_secs(58)).await;
    assert!(!lease.owns().await);
    advance(Duration::from_secs(2)).await;
    let next = Lease::acquire(None, id, Duration::from_millis(100))
        .await
        .unwrap();
    assert!(!lease.publish("expired", "stale", 30).await.unwrap());
    drop(lease);
    assert!(next.owns().await);
    assert!(get(None, "expired").await.unwrap().is_none());
    drop(next);
    assert!(
        Lease::acquire(None, id, Duration::from_millis(100))
            .await
            .is_ok()
    );
}

#[tokio::test(start_paused = true)]
async fn backoff_and_sealed_chains_are_bounded_and_fail_closed() {
    let old = Keys::new(&[1; 32], &[]).unwrap();
    let keys = Keys::new(&[2; 32], &[&[1; 32]]).unwrap();
    let wrong = Keys::new(&[3; 32], &[]).unwrap();
    let generation = |ae| json!({"lid":"chain","rt":"same","ae":ae,"at":"secret"});
    let key = |n| refresh_key("aud", &generation(n)).unwrap();
    let marker = |n| format!("refreshed|{}", key(n));
    let read = |keys| shared(None, keys, "aud", marker(0), None);
    assert!(read(&keys).await.unwrap().is_none());
    for i in 0..9 {
        let lease = Lease::acquire(None, &key(i), Duration::from_secs(1))
            .await
            .unwrap();
        let data = old
            .seal_marker(&generation(i + 1), marker(i).as_bytes())
            .unwrap();
        assert!(!data.contains("secret"));
        assert!(lease.publish(&marker(i), &data, 30).await.unwrap());
        assert!(read(&wrong).await.is_err());
        if i < 8 {
            assert_eq!(read(&keys).await.unwrap().unwrap()["ae"], i + 1);
        } else {
            assert!(read(&keys).await.is_err());
        }
    }
    let lease = Lease::acquire(None, &key(8), Duration::from_secs(1))
        .await
        .unwrap();
    lease.publish("failed", "1", 5).await.unwrap();
    advance(Duration::from_secs(4)).await;
    assert!(get(None, "failed").await.unwrap().is_some());
    advance(Duration::from_secs(1)).await;
    assert!(get(None, "failed").await.unwrap().is_none());
    assert!(read(&keys).await.is_err());
    advance(Duration::from_secs(25)).await;
    assert!(read(&keys).await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn pending_redis_cookie_blocks_authentication_but_not_revocation() {
    let keys = Keys::new(&[1; 32], &[]).unwrap();
    let key = "refreshed|pending";
    let lease = Lease::acquire(None, "pending", Duration::from_secs(1))
        .await
        .unwrap();
    let mut grant = json!({"lid":"pending","rt":"two","ae":2});
    let seal = |g: &Value| keys.seal_marker(g, key.as_bytes()).unwrap();
    lease.publish(key, &seal(&grant), 30).await.unwrap();
    let read = || {
        shared(
            None,
            &keys,
            "aud",
            key.into(),
            Some(Duration::from_millis(200)),
        )
    };
    assert!(read().await.is_err());
    assert_eq!(
        shared(None, &keys, "aud", key.into(), None).await.unwrap(),
        Some(grant.clone())
    );
    let (result, _) = tokio::join!(read(), async {
        tokio::time::sleep(Duration::from_millis(60)).await;
        grant["gc"] = "cookie".into();
        lease.publish(key, &seal(&grant), 30).await.unwrap();
    });
    assert_eq!(result.unwrap(), Some(grant));
}

#[tokio::test(start_paused = true)]
async fn cancelled_owner_releases_immediately_and_waiters_recheck_the_marker() {
    let id = "cancelled";
    let lease = Lease::acquire(None, id, Duration::from_secs(1))
        .await
        .unwrap();
    let holder = tokio::spawn(async move {
        std::future::pending::<()>().await;
        drop(lease);
    });
    holder.abort();
    assert!(holder.await.unwrap_err().is_cancelled());
    let start = tokio::time::Instant::now();
    let writer = Lease::acquire(None, id, Duration::from_secs(1))
        .await
        .unwrap();
    assert_eq!(tokio::time::Instant::now(), start);
    let waiter = tokio::spawn(async move {
        let _reader = Lease::acquire(None, id, Duration::from_secs(1))
            .await
            .unwrap();
        get(None, "after-cancellation").await.unwrap()
    });
    tokio::time::sleep(POLL).await;
    assert!(!waiter.is_finished());
    assert!(writer.publish("after-cancellation", "1", 5).await.unwrap());
    writer.release().await;
    assert_eq!(waiter.await.unwrap().as_deref(), Some("1"));
}
