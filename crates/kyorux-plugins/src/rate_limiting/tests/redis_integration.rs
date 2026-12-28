use std::process::Command;

use redis::{AsyncCommands, aio::MultiplexedConnection};
use tokio::time::{sleep, timeout};

use super::*;

const IMAGE: &str = "redis:7-alpine";
const PASSWORD: &str = "rl-redis-test";
const COUNTER_KEY: &str = "ratelimit:route:service:127.0.0.1:1704067200000:day";

struct TestRedis(String);

impl Drop for TestRedis {
    fn drop(&mut self) {
        let _ = Command::new("docker")
            .args(["stop", "-t", "0", &self.0])
            .output();
    }
}

impl TestRedis {
    fn start() -> Option<(Self, u16)> {
        let docker = |args: &[&str]| Command::new("docker").args(args).output();
        if !docker(&["info", "--format", "{{.ServerVersion}}"]).is_ok_and(|o| o.status.success()) {
            eprintln!("skipping Redis integration test: Docker is unavailable");
            return None;
        }
        if !docker(&["image", "inspect", IMAGE]).is_ok_and(|o| o.status.success())
            && !docker(&["pull", IMAGE]).is_ok_and(|o| o.status.success())
        {
            eprintln!("skipping Redis integration test: {IMAGE} is unavailable");
            return None;
        }
        let output = docker(&[
            "run",
            "--rm",
            "-d",
            "-p",
            "127.0.0.1::6379",
            IMAGE,
            "redis-server",
            "--save",
            "",
            "--appendonly",
            "no",
            "--requirepass",
            PASSWORD,
        ])
        .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let container = Self(String::from_utf8(output.stdout).unwrap().trim().to_owned());
        let output = docker(&["port", &container.0, "6379/tcp"]).unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let address: std::net::SocketAddr = String::from_utf8(output.stdout)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        Some((container, address.port()))
    }
}

async fn connect(port: u16, database: i64) -> MultiplexedConnection {
    let client =
        redis::Client::open(format!("redis://:{PASSWORD}@127.0.0.1:{port}/{database}")).unwrap();
    timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(connection) = client.get_multiplexed_async_connection().await {
                return connection;
            }
            sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("Redis startup")
}

#[tokio::test]
async fn redis_docker_realtime_batches_and_fault_tolerance() {
    let Some((_redis, port)) = TestRedis::start() else {
        return;
    };
    let mut observer = connect(port, 3).await;
    let mut default_db = connect(port, 0).await;
    redis::cmd("ACL")
        .arg(&[
            "SETUSER",
            "limiter",
            "on",
            ">limiter-secret",
            "~ratelimit:*",
            "+select",
            "+eval",
            "+incr",
            "+incrby",
            "+expire",
            "+expireat",
            "+exists",
        ])
        .query_async::<()>(&mut observer)
        .await
        .unwrap();

    let scope = PluginScope {
        route_id: Some("route".into()),
        service_id: Some("service".into()),
        consumer_id: None,
    };
    let factory = factory();
    let dicts = Arc::new(SharedDicts::new());
    let build = |config| factory.build(&config, scope.clone()).unwrap();

    let mut config = json!({
        "day": 3, "policy": "redis", "fault_tolerant": false,
        "redis": {"host": "127.0.0.1", "port": port, "password": PASSWORD, "database": 3}
    });
    let realtime = build(config.clone());
    observer
        .set_ex::<_, _, ()>(COUNTER_KEY, 1, 120)
        .await
        .unwrap();
    let mut ctx = request(&dicts);
    assert_eq!(status(realtime.as_ref(), &mut ctx).await, 200);
    assert_eq!(ctx.response.headers["ratelimit-remaining"], "1");
    assert_eq!(status(realtime.as_ref(), &mut request(&dicts)).await, 200);
    assert_eq!(status(realtime.as_ref(), &mut request(&dicts)).await, 429);
    assert_eq!(observer.get::<_, i64>(COUNTER_KEY).await.unwrap(), 4);
    assert!((1..=120).contains(&observer.ttl::<_, i64>(COUNTER_KEY).await.unwrap()));
    assert!(!default_db.exists::<_, bool>(COUNTER_KEY).await.unwrap());

    observer.del::<_, ()>(COUNTER_KEY).await.unwrap();
    assert_eq!(status(realtime.as_ref(), &mut request(&dicts)).await, 200);
    let ttl = observer.ttl::<_, i64>(COUNTER_KEY).await.unwrap();
    assert!((86390..=86400).contains(&ttl));

    config["day"] = json!(2);
    config["sync_rate"] = json!(1);
    config["redis"]["username"] = json!("limiter");
    config["redis"]["password"] = json!("limiter-secret");
    assert_eq!(observer.del::<_, i64>(COUNTER_KEY).await.unwrap(), 1);
    let batched = build(config.clone());
    let sibling = build(config.clone());
    assert_eq!(status(batched.as_ref(), &mut request(&dicts)).await, 200);
    assert_eq!(status(sibling.as_ref(), &mut request(&dicts)).await, 200);
    // The cold lookup and first cache hit both see the pre-reservation count.
    assert_eq!(status(batched.as_ref(), &mut request(&dicts)).await, 200);
    assert_eq!(status(batched.as_ref(), &mut request(&dicts)).await, 429);
    assert_eq!(observer.get::<_, i64>(COUNTER_KEY).await.unwrap(), 1);
    let expires = observer.expire_time::<_, i64>(COUNTER_KEY).await.unwrap();
    let mut recreated = request(&dicts);
    recreated.request.client_ip = "127.0.0.2".parse().unwrap();
    let recreated_key = "ratelimit:route:service:127.0.0.2:1704067200000:day";
    assert_eq!(status(batched.as_ref(), &mut recreated).await, 200);
    assert_eq!(observer.del::<_, i64>(recreated_key).await.unwrap(), 1);

    timeout(Duration::from_secs(5), async {
        while observer.get::<_, i64>(COUNTER_KEY).await.unwrap() != 3
            || !observer.exists::<_, bool>(recreated_key).await.unwrap()
        {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("batched counters flushed");
    assert_eq!(
        observer.expire_time::<_, i64>(COUNTER_KEY).await.unwrap(),
        expires
    );
    assert_eq!(
        observer.expire_time::<_, i64>(recreated_key).await.unwrap(),
        1704067286400
    );
    assert_eq!(observer.get::<_, i64>(recreated_key).await.unwrap(), 0);

    config["redis"]["password"] = json!("wrong");
    for tolerant in [true, false] {
        config["fault_tolerant"] = json!(tolerant);
        let mut ctx = request(&dicts);
        let result = build(config.clone()).access(&mut ctx).await;
        assert!(ctx.response.headers.is_empty());
        if tolerant {
            assert!(matches!(result, Ok(Flow::Continue)));
        } else {
            assert!(matches!(result, Err(PdkError::Internal(_))));
        }
    }
}
