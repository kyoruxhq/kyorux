//! OAuth2 rows are read from the primary so revocation and one-time exchanges
//! work across nodes independently of the configuration polling interval.
use std::time::Duration;

use anyhow::Result;
use kyorux_pdk::Consumer;
use tokio_postgres::{Client, GenericClient, Row};
use uuid::Uuid;

use super::{Endpoint, connection::Pool, write::broadcast};

const CONNECTIONS: usize = 8;
const INVALIDATIONS: &str = "invalidations";

pub(crate) struct OAuth2Store {
    pool: Pool,
    node: Uuid,
    propagation: Duration,
}

pub(crate) struct ClientApp {
    pub id: Uuid,
    pub secret: Option<String>,
    pub hashed: bool,
    pub public: bool,
    pub redirects: Option<Vec<String>>,
}

pub(crate) struct AuthorizationCode {
    pub id: Uuid,
    pub code: String,
    pub credential: Uuid,
    pub service: Option<Uuid>,
    pub plugin: Option<Uuid>,
    pub user: Option<String>,
    pub scope: Option<String>,
    pub challenge: Option<String>,
    pub challenge_method: Option<String>,
}

pub(crate) struct RefreshToken {
    pub id: Uuid,
    pub credential: Uuid,
    pub service: Option<Uuid>,
    pub access: String,
    pub refresh: String,
    pub user: Option<String>,
    pub scope: Option<String>,
}

pub(crate) struct AccessToken {
    pub access: String,
    pub service: Option<Uuid>,
    pub credential: Uuid,
    pub client_id: String,
    pub consumer: Consumer,
    pub user: Option<String>,
    pub scope: Option<String>,
    pub expired: bool,
}

pub(crate) enum TokenSource<'a> {
    New,
    Code(&'a AuthorizationCode),
    Refresh(&'a RefreshToken, bool),
}

pub(crate) struct TokenGrant<'a> {
    pub service: Option<Uuid>,
    pub credential: Uuid,
    pub user: Option<&'a str>,
    pub scope: Option<&'a str>,
    pub expires: i32,
    pub ttl: Option<i32>,
    pub access: &'a str,
    pub refresh: Option<&'a str>,
}

impl OAuth2Store {
    pub(super) fn new(primary: Endpoint, node: Uuid, propagation: Duration) -> Self {
        Self {
            pool: Pool::new(primary, CONNECTIONS),
            node,
            propagation,
        }
    }

    pub(super) async fn run<T>(
        &self,
        operation: impl AsyncFnOnce(&mut Client) -> Result<T>,
    ) -> Result<T> {
        self.pool.run(operation).await
    }

    pub(crate) async fn admin_tokens(&self, key: Option<&str>) -> Result<Vec<serde_json::Value>> {
        self.run(async |db| admin_tokens(db, None, key).await).await
    }

    pub(crate) async fn client_app(&self, client_id: &str) -> Result<Option<ClientApp>> {
        self.run(async |db| {
            db.query_opt(
                "SELECT id, client_secret, coalesce(hash_secret, false),
                        coalesce(client_type = 'public', false), redirect_uris
                 FROM oauth2_credentials
                 WHERE client_id = $1 AND ws_id = (SELECT id FROM workspaces WHERE name = 'default')",
                &[&client_id],
            )
            .await?
            .map(|r| {
                Ok(ClientApp {
                    id: r.try_get(0)?,
                    secret: r.try_get(1)?,
                    hashed: r.try_get(2)?,
                    public: r.try_get(3)?,
                    redirects: r.try_get(4)?,
                })
            })
            .transpose()
        })
        .await
    }

    pub(crate) async fn authorize(&self, code: &AuthorizationCode) -> Result<()> {
        self.run(async |db| {
            db.execute(
                "INSERT INTO oauth2_authorization_codes
                 (id, created_at, credential_id, service_id, code, authenticated_userid,
                  scope, challenge, challenge_method, plugin_id, ttl, ws_id)
                 SELECT $1, date_trunc('second', statement_timestamp()), $2, $3, $4, $5, $6, $7, $8, $9,
                     date_trunc('second', statement_timestamp()) + interval '300 seconds', id
                 FROM workspaces WHERE name = 'default'",
                &[
                    &code.id,
                    &code.credential,
                    &code.service,
                    &code.code,
                    &code.user,
                    &code.scope,
                    &code.challenge,
                    &code.challenge_method,
                    &code.plugin,
                ],
            )
            .await?;
            Ok(())
        })
        .await
    }

    pub(crate) async fn code(&self, code: &str) -> Result<Option<AuthorizationCode>> {
        self.run(async |db| {
            db.query_opt(
                "SELECT id, code, credential_id, service_id, plugin_id, authenticated_userid,
                        scope, challenge, challenge_method
                 FROM oauth2_authorization_codes
                 WHERE code = $1 AND ws_id = (SELECT id FROM workspaces WHERE name = 'default')
                   AND (ttl IS NULL OR ttl >= statement_timestamp())",
                &[&code],
            )
            .await?
            .map(|r| {
                Ok(AuthorizationCode {
                    id: r.try_get(0)?,
                    code: r.try_get(1)?,
                    credential: r.try_get(2)?,
                    service: r.try_get(3)?,
                    plugin: r.try_get(4)?,
                    user: r.try_get(5)?,
                    scope: r.try_get(6)?,
                    challenge: r.try_get(7)?,
                    challenge_method: r.try_get(8)?,
                })
            })
            .transpose()
        })
        .await
    }

    pub(crate) async fn refresh_token(&self, refresh: &str) -> Result<Option<RefreshToken>> {
        self.run(async |db| {
            db.query_opt(
                "SELECT id, credential_id, service_id, access_token, refresh_token, authenticated_userid, scope
                 FROM oauth2_tokens
                 WHERE refresh_token = $1 AND ws_id = (SELECT id FROM workspaces WHERE name = 'default')
                   AND (ttl IS NULL OR ttl >= statement_timestamp())",
                &[&refresh],
            )
            .await?
            .map(|r| {
                Ok(RefreshToken {
                    id: r.try_get(0)?,
                    credential: r.try_get(1)?,
                    service: r.try_get(2)?,
                    access: r.try_get(3)?,
                    refresh: r.try_get(4)?,
                    user: r.try_get(5)?,
                    scope: r.try_get(6)?,
                })
            })
            .transpose()
        })
        .await
    }

    pub(crate) async fn access_token(&self, access: &str) -> Result<Option<AccessToken>> {
        self.run(async |db| {
            db.query_opt(
                "SELECT t.access_token, t.service_id, c.id, c.client_id, u.id, u.username,
                        u.custom_id, t.authenticated_userid, t.scope,
                        (t.expires_in > 0 AND
                         t.created_at + t.expires_in * interval '1 second' < statement_timestamp())
                 FROM oauth2_tokens t
                 JOIN oauth2_credentials c ON c.id = t.credential_id AND c.ws_id = t.ws_id
                 JOIN consumers u ON u.id = c.consumer_id AND u.ws_id = t.ws_id
                 WHERE t.access_token = $1 AND t.ws_id = (SELECT id FROM workspaces WHERE name = 'default')
                   AND (t.ttl IS NULL OR t.ttl >= statement_timestamp())",
                &[&access],
            )
            .await?
            .map(access_row)
            .transpose()
        })
        .await
    }

    pub(crate) async fn issue(
        &self,
        token: TokenGrant<'_>,
        source: TokenSource<'_>,
    ) -> Result<bool> {
        self.run(async |db| {
            let tx = db.transaction().await?;
            let workspace: Uuid = tx
                .query_one("SELECT id FROM workspaces WHERE name = 'default'", &[])
                .await?
                .try_get(0)?;
            let mut keys = vec![token_cache_key(token.access, workspace)];
            let mut insert = true;
            match source {
                TokenSource::New => {}
                TokenSource::Code(code) => {
                    let consumed = tx
                        .execute(
                            "DELETE FROM oauth2_authorization_codes WHERE id = $1 AND ws_id = $2
                             AND code = $3 AND (ttl IS NULL OR ttl >= statement_timestamp())",
                            &[&code.id, &workspace, &code.code],
                        )
                        .await?;
                    if consumed == 0 {
                        return Ok(false);
                    }
                }
                TokenSource::Refresh(old, reuse) => {
                    keys.push(token_cache_key(&old.access, workspace));
                    let changed = if reuse {
                        insert = false;
                        tx.execute(
                            "UPDATE oauth2_tokens
                             SET access_token = $4, expires_in = $5, created_at = statement_timestamp(),
                                 ttl = CASE WHEN $6::integer IS NULL THEN ttl
                                          ELSE statement_timestamp() + $6 * interval '1 second' END
                             WHERE id = $1 AND ws_id = $2 AND access_token = $3
                               AND refresh_token = $7 AND credential_id = $8 AND service_id IS NOT DISTINCT FROM $9
                               AND authenticated_userid IS NOT DISTINCT FROM $10 AND scope IS NOT DISTINCT FROM $11
                               AND (ttl IS NULL OR ttl >= statement_timestamp())",
                            &[&old.id, &workspace, &old.access, &token.access, &token.expires, &token.ttl,
                              &old.refresh, &old.credential, &old.service, &old.user, &old.scope],
                        )
                        .await?
                    } else {
                        tx.execute(
                            "DELETE FROM oauth2_tokens WHERE id = $1 AND ws_id = $2 AND access_token = $3
                               AND refresh_token = $4 AND credential_id = $5 AND service_id IS NOT DISTINCT FROM $6
                               AND authenticated_userid IS NOT DISTINCT FROM $7 AND scope IS NOT DISTINCT FROM $8
                               AND (ttl IS NULL OR ttl >= statement_timestamp())",
                            &[&old.id, &workspace, &old.access, &old.refresh, &old.credential,
                              &old.service, &old.user, &old.scope],
                        )
                        .await?
                    };
                    if changed == 0 {
                        return Ok(false);
                    }
                }
            }
            if insert {
                tx.execute(
                    "INSERT INTO oauth2_tokens
                     (id, created_at, credential_id, service_id, access_token, token_type,
                      expires_in, refresh_token, authenticated_userid, scope, ttl, ws_id)
                     VALUES ($1, date_trunc('second', statement_timestamp()), $2, $3, $4, 'bearer',
                             $5, $6, $7, $8,
                             date_trunc('second', statement_timestamp()) + $9::integer * interval '1 second',
                             $10)",
                    &[
                        &Uuid::new_v4(),
                        &token.credential,
                        &token.service,
                        &token.access,
                        &token.expires,
                        &token.refresh,
                        &token.user,
                        &token.scope,
                        &token.ttl,
                        &workspace,
                    ],
                )
                .await?;
            }
            broadcast(
                &tx,
                self.node,
                self.propagation,
                keys.into_iter().map(|key| (INVALIDATIONS.into(), key)),
                self.pool.timeout(),
            )
            .await?;
            tx.commit().await?;
            Ok(true)
        })
        .await
    }
}

pub(super) async fn admin_tokens(
    db: &impl GenericClient,
    workspace: Option<Uuid>,
    key: Option<&str>,
) -> Result<Vec<serde_json::Value>> {
    let id = key
        .filter(|key| key.len() == 36)
        .and_then(|key| Uuid::parse_str(key).ok());
    let access = key.filter(|_| id.is_none());
    let rows = db
        .query(
            "SELECT to_jsonb(t) - 'ws_id' - 'service_id' - 'credential_id' ||
                jsonb_build_object(
                    'created_at', floor(extract(epoch FROM t.created_at))::bigint,
                    'service', CASE WHEN t.service_id IS NOT NULL THEN jsonb_build_object('id', t.service_id) END,
                    'credential', jsonb_build_object('id', t.credential_id),
                    'ttl', extract(epoch FROM t.ttl),
                    'ttl_remaining', extract(epoch FROM t.ttl - statement_timestamp()))
             FROM oauth2_tokens t
             WHERE t.ws_id = coalesce($1, (SELECT id FROM workspaces WHERE name = 'default'))
               AND (t.ttl IS NULL OR t.ttl >= statement_timestamp())
               AND ($2::uuid IS NULL OR t.id = $2)
               AND ($3::text IS NULL OR t.access_token = $3)
             ORDER BY t.id",
            &[&workspace, &id, &access],
        )
        .await?;
    rows.into_iter().map(|row| Ok(row.try_get(0)?)).collect()
}

fn access_row(row: Row) -> Result<AccessToken> {
    Ok(AccessToken {
        access: row.try_get(0)?,
        service: row.try_get(1)?,
        credential: row.try_get(2)?,
        client_id: row.try_get(3)?,
        consumer: Consumer {
            id: row.try_get::<_, Uuid>(4)?.to_string(),
            username: row.try_get(5)?,
            custom_id: row.try_get(6)?,
        },
        user: row.try_get(7)?,
        scope: row.try_get(8)?,
        expired: row.try_get(9)?,
    })
}

pub(crate) fn token_cache_key(access: &str, workspace: Uuid) -> String {
    use std::fmt::Write;
    let digest = openssl::sha::sha1(format!("oauth2_tokens:{access}:::::{workspace}").as_bytes());
    let mut key = String::from("oauth2_tokens:");
    for byte in digest {
        write!(key, "{byte:02x}").expect("writing to a String");
    }
    key
}
