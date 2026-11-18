use axum::body::{Body, to_bytes};
use axum::http::{Request, StatusCode};
use chrono::Utc;
use cratestack::sqlx::PgPool;
use cratestack::{PgPoolConfig, Value};
use hmac::{Hmac, Mac};
use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
use rsa::RsaPrivateKey;
use rsa::pkcs8::EncodePrivateKey;
use rsa::traits::PublicKeyParts;
use serde::Serialize;
use sha2::Sha256;
use tokio::sync::Mutex;
use tower::util::ServiceExt;
use uuid::{Uuid, Version};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use factory_board::auth::{AuthSettings, BoardAuthProvider};
use factory_board::install_rustls_ring_provider;
use factory_board::migrations::load_postgres_migrations;
use factory_board::router::build_app_router;

static DB_LOCK: std::sync::LazyLock<Mutex<()>> = std::sync::LazyLock::new(|| Mutex::new(()));

#[derive(Serialize)]
struct TestJwtClaims {
    iss: String,
    sub: String,
    aud: String,
    exp: usize,
    iat: usize,
    email: String,
    roles: Vec<String>,
}

struct TestKeypair {
    kid: String,
    encoding_key: EncodingKey,
    jwks_json: serde_json::Value,
}

impl TestKeypair {
    fn generate() -> Self {
        use base64::Engine as _;
        let mut rng = rsa::rand_core::OsRng;
        let priv_key = RsaPrivateKey::new(&mut rng, 2048).expect("generate RSA key");
        let pub_key = priv_key.to_public_key();
        let pem = priv_key
            .to_pkcs8_pem(rsa::pkcs8::LineEnding::LF)
            .expect("pkcs8 pem");
        let encoding_key =
            EncodingKey::from_rsa_pem(pem.as_bytes()).expect("encoding key from pem");

        let n = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_key.n().to_bytes_be());
        let e = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(pub_key.e().to_bytes_be());
        let kid = "test-kid-1".to_owned();
        let jwks_json = serde_json::json!({
            "keys": [{
                "kty": "RSA",
                "use": "sig",
                "alg": "RS256",
                "kid": kid,
                "n": n,
                "e": e
            }]
        });

        Self {
            kid,
            encoding_key,
            jwks_json,
        }
    }

    fn sign(
        &self,
        iss: &str,
        aud: &str,
        sub: &str,
        roles: Vec<&str>,
        exp_offset_secs: i64,
    ) -> String {
        self.sign_with_kid(iss, aud, sub, roles, exp_offset_secs, Some(&self.kid))
    }

    fn sign_with_kid(
        &self,
        iss: &str,
        aud: &str,
        sub: &str,
        roles: Vec<&str>,
        exp_offset_secs: i64,
        kid: Option<&str>,
    ) -> String {
        let now = Utc::now().timestamp();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = kid.map(ToOwned::to_owned);
        let claims = TestJwtClaims {
            iss: iss.to_owned(),
            sub: sub.to_owned(),
            aud: aud.to_owned(),
            exp: (now + exp_offset_secs).max(0) as usize,
            iat: now as usize,
            email: format!("{sub}@example.com"),
            roles: roles.into_iter().map(ToOwned::to_owned).collect(),
        };
        encode(&header, &claims, &self.encoding_key).expect("encode JWT")
    }

    fn static_jwks(&self) -> authkestra::resource::jwt::Jwks {
        serde_json::from_value(self.jwks_json.clone()).expect("deserialize static JWKS")
    }
}

fn github_signature(secret: &str, body: &[u8]) -> String {
    let mut mac = Hmac::<Sha256>::new_from_slice(secret.as_bytes()).unwrap();
    mac.update(body);
    format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
}

async fn connect_test_pg() -> Option<PgPool> {
    let Ok(url) = std::env::var("DATABASE_URL") else {
        if std::env::var("FACTORY_BOARD_REQUIRE_DB").as_deref() == Ok("1") {
            panic!("FACTORY_BOARD_REQUIRE_DB=1 is set but DATABASE_URL is missing");
        }
        eprintln!("skipping Postgres integration test: DATABASE_URL not set");
        return None;
    };

    let pool = PgPoolConfig::from_url(&url)
        .expect("valid DATABASE_URL")
        .connect()
        .await
        .expect("connect to Postgres");

    cratestack::sqlx::query(
        "DROP TABLE IF EXISTS post_auth_idempotency, board_cards, store_preflights, projects, cratestack_migrations CASCADE",
    )
    .execute(&pool)
    .await
    .expect("reset schema");

    let migrations = load_postgres_migrations().expect("load migrations");
    cratestack::apply_pending(&pool, &migrations)
        .await
        .expect("apply migrations");

    Some(pool)
}

async fn send_json_with_headers(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    idempotency_key: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, axum::http::HeaderMap, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(tok) = token {
        builder = builder.header("authorization", format!("Bearer {tok}"));
    }
    if let Some(key) = idempotency_key {
        builder = builder.header("idempotency-key", key);
    }
    let body_bytes = match body {
        Some(v) => {
            builder = builder.header("content-type", "application/json");
            Body::from(serde_json::to_vec(&v).unwrap())
        }
        None => Body::empty(),
    };
    let req = builder
        .header("accept", "application/json")
        .body(body_bytes)
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    let status = resp.status();
    let headers = resp.headers().clone();
    let bytes = to_bytes(resp.into_body(), 2 * 1024 * 1024).await.unwrap();
    let json = if bytes.is_empty() {
        serde_json::Value::Null
    } else {
        serde_json::from_slice(&bytes).unwrap_or_else(|_| {
            serde_json::Value::String(String::from_utf8_lossy(&bytes).into_owned())
        })
    };
    (status, headers, json)
}

async fn send_json(
    app: &axum::Router,
    method: &str,
    uri: &str,
    token: Option<&str>,
    idempotency_key: Option<&str>,
    body: Option<serde_json::Value>,
) -> (StatusCode, serde_json::Value) {
    let (status, _, json) =
        send_json_with_headers(app, method, uri, token, idempotency_key, body).await;
    (status, json)
}

#[tokio::test]
async fn auth_provider_enforces_jwt_claims_and_post_auth_idempotency_key() {
    install_rustls_ring_provider();
    let keys = TestKeypair::generate();
    let mock_server = MockServer::start().await;
    Mock::given(method("GET"))
        .and(path("/jwks"))
        .respond_with(ResponseTemplate::new(200).set_body_json(&keys.jwks_json))
        .mount(&mock_server)
        .await;

    let jwks_url = format!("{}/jwks", mock_server.uri());
    let auth = BoardAuthProvider::from_settings(AuthSettings {
        issuer: Some("http://mock-oidc:8080".to_owned()),
        jwks_url: Some(jwks_url),
        static_jwks: None,
        audiences: vec!["dev-chat".to_owned()],
        require_kid: true,
        leeway_secs: 0,
    })
    .expect("auth provider");

    // 1. Missing token -> 401 before inspecting Idempotency-Key (even an invalid one!)
    let extensions = http::Extensions::new();
    let mut bad_idem_headers = http::HeaderMap::new();
    bad_idem_headers.insert("idempotency-key", "".parse().unwrap());
    let req = cratestack::RequestContext {
        method: "POST",
        path: "/$procs/createProject",
        query: None,
        headers: &bad_idem_headers,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("unauthenticated request must fail");
    assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

    // 2. Valid mock-oidc opaque sub + roles + valid Idempotency-Key
    let token = keys.sign(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-9f86d081884c7d65",
        vec!["user", "admin"],
        300,
    );
    let mut headers = http::HeaderMap::new();
    headers.insert("authorization", format!("Bearer {token}").parse().unwrap());
    headers.insert("idempotency-key", "idem-123".parse().unwrap());
    let req = cratestack::RequestContext {
        method: "POST",
        path: "/$procs/createProject",
        query: None,
        headers: &headers,
        body: &[],
        extensions: &extensions,
    };
    let ctx = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect("valid JWT must authenticate");
    assert_eq!(ctx.subject().as_deref(), Some("mock-9f86d081884c7d65"));
    assert_eq!(
        ctx.auth_field("idempotency_key"),
        Some(&Value::String("idem-123".to_owned()))
    );
    assert_eq!(
        ctx.auth_field("roles"),
        Some(&Value::List(vec![
            Value::String("user".to_owned()),
            Value::String("admin".to_owned()),
        ]))
    );

    // 3. Authenticated caller with invalid empty Idempotency-Key -> 400 Bad Request
    let mut auth_bad_idem = http::HeaderMap::new();
    auth_bad_idem.insert("authorization", format!("Bearer {token}").parse().unwrap());
    auth_bad_idem.insert("idempotency-key", "".parse().unwrap());
    let req = cratestack::RequestContext {
        method: "POST",
        path: "/$procs/createProject",
        query: None,
        headers: &auth_bad_idem,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("empty Idempotency-Key post-auth must fail with 400");
    assert_eq!(err.status_code(), StatusCode::BAD_REQUEST);

    // 4. Expired token -> 401
    let expired = keys.sign(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-9f86d081884c7d65",
        vec!["user"],
        -120,
    );
    let mut expired_headers = http::HeaderMap::new();
    expired_headers.insert(
        "authorization",
        format!("Bearer {expired}").parse().unwrap(),
    );
    let req = cratestack::RequestContext {
        method: "GET",
        path: "/projects",
        query: None,
        headers: &expired_headers,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("expired JWT must fail");
    assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

    // 5. Wrong audience -> 401
    let wrong_aud = keys.sign(
        "http://mock-oidc:8080",
        "other-app",
        "mock-9f86d081884c7d65",
        vec!["user"],
        300,
    );
    let mut wrong_aud_headers = http::HeaderMap::new();
    wrong_aud_headers.insert(
        "authorization",
        format!("Bearer {wrong_aud}").parse().unwrap(),
    );
    let req = cratestack::RequestContext {
        method: "GET",
        path: "/projects",
        query: None,
        headers: &wrong_aud_headers,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("wrong audience must fail");
    assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

    // 6. Missing `kid` header under require_kid = true -> 401 (never 500)
    let missing_kid = keys.sign_with_kid(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-9f86d081884c7d65",
        vec!["user"],
        300,
        None,
    );
    let mut missing_kid_headers = http::HeaderMap::new();
    missing_kid_headers.insert(
        "authorization",
        format!("Bearer {missing_kid}").parse().unwrap(),
    );
    let req = cratestack::RequestContext {
        method: "GET",
        path: "/projects",
        query: None,
        headers: &missing_kid_headers,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("missing kid under require_kid=true must fail with 401");
    assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

    // 7. Unknown `kid` header -> 401 (never 500)
    let unknown_kid = keys.sign_with_kid(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-9f86d081884c7d65",
        vec!["user"],
        300,
        Some("nonexistent-kid"),
    );
    let mut unknown_kid_headers = http::HeaderMap::new();
    unknown_kid_headers.insert(
        "authorization",
        format!("Bearer {unknown_kid}").parse().unwrap(),
    );
    let req = cratestack::RequestContext {
        method: "GET",
        path: "/projects",
        query: None,
        headers: &unknown_kid_headers,
        body: &[],
        extensions: &extensions,
    };
    let err = cratestack::AuthProvider::authenticate(&auth, &req)
        .await
        .expect_err("unknown kid must fail with 401");
    assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn postgres_end_to_end_board_procedures_idempotency_and_webhooks() {
    let _serial = DB_LOCK.lock().await;
    install_rustls_ring_provider();
    let Some(pool) = connect_test_pg().await else {
        return;
    };

    let keys = TestKeypair::generate();
    let auth = BoardAuthProvider::from_settings(AuthSettings {
        issuer: Some("http://mock-oidc:8080".to_owned()),
        jwks_url: None,
        static_jwks: Some(keys.static_jwks()),
        audiences: vec!["dev-chat".to_owned()],
        require_kid: true,
        leeway_secs: 60,
    })
    .expect("static auth provider");

    let gh_secret = "gh_secret_123";
    let deploy_secret = "deploy_secret_456";
    let app = build_app_router(
        pool.clone(),
        auth,
        Some(gh_secret.to_owned()),
        Some(deploy_secret.to_owned()),
    );

    // Health & Readiness probes (unauthenticated)
    let (status, body) = send_json(&app, "GET", "/healthz", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!("ok"));

    let (status, body) = send_json(&app, "GET", "/readyz", None, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, serde_json::json!("ready"));

    let user_a_jwt = keys.sign(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-user-a-hash",
        vec!["user"],
        300,
    );
    let user_b_jwt = keys.sign(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-user-b-hash",
        vec!["user"],
        300,
    );

    // Unauthenticated requests to CrateStack routes fail with 401 and leave no idempotency record
    let (status, _) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        None,
        Some("unauth-key"),
        Some(serde_json::json!({
            "args": { "name": "NoAuth", "slug": "noauth", "repoFullName": "marcjazz/noauth" }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let idem_count: (i64,) =
        cratestack::sqlx::query_as("SELECT COUNT(*)::BIGINT FROM post_auth_idempotency")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        idem_count.0, 0,
        "unauthenticated call must not touch idempotency table"
    );

    // Missing-`kid` (when require_kid = true) and unknown-`kid` Bearer JWTs return 401 Unauthorized
    // with WWW-Authenticate and leave zero rows in post_auth_idempotency.
    let missing_kid_jwt = keys.sign_with_kid(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-user-a-hash",
        vec!["user"],
        300,
        None,
    );
    let (status, headers, body) = send_json_with_headers(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&missing_kid_jwt),
        Some("missing-kid-key"),
        Some(serde_json::json!({
            "args": { "name": "MissingKid", "slug": "missing-kid", "repoFullName": "marcjazz/mk" }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "missing kid JWT must return 401, got {status}: {body}"
    );
    let www_auth = headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .expect("missing kid 401 must include WWW-Authenticate header");
    assert!(
        www_auth.contains("Bearer") && www_auth.contains("invalid_token"),
        "unexpected WWW-Authenticate header: {www_auth}"
    );

    let unknown_kid_jwt = keys.sign_with_kid(
        "http://mock-oidc:8080",
        "dev-chat",
        "mock-user-a-hash",
        vec!["user"],
        300,
        Some("nonexistent-kid"),
    );
    let (status, headers, body) = send_json_with_headers(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&unknown_kid_jwt),
        Some("unknown-kid-key"),
        Some(serde_json::json!({
            "args": { "name": "UnknownKid", "slug": "unknown-kid", "repoFullName": "marcjazz/uk" }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "unknown kid JWT must return 401, got {status}: {body}"
    );
    let www_auth = headers
        .get("www-authenticate")
        .and_then(|v| v.to_str().ok())
        .expect("unknown kid 401 must include WWW-Authenticate header");
    assert!(
        www_auth.contains("Bearer") && www_auth.contains("invalid_token"),
        "unexpected WWW-Authenticate header: {www_auth}"
    );

    let idem_count: (i64,) =
        cratestack::sqlx::query_as("SELECT COUNT(*)::BIGINT FROM post_auth_idempotency")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        idem_count.0, 0,
        "missing/unknown kid JWTs must not touch idempotency table"
    );

    // Direct mutating REST route is suppressed via @@internal
    let (status, _) = send_json(
        &app,
        "POST",
        "/projects",
        Some(&user_a_jwt),
        None,
        Some(serde_json::json!({})),
    )
    .await;
    assert!(
        status == StatusCode::NOT_FOUND || status == StatusCode::METHOD_NOT_ALLOWED,
        "direct POST /projects must be suppressed, got {status}"
    );

    // Post-auth Idempotency-Key: createProject + replay + 422 conflict + cross-user isolation
    let create_proj_body = serde_json::json!({
        "args": {
            "name": "Alpha App",
            "slug": "alpha-app",
            "repoFullName": "marcjazz/alpha-app",
            "defaultBranch": "main"
        }
    });
    let (status, proj_a) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_a_jwt),
        Some("proj-key-1"),
        Some(create_proj_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "createProject failed: {proj_a}");
    let project_id: Uuid = serde_json::from_value(proj_a["id"].clone()).unwrap();
    assert_eq!(proj_a["createdBy"], "mock-user-a-hash");

    // Replay with same user, same key, same body -> exact same project returned
    let (status, proj_a_replay) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_a_jwt),
        Some("proj-key-1"),
        Some(create_proj_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(proj_a_replay["id"], proj_a["id"]);

    // Same user, same key, DIFFERENT body -> 422 VALIDATION_ERROR idempotency_key_conflict
    let (status, conflict_body) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_a_jwt),
        Some("proj-key-1"),
        Some(serde_json::json!({
            "args": {
                "name": "Different App",
                "slug": "different-app",
                "repoFullName": "marcjazz/different-app"
            }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::UNPROCESSABLE_ENTITY,
        "expected 422, got {conflict_body}"
    );

    // Cross-user isolation: User B reuses "proj-key-1" with User B's payload -> succeeds!
    let (status, proj_b) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_b_jwt),
        Some("proj-key-1"),
        Some(serde_json::json!({
            "args": {
                "name": "Beta App",
                "slug": "beta-app",
                "repoFullName": "marcjazz/beta-app"
            }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "cross-user idempotency key should succeed: {proj_b}"
    );
    assert_ne!(proj_b["id"], proj_a["id"]);
    assert_eq!(proj_b["createdBy"], "mock-user-b-hash");

    // upsertStorePreflight links Project.storePreflightId and sets verifiedAt when all flags true
    let (status, preflight) = send_json(
        &app,
        "POST",
        "/$procs/upsertStorePreflight",
        Some(&user_a_jwt),
        Some("pf-1"),
        Some(serde_json::json!({
            "args": {
                "projectId": project_id,
                "androidPackageName": "com.example.alpha",
                "iosBundleId": "com.example.alpha",
                "playAppCreated": true,
                "ascAppCreated": true,
                "signingReady": true
            }
        })),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::OK,
        "upsertStorePreflight failed: {preflight}"
    );
    assert!(preflight["verifiedAt"].is_string());

    let (status, fetched_proj) = send_json(
        &app,
        "GET",
        &format!("/projects/{project_id}"),
        Some(&user_a_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched_proj["storePreflightId"], preflight["id"]);

    // createCard generates UUIDv7 for id and threadId
    let (status, card) = send_json(
        &app,
        "POST",
        "/$procs/createCard",
        Some(&user_a_jwt),
        Some("card-1"),
        Some(serde_json::json!({
            "args": {
                "projectId": project_id,
                "title": "Implement auth flow",
                "description": "Wire OIDC login",
                "agentId": "adam-coder-fast",
                "toolPreset": "App Builder Full",
                "branchName": "feat/auth-flow"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "createCard failed: {card}");
    let card_id: Uuid = serde_json::from_value(card["id"].clone()).unwrap();
    let thread_id: Uuid = serde_json::from_value(card["threadId"].clone()).unwrap();
    assert_eq!(
        card_id.get_version(),
        Some(Version::SortRand),
        "card.id must be UUIDv7"
    );
    assert_eq!(
        thread_id.get_version(),
        Some(Version::SortRand),
        "card.threadId must be UUIDv7"
    );
    assert_eq!(card["column"], "backlog");

    // updateCard updates title, toolPreset, and branchName
    let (status, updated) = send_json(
        &app,
        "POST",
        "/$procs/updateCard",
        Some(&user_a_jwt),
        Some("upd-1"),
        Some(serde_json::json!({
            "args": {
                "id": card_id,
                "title": "Implement OIDC auth flow",
                "toolPreset": "Backend & Schema"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "updateCard failed: {updated}");
    assert_eq!(updated["title"], "Implement OIDC auth flow");
    assert_eq!(updated["toolPreset"], "Backend & Schema");

    // moveCard transitions backlog -> in_progress
    let (status, moved) = send_json(
        &app,
        "POST",
        "/$procs/moveCard",
        Some(&user_a_jwt),
        None,
        Some(serde_json::json!({
            "args": { "id": card_id, "column": "in_progress", "position": 1 }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "moveCard failed: {moved}");
    assert_eq!(moved["column"], "in_progress");
    assert_eq!(moved["position"], 1);

    // GitHub Webhook: invalid signature -> 401
    let ping_body = br#"{"zen":"keep it simple"}"#;
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "ping")
        .header(
            "x-hub-signature-256",
            "sha256=0000000000000000000000000000000000000000000000000000000000000000",
        )
        .body(Body::from(ping_body.as_slice()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // GitHub Webhook: valid ping -> 204
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "ping")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, ping_body),
        )
        .body(Body::from(ping_body.as_slice()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::NO_CONTENT);

    // GitHub Webhook: pull_request opened -> updates prNumber, prUrl, column = in_review
    let pr_opened_bytes = serde_json::to_vec(&serde_json::json!({
        "action": "opened",
        "repository": { "full_name": "marcjazz/alpha-app" },
        "pull_request": {
            "number": 42,
            "html_url": "https://github.com/marcjazz/alpha-app/pull/42",
            "head": { "ref": "feat/auth-flow" },
            "merged": false,
            "draft": false
        }
    }))
    .unwrap();
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "pull_request")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, &pr_opened_bytes),
        )
        .body(Body::from(pr_opened_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // GitHub Webhook: check_suite completed failure -> updates ciStatus = "failure"
    let cs_bytes = serde_json::to_vec(&serde_json::json!({
        "repository": { "full_name": "marcjazz/alpha-app" },
        "check_suite": {
            "head_branch": "feat/auth-flow",
            "status": "completed",
            "conclusion": "failure",
            "pull_requests": [{ "number": 42 }]
        }
    }))
    .unwrap();
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "check_suite")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, &cs_bytes),
        )
        .body(Body::from(cs_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // GitHub Webhook: workflow_run completed success -> updates ciStatus = "success"
    let wf_bytes = serde_json::to_vec(&serde_json::json!({
        "repository": { "full_name": "marcjazz/alpha-app" },
        "workflow_run": {
            "head_branch": "feat/auth-flow",
            "status": "completed",
            "conclusion": "success",
            "pull_requests": [{ "number": 42 }]
        }
    }))
    .unwrap();
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "workflow_run")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, &wf_bytes),
        )
        .body(Body::from(wf_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // GitHub Webhook: pull_request closed + merged -> column = done
    let pr_merged_bytes = serde_json::to_vec(&serde_json::json!({
        "action": "closed",
        "repository": { "full_name": "marcjazz/alpha-app" },
        "pull_request": {
            "number": 42,
            "html_url": "https://github.com/marcjazz/alpha-app/pull/42",
            "head": { "ref": "feat/auth-flow" },
            "merged": true,
            "draft": false
        }
    }))
    .unwrap();
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "pull_request")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, &pr_merged_bytes),
        )
        .body(Body::from(pr_merged_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Deploy Webhook: invalid auth -> 401
    let deploy_bytes = serde_json::to_vec(&serde_json::json!({
        "projectId": project_id,
        "cardId": card_id,
        "deployStatus": "healthy",
        "storeStatus": "play_internal_submitted",
        "deployUrl": "https://alpha.apps.example.com"
    }))
    .unwrap();
    let req = Request::post("/webhooks/deploy")
        .header("authorization", "Bearer wrong")
        .body(Body::from(deploy_bytes.clone()))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // Deploy Webhook: valid HMAC signature -> updates deployStatus, storeStatus, Project.deployUrl
    let req = Request::post("/webhooks/deploy")
        .header(
            "x-deploy-signature-256",
            github_signature(deploy_secret, &deploy_bytes),
        )
        .body(Body::from(deploy_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // Deploy Webhook: valid Bearer token also accepted
    let deploy_bearer_bytes = serde_json::to_vec(&serde_json::json!({
        "threadId": thread_id,
        "storeStatus": "play_internal_ready"
    }))
    .unwrap();
    let req = Request::post("/webhooks/deploy")
        .header("authorization", format!("Bearer {deploy_secret}"))
        .body(Body::from(deploy_bearer_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let (status, fetched_card) = send_json(
        &app,
        "GET",
        &format!("/board_cards/{card_id}"),
        Some(&user_a_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(fetched_card["prNumber"], 42);
    assert_eq!(
        fetched_card["prUrl"],
        "https://github.com/marcjazz/alpha-app/pull/42"
    );
    assert_eq!(fetched_card["ciStatus"], "success");
    assert_eq!(fetched_card["deployStatus"], "healthy");
    assert_eq!(fetched_card["storeStatus"], "play_internal_ready");
    assert_eq!(fetched_card["column"], "done");

    let (status, fetched_proj_after) = send_json(
        &app,
        "GET",
        &format!("/projects/{project_id}"),
        Some(&user_a_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        fetched_proj_after["deployUrl"],
        "https://alpha.apps.example.com"
    );

    // deleteCard removes card
    let (status, del_res) = send_json(
        &app,
        "POST",
        "/$procs/deleteCard",
        Some(&user_a_jwt),
        Some("del-1"),
        Some(serde_json::json!({ "args": { "id": card_id } })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(del_res["deleted"], true);

    let (status, _) = send_json(
        &app,
        "GET",
        &format!("/board_cards/{card_id}"),
        Some(&user_a_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    // Multi-project GitHub webhook: two projects sharing repoFullName both have matching cards updated
    let (status, dup_proj_1) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_a_jwt),
        Some("dup-proj-1"),
        Some(serde_json::json!({
            "args": {
                "name": "Shared Repo 1",
                "slug": "shared-repo-1",
                "repoFullName": "marcjazz/shared-repo"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dup_proj_1 failed: {dup_proj_1}");
    let dup_proj_1_id: Uuid = serde_json::from_value(dup_proj_1["id"].clone()).unwrap();

    let (status, dup_proj_2) = send_json(
        &app,
        "POST",
        "/$procs/createProject",
        Some(&user_b_jwt),
        Some("dup-proj-2"),
        Some(serde_json::json!({
            "args": {
                "name": "Shared Repo 2",
                "slug": "shared-repo-2",
                "repoFullName": "marcjazz/shared-repo"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dup_proj_2 failed: {dup_proj_2}");
    let dup_proj_2_id: Uuid = serde_json::from_value(dup_proj_2["id"].clone()).unwrap();

    let (status, dup_card_1) = send_json(
        &app,
        "POST",
        "/$procs/createCard",
        Some(&user_a_jwt),
        Some("dup-card-1"),
        Some(serde_json::json!({
            "args": {
                "projectId": dup_proj_1_id,
                "title": "Shared Card 1",
                "agentId": "adam-coder-fast",
                "branchName": "feat/shared"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dup_card_1 failed: {dup_card_1}");
    let dup_card_1_id: Uuid = serde_json::from_value(dup_card_1["id"].clone()).unwrap();

    let (status, dup_card_2) = send_json(
        &app,
        "POST",
        "/$procs/createCard",
        Some(&user_b_jwt),
        Some("dup-card-2"),
        Some(serde_json::json!({
            "args": {
                "projectId": dup_proj_2_id,
                "title": "Shared Card 2",
                "agentId": "adam-coder-budget",
                "branchName": "feat/shared"
            }
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "dup_card_2 failed: {dup_card_2}");
    let dup_card_2_id: Uuid = serde_json::from_value(dup_card_2["id"].clone()).unwrap();

    let shared_pr_bytes = serde_json::to_vec(&serde_json::json!({
        "action": "opened",
        "repository": { "full_name": "marcjazz/shared-repo" },
        "pull_request": {
            "number": 99,
            "html_url": "https://github.com/marcjazz/shared-repo/pull/99",
            "head": { "ref": "feat/shared" },
            "merged": false,
            "draft": false
        }
    }))
    .unwrap();
    let req = Request::post("/webhooks/github")
        .header("x-github-event", "pull_request")
        .header(
            "x-hub-signature-256",
            github_signature(gh_secret, &shared_pr_bytes),
        )
        .body(Body::from(shared_pr_bytes))
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = to_bytes(resp.into_body(), 64 * 1024).await.unwrap();
    let resp_json: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(resp_json["updated_cards"], 2);

    for cid in [dup_card_1_id, dup_card_2_id] {
        let (status, fetched) = send_json(
            &app,
            "GET",
            &format!("/board_cards/{cid}"),
            Some(&user_a_jwt),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fetched["prNumber"], 99);
        assert_eq!(fetched["column"], "in_review");
    }

    // /readyz and JWT verification against unreachable JWKS endpoint both return 503 (not 500)
    let unready_auth = BoardAuthProvider::from_settings(AuthSettings {
        issuer: Some("http://127.0.0.1:1".to_owned()),
        jwks_url: Some("http://127.0.0.1:1/jwks".to_owned()),
        static_jwks: None,
        audiences: vec!["dev-chat".to_owned()],
        require_kid: true,
        leeway_secs: 60,
    })
    .unwrap();
    let unready_app = build_app_router(pool.clone(), unready_auth, None, None);
    let (status, _) = send_json(&unready_app, "GET", "/readyz", None, None, None).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);

    let (status, _) = send_json(
        &unready_app,
        "GET",
        "/projects",
        Some(&user_a_jwt),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
}
