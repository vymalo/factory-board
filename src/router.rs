use std::time::Duration;

use axum::Router;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use cratestack::JsonCodec;
use cratestack::sqlx::PgPool;
use tower_http::trace::TraceLayer;

use crate::auth::BoardAuthProvider;
use crate::cratestack_schema;
use crate::procedures::BoardProcedures;
use crate::webhooks::{WebhookState, handle_deploy_webhook, handle_github_webhook};

const WEBHOOK_BODY_LIMIT_BYTES: usize = 5 * 1024 * 1024;

#[derive(Clone)]
struct HealthState {
    pool: PgPool,
    auth: BoardAuthProvider,
}

async fn healthz() -> impl IntoResponse {
    (StatusCode::OK, "ok")
}

async fn readyz(State(state): State<HealthState>) -> Response {
    let db_check = tokio::time::timeout(
        Duration::from_secs(2),
        cratestack::sqlx::query_scalar::<_, i32>("SELECT 1").fetch_one(&state.pool),
    )
    .await;

    match db_check {
        Ok(Ok(_)) => {}
        Ok(Err(err)) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                format!("not ready: postgres error: {err}"),
            )
                .into_response();
        }
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                "not ready: postgres check timed out",
            )
                .into_response();
        }
    }

    if let Err(err) = state.auth.check_readiness().await {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("not ready: auth error: {err}"),
        )
            .into_response();
    }

    (StatusCode::OK, "ready").into_response()
}

pub fn build_app_router(
    pool: PgPool,
    auth: BoardAuthProvider,
    github_secret: Option<String>,
    deploy_secret: Option<String>,
) -> Router {
    let db = cratestack_schema::Cratestack::builder(pool.clone()).build();

    let cratestack_router = cratestack_schema::axum::router(
        db.clone(),
        BoardProcedures,
        (),
        JsonCodec,
        auth.clone(),
        cratestack::DEFAULT_BODY_LIMIT_BYTES,
    );

    let health_router = Router::new()
        .route("/healthz", get(healthz))
        .route("/readyz", get(readyz))
        .with_state(HealthState { pool, auth });

    let webhook_router = Router::new()
        .route("/webhooks/github", post(handle_github_webhook))
        .route("/webhooks/deploy", post(handle_deploy_webhook))
        .layer(DefaultBodyLimit::max(WEBHOOK_BODY_LIMIT_BYTES))
        .with_state(WebhookState {
            db,
            github_secret,
            deploy_secret,
        });

    Router::new()
        .merge(health_router)
        .merge(webhook_router)
        .merge(cratestack_router)
        .layer(TraceLayer::new_for_http())
}
