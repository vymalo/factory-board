use factory_board::auth::{AuthSettings, BoardAuthProvider};
use factory_board::config::BoardConfig;
use factory_board::install_rustls_ring_provider;
use factory_board::migrations::connect_and_migrate;
use factory_board::router::build_app_router;
use tracing_subscriber::EnvFilter;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    install_rustls_ring_provider();

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info")),
        )
        .init();

    let cfg = BoardConfig::from_env().map_err(|e| format!("configuration error: {e}"))?;

    // Run database connection & startup migrations BEFORE binding HTTP listener.
    let pool = connect_and_migrate(&cfg.database_url)
        .await
        .map_err(|e| format!("database startup failed: {e}"))?;

    let auth = BoardAuthProvider::from_settings(AuthSettings {
        issuer: cfg.oidc_issuer.clone(),
        jwks_url: cfg.oidc_jwks_url.clone(),
        static_jwks: None,
        audiences: cfg.oidc_audiences.clone(),
        require_kid: cfg.oidc_require_kid,
        leeway_secs: 60,
    })
    .map_err(|e| format!("auth configuration failed: {e}"))?;

    let app = build_app_router(
        pool,
        auth,
        cfg.github_webhook_secret,
        cfg.deploy_webhook_secret,
    );

    let listener = tokio::net::TcpListener::bind(cfg.listen_addr).await?;
    tracing::info!(addr = %cfg.listen_addr, "factory-board listening");

    axum::serve(listener, app.into_make_service())
        .with_graceful_shutdown(shutdown_signal())
        .await?;

    Ok(())
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    tracing::info!("shutdown signal received");
}
