cratestack::include_server_schema!(
    "schema/board.cstack",
    db = Postgres,
    contracts = "s.contracts.lock"
);

pub mod auth;
pub mod config;
pub mod idempotency;
pub mod migrations;
pub mod procedures;
pub mod router;
pub mod webhooks;

pub fn install_rustls_ring_provider() {
    let _ = rustls::crypto::ring::default_provider().install_default();
}
