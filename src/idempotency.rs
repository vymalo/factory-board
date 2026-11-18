use std::future::Future;

use cratestack::sqlx::{PgPool, Row};
use cratestack::{CratestackContext, CratestackError, Value, cratestack_error_from_sqlx};
use serde::{Serialize, de::DeserializeOwned};
use sha2::{Digest, Sha256};

pub async fn execute_idempotent<A, T, F, Fut>(
    pool: &PgPool,
    ctx: &CratestackContext,
    op: &str,
    args: &A,
    run: F,
) -> Result<T, CratestackError>
where
    A: Serialize,
    T: Serialize + DeserializeOwned,
    F: FnOnce() -> Fut,
    Fut: Future<Output = Result<T, CratestackError>>,
{
    let Some(key_value) = ctx.auth_field("idempotency_key") else {
        return run().await;
    };

    let key = match key_value {
        Value::String(s) if !s.is_empty() && s.len() <= 255 && s.is_ascii() => s.as_str(),
        _ => {
            return Err(CratestackError::BadRequest(
                "Idempotency-Key must be a non-empty ASCII string of at most 255 characters"
                    .to_owned(),
            ));
        }
    };

    let subject_cow = ctx
        .subject()
        .ok_or_else(|| CratestackError::Forbidden("authenticated subject required".to_owned()))?;
    let subject = subject_cow.as_ref();

    let canonical_args = serde_json::to_vec(args).map_err(|e| {
        CratestackError::Internal(format!("failed to serialize idempotency request: {e}"))
    })?;
    let request_sha256 = hex::encode(Sha256::digest(&canonical_args));

    let inserted = cratestack::sqlx::query_scalar::<_, String>(
        "INSERT INTO post_auth_idempotency \
         (subject, op, idempotency_key, request_sha256, status) \
         VALUES ($1, $2, $3, $4, 'in_progress') \
         ON CONFLICT (subject, op, idempotency_key) DO NOTHING \
         RETURNING subject",
    )
    .bind(subject)
    .bind(op)
    .bind(key)
    .bind(&request_sha256)
    .fetch_optional(pool)
    .await
    .map_err(cratestack_error_from_sqlx)?;

    if inserted.is_none() {
        let existing = cratestack::sqlx::query(
            "SELECT request_sha256, status, response_json \
             FROM post_auth_idempotency \
             WHERE subject = $1 AND op = $2 AND idempotency_key = $3",
        )
        .bind(subject)
        .bind(op)
        .bind(key)
        .fetch_optional(pool)
        .await
        .map_err(cratestack_error_from_sqlx)?
        .ok_or_else(|| {
            CratestackError::Conflict(format!(
                "idempotency_in_flight: key '{key}' for '{op}' is busy; please retry"
            ))
        })?;

        let existing_sha: String = existing.get("request_sha256");
        if existing_sha != request_sha256 {
            return Err(CratestackError::Validation(format!(
                "idempotency_key_conflict: key '{key}' was already used with a different payload for '{op}'"
            )));
        }

        let status: String = existing.get("status");
        if status != "completed" {
            return Err(CratestackError::Conflict(format!(
                "idempotency_in_flight: request with key '{key}' for '{op}' is still in progress"
            )));
        }

        let response_json: serde_json::Value = existing.get("response_json");
        let output: T = serde_json::from_value(response_json).map_err(|e| {
            CratestackError::Internal(format!("corrupt cached idempotency response: {e}"))
        })?;
        return Ok(output);
    }

    match run().await {
        Ok(output) => {
            let response_json = serde_json::to_value(&output).map_err(|e| {
                CratestackError::Internal(format!("failed to serialize idempotency response: {e}"))
            })?;
            cratestack::sqlx::query(
                "UPDATE post_auth_idempotency \
                 SET status = 'completed', response_json = $4, updated_at = now() \
                 WHERE subject = $1 AND op = $2 AND idempotency_key = $3",
            )
            .bind(subject)
            .bind(op)
            .bind(key)
            .bind(response_json)
            .execute(pool)
            .await
            .map_err(cratestack_error_from_sqlx)?;
            Ok(output)
        }
        Err(err) => {
            let _ = cratestack::sqlx::query(
                "DELETE FROM post_auth_idempotency \
                 WHERE subject = $1 AND op = $2 AND idempotency_key = $3 AND status = 'in_progress'",
            )
            .bind(subject)
            .bind(op)
            .bind(key)
            .execute(pool)
            .await;
            Err(err)
        }
    }
}
