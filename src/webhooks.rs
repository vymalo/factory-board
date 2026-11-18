use axum::Json;
use axum::body::Bytes;
use axum::extract::State;
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use chrono::Utc;
use cratestack::SystemContext;
use hmac::{Hmac, Mac};
use serde::Deserialize;
use sha2::Sha256;
use subtle::ConstantTimeEq;
use uuid::Uuid;

use crate::cratestack_schema::inputs::{UpdateBoardCardInput, UpdateProjectInput};
use crate::cratestack_schema::{BoardCard, BoardColumn, Cratestack, board_card, project};

type HmacSha256 = Hmac<Sha256>;

#[derive(Clone)]
pub struct WebhookState {
    pub db: Cratestack,
    pub github_secret: Option<String>,
    pub deploy_secret: Option<String>,
}

pub fn verify_hmac_sha256(secret: &str, body: &[u8], signature_header: Option<&str>) -> bool {
    let Some(sig) = signature_header else {
        return false;
    };
    let Some(hex_sig) = sig.strip_prefix("sha256=") else {
        return false;
    };
    let Ok(provided) = hex::decode(hex_sig) else {
        return false;
    };
    let Ok(mut mac) = HmacSha256::new_from_slice(secret.as_bytes()) else {
        return false;
    };
    mac.update(body);
    let expected = mac.finalize().into_bytes();
    provided.len() == expected.len() && bool::from(provided.ct_eq(&expected))
}

fn verify_bearer_secret(secret: &str, auth_header: Option<&str>) -> bool {
    let Some(raw) = auth_header else {
        return false;
    };
    let Some(token) = raw.strip_prefix("Bearer ") else {
        return false;
    };
    let a = token.as_bytes();
    let b = secret.as_bytes();
    a.len() == b.len() && bool::from(a.ct_eq(b))
}

#[derive(Debug, Deserialize)]
struct GitHubRepository {
    full_name: String,
}

#[derive(Debug, Deserialize)]
struct GitHubRef {
    #[serde(rename = "ref")]
    ref_name: String,
}

#[derive(Debug, Deserialize)]
struct GitHubPullRequest {
    number: i64,
    html_url: String,
    head: GitHubRef,
    #[serde(default)]
    merged: bool,
    #[serde(default)]
    draft: bool,
}

#[derive(Debug, Deserialize)]
struct GitHubPullRequestEvent {
    action: String,
    repository: GitHubRepository,
    pull_request: GitHubPullRequest,
}

#[derive(Debug, Deserialize)]
struct GitHubPrRef {
    number: i64,
}

#[derive(Debug, Deserialize)]
struct GitHubWorkflowRun {
    head_branch: Option<String>,
    status: String,
    conclusion: Option<String>,
    #[serde(default)]
    pull_requests: Vec<GitHubPrRef>,
}

#[derive(Debug, Deserialize)]
struct GitHubWorkflowRunEvent {
    repository: GitHubRepository,
    workflow_run: GitHubWorkflowRun,
}

#[derive(Debug, Deserialize)]
struct GitHubCheckSuite {
    head_branch: Option<String>,
    status: String,
    conclusion: Option<String>,
    #[serde(default)]
    pull_requests: Vec<GitHubPrRef>,
}

#[derive(Debug, Deserialize)]
struct GitHubCheckSuiteEvent {
    repository: GitHubRepository,
    check_suite: GitHubCheckSuite,
}

fn next_column_for_pr(
    current: BoardColumn,
    action: &str,
    merged: bool,
    draft: bool,
) -> BoardColumn {
    match action {
        "closed" if merged => BoardColumn::done,
        "closed" => {
            if matches!(current, BoardColumn::done) {
                BoardColumn::done
            } else {
                BoardColumn::in_progress
            }
        }
        "converted_to_draft" => BoardColumn::in_progress,
        "opened" | "reopened" | "ready_for_review" | "synchronize" => {
            if draft {
                if matches!(current, BoardColumn::backlog | BoardColumn::ready) {
                    BoardColumn::in_progress
                } else {
                    current
                }
            } else if matches!(
                current,
                BoardColumn::backlog | BoardColumn::ready | BoardColumn::in_progress
            ) {
                BoardColumn::in_review
            } else {
                current
            }
        }
        _ => current,
    }
}

async fn find_matching_cards(
    db: &Cratestack,
    ctx: &cratestack::CratestackContext,
    repo_full_name: &str,
    branch_name: Option<&str>,
    pr_numbers: &[i64],
) -> Result<Vec<BoardCard>, Box<Response>> {
    let projects = db
        .project()
        .find_many()
        .where_(project::repoFullName().eq(repo_full_name.to_owned()))
        .run(ctx)
        .await
        .map_err(|e| {
            Box::new(
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response(),
            )
        })?;

    if projects.is_empty() {
        return Ok(Vec::new());
    }

    let mut matched = Vec::new();
    for proj in projects {
        let cards = db
            .board_card()
            .find_many()
            .where_(board_card::projectId().eq(proj.id))
            .run(ctx)
            .await
            .map_err(|e| {
                Box::new(
                    (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response(),
                )
            })?;

        matched.extend(cards.into_iter().filter(|c| {
            let pr_match = c.prNumber.is_some_and(|n| pr_numbers.contains(&n));
            let branch_match = branch_name.is_some_and(|b| c.branchName.as_deref() == Some(b));
            pr_match || branch_match
        }));
    }

    Ok(matched)
}

pub async fn handle_github_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state.github_secret.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "GITHUB_WEBHOOK_SECRET is not configured" })),
        )
            .into_response();
    };

    let signature = headers
        .get("x-hub-signature-256")
        .and_then(|v| v.to_str().ok());
    if !verify_hmac_sha256(secret, &body, signature) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid GitHub webhook signature" })),
        )
            .into_response();
    }

    let Some(event) = headers.get("x-github-event").and_then(|v| v.to_str().ok()) else {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({ "error": "missing X-GitHub-Event header" })),
        )
            .into_response();
    };

    if event == "ping" {
        return StatusCode::NO_CONTENT.into_response();
    }

    let sys_ctx = SystemContext::for_service("github-webhook").into_context();

    match event {
        "pull_request" => {
            let payload: GitHubPullRequestEvent = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": format!("invalid pull_request payload: {e}") })),
                    )
                        .into_response();
                }
            };

            let cards = match find_matching_cards(
                &state.db,
                &sys_ctx,
                &payload.repository.full_name,
                Some(&payload.pull_request.head.ref_name),
                &[payload.pull_request.number],
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return *resp,
            };

            let mut updated = 0usize;
            for card in cards {
                let next_col = next_column_for_pr(
                    card.column,
                    &payload.action,
                    payload.pull_request.merged,
                    payload.pull_request.draft,
                );
                if let Err(e) = state
                    .db
                    .board_card()
                    .update(card.id)
                    .set(UpdateBoardCardInput {
                        projectId: None,
                        title: None,
                        description: None,
                        column: Some(next_col),
                        position: None,
                        threadId: None,
                        agentId: None,
                        toolPreset: None,
                        branchName: Some(Some(payload.pull_request.head.ref_name.clone())),
                        prNumber: Some(Some(payload.pull_request.number)),
                        prUrl: Some(Some(payload.pull_request.html_url.clone())),
                        ciStatus: None,
                        deployStatus: None,
                        storeStatus: None,
                        createdAt: None,
                        updatedAt: Some(Utc::now()),
                    })
                    .run(&sys_ctx)
                    .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                updated += 1;
            }

            (
                StatusCode::OK,
                Json(serde_json::json!({ "event": "pull_request", "updated_cards": updated })),
            )
                .into_response()
        }
        "workflow_run" => {
            let payload: GitHubWorkflowRunEvent = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": format!("invalid workflow_run payload: {e}") })),
                    )
                        .into_response();
                }
            };

            let pr_nums: Vec<i64> = payload
                .workflow_run
                .pull_requests
                .iter()
                .map(|p| p.number)
                .collect();
            let cards = match find_matching_cards(
                &state.db,
                &sys_ctx,
                &payload.repository.full_name,
                payload.workflow_run.head_branch.as_deref(),
                &pr_nums,
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return *resp,
            };

            let ci_status = if payload.workflow_run.status == "completed" {
                payload
                    .workflow_run
                    .conclusion
                    .unwrap_or_else(|| "completed".to_owned())
            } else {
                payload.workflow_run.status
            };

            let mut updated = 0usize;
            for card in cards {
                if let Err(e) = state
                    .db
                    .board_card()
                    .update(card.id)
                    .set(UpdateBoardCardInput {
                        projectId: None,
                        title: None,
                        description: None,
                        column: None,
                        position: None,
                        threadId: None,
                        agentId: None,
                        toolPreset: None,
                        branchName: None,
                        prNumber: None,
                        prUrl: None,
                        ciStatus: Some(Some(ci_status.clone())),
                        deployStatus: None,
                        storeStatus: None,
                        createdAt: None,
                        updatedAt: Some(Utc::now()),
                    })
                    .run(&sys_ctx)
                    .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                updated += 1;
            }

            (
                StatusCode::OK,
                Json(serde_json::json!({ "event": "workflow_run", "updated_cards": updated })),
            )
                .into_response()
        }
        "check_suite" => {
            let payload: GitHubCheckSuiteEvent = match serde_json::from_slice(&body) {
                Ok(p) => p,
                Err(e) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(serde_json::json!({ "error": format!("invalid check_suite payload: {e}") })),
                    )
                        .into_response();
                }
            };

            let pr_nums: Vec<i64> = payload
                .check_suite
                .pull_requests
                .iter()
                .map(|p| p.number)
                .collect();
            let cards = match find_matching_cards(
                &state.db,
                &sys_ctx,
                &payload.repository.full_name,
                payload.check_suite.head_branch.as_deref(),
                &pr_nums,
            )
            .await
            {
                Ok(c) => c,
                Err(resp) => return *resp,
            };

            let ci_status = if payload.check_suite.status == "completed" {
                payload
                    .check_suite
                    .conclusion
                    .unwrap_or_else(|| "completed".to_owned())
            } else {
                payload.check_suite.status
            };

            let mut updated = 0usize;
            for card in cards {
                if let Err(e) = state
                    .db
                    .board_card()
                    .update(card.id)
                    .set(UpdateBoardCardInput {
                        projectId: None,
                        title: None,
                        description: None,
                        column: None,
                        position: None,
                        threadId: None,
                        agentId: None,
                        toolPreset: None,
                        branchName: None,
                        prNumber: None,
                        prUrl: None,
                        ciStatus: Some(Some(ci_status.clone())),
                        deployStatus: None,
                        storeStatus: None,
                        createdAt: None,
                        updatedAt: Some(Utc::now()),
                    })
                    .run(&sys_ctx)
                    .await
                {
                    return (
                        StatusCode::INTERNAL_SERVER_ERROR,
                        Json(serde_json::json!({ "error": e.to_string() })),
                    )
                        .into_response();
                }
                updated += 1;
            }

            (
                StatusCode::OK,
                Json(serde_json::json!({ "event": "check_suite", "updated_cards": updated })),
            )
                .into_response()
        }
        other => (
            StatusCode::ACCEPTED,
            Json(serde_json::json!({ "event": other, "ignored": true })),
        )
            .into_response(),
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DeployWebhookPayload {
    #[serde(alias = "project_id")]
    pub project_id: Option<Uuid>,
    #[serde(alias = "repo_full_name")]
    pub repo_full_name: Option<String>,
    #[serde(alias = "card_id")]
    pub card_id: Option<Uuid>,
    #[serde(alias = "thread_id")]
    pub thread_id: Option<Uuid>,
    #[serde(alias = "branch_name")]
    pub branch_name: Option<String>,
    #[serde(alias = "deploy_status")]
    pub deploy_status: Option<String>,
    #[serde(alias = "store_status")]
    pub store_status: Option<String>,
    #[serde(alias = "deploy_url")]
    pub deploy_url: Option<String>,
    pub column: Option<BoardColumn>,
}

pub async fn handle_deploy_webhook(
    State(state): State<WebhookState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(secret) = state.deploy_secret.as_deref() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({ "error": "DEPLOY_WEBHOOK_SECRET is not configured" })),
        )
            .into_response();
    };

    let hmac_sig = headers
        .get("x-deploy-signature-256")
        .and_then(|v| v.to_str().ok());
    let auth_header = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok());

    if !verify_hmac_sha256(secret, &body, hmac_sig) && !verify_bearer_secret(secret, auth_header) {
        return (
            StatusCode::UNAUTHORIZED,
            Json(serde_json::json!({ "error": "invalid deploy webhook credentials" })),
        )
            .into_response();
    }

    let payload: DeployWebhookPayload = match serde_json::from_slice(&body) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(
                    serde_json::json!({ "error": format!("invalid deploy webhook payload: {e}") }),
                ),
            )
                .into_response();
        }
    };

    if payload.project_id.is_none()
        && payload.repo_full_name.is_none()
        && payload.card_id.is_none()
        && payload.thread_id.is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "error": "must provide projectId, repoFullName, cardId, or threadId"
            })),
        )
            .into_response();
    }

    let sys_ctx = SystemContext::for_service("deploy-webhook").into_context();

    // Resolve target project if projectId or repoFullName was given.
    let target_project = if let Some(pid) = payload.project_id {
        match state.db.project().find_unique(pid).run(&sys_ctx).await {
            Ok(Some(p)) => Some(p),
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": format!("project {pid} not found") })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else if let Some(repo) = &payload.repo_full_name {
        match state
            .db
            .project()
            .find_many()
            .where_(project::repoFullName().eq(repo.clone()))
            .run(&sys_ctx)
            .await
        {
            Ok(list) => match list.into_iter().next() {
                Some(p) => Some(p),
                None => {
                    return (
                        StatusCode::NOT_FOUND,
                        Json(serde_json::json!({ "error": format!("project for repo '{repo}' not found") })),
                    )
                        .into_response();
                }
            },
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else {
        None
    };

    let mut updated_project = false;
    if let (Some(proj), Some(url)) = (&target_project, &payload.deploy_url) {
        if let Err(e) = state
            .db
            .project()
            .update(proj.id)
            .set(UpdateProjectInput {
                name: None,
                slug: None,
                repoFullName: None,
                defaultBranch: None,
                storePreflightId: None,
                deployUrl: Some(Some(url.clone())),
                createdBy: None,
                createdAt: None,
            })
            .run(&sys_ctx)
            .await
        {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({ "error": e.to_string() })),
            )
                .into_response();
        }
        updated_project = true;
    }

    // Resolve target card(s).
    let cards: Vec<BoardCard> = if let Some(cid) = payload.card_id {
        match state.db.board_card().find_unique(cid).run(&sys_ctx).await {
            Ok(Some(c)) => vec![c],
            Ok(None) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": format!("card {cid} not found") })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else if let Some(tid) = payload.thread_id {
        match state
            .db
            .board_card()
            .find_many()
            .where_(board_card::threadId().eq(tid))
            .run(&sys_ctx)
            .await
        {
            Ok(list) if !list.is_empty() => list,
            Ok(_) => {
                return (
                    StatusCode::NOT_FOUND,
                    Json(serde_json::json!({ "error": format!("card with threadId {tid} not found") })),
                )
                    .into_response();
            }
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else if let (Some(proj), Some(branch)) = (&target_project, &payload.branch_name) {
        match state
            .db
            .board_card()
            .find_many()
            .where_(board_card::projectId().eq(proj.id))
            .run(&sys_ctx)
            .await
        {
            Ok(list) => list
                .into_iter()
                .filter(|c| c.branchName.as_deref() == Some(branch.as_str()))
                .collect(),
            Err(e) => {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
        }
    } else {
        Vec::new()
    };

    let mut updated_cards = 0usize;
    if payload.deploy_status.is_some() || payload.store_status.is_some() || payload.column.is_some()
    {
        for card in cards {
            if let Err(e) = state
                .db
                .board_card()
                .update(card.id)
                .set(UpdateBoardCardInput {
                    projectId: None,
                    title: None,
                    description: None,
                    column: payload.column,
                    position: None,
                    threadId: None,
                    agentId: None,
                    toolPreset: None,
                    branchName: None,
                    prNumber: None,
                    prUrl: None,
                    ciStatus: None,
                    deployStatus: payload.deploy_status.as_ref().map(|s| Some(s.clone())),
                    storeStatus: payload.store_status.as_ref().map(|s| Some(s.clone())),
                    createdAt: None,
                    updatedAt: Some(Utc::now()),
                })
                .run(&sys_ctx)
                .await
            {
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(serde_json::json!({ "error": e.to_string() })),
                )
                    .into_response();
            }
            updated_cards += 1;
        }
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "updated_project": updated_project,
            "updated_cards": updated_cards
        })),
    )
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sign(secret: &str, body: &[u8]) -> String {
        let mut mac = HmacSha256::new_from_slice(secret.as_bytes()).unwrap();
        mac.update(body);
        format!("sha256={}", hex::encode(mac.finalize().into_bytes()))
    }

    #[test]
    fn hmac_sha256_verification_is_strict() {
        let secret = "whsec_super_secret";
        let body = br#"{"action":"opened"}"#;
        let valid = sign(secret, body);

        assert!(verify_hmac_sha256(secret, body, Some(&valid)));
        assert!(!verify_hmac_sha256(
            secret,
            br#"{"action":"closed"}"#,
            Some(&valid)
        ));
        assert!(!verify_hmac_sha256("wrong", body, Some(&valid)));
        assert!(!verify_hmac_sha256(secret, body, None));
        assert!(!verify_hmac_sha256(secret, body, Some("deadbeef")));
        assert!(!verify_hmac_sha256(secret, body, Some("sha256=not-hex")));
    }

    #[test]
    fn pr_column_transitions_match_expected_lifecycle() {
        assert_eq!(
            next_column_for_pr(BoardColumn::backlog, "opened", false, true),
            BoardColumn::in_progress
        );
        assert_eq!(
            next_column_for_pr(BoardColumn::in_progress, "opened", false, false),
            BoardColumn::in_review
        );
        assert_eq!(
            next_column_for_pr(BoardColumn::in_review, "converted_to_draft", false, true),
            BoardColumn::in_progress
        );
        assert_eq!(
            next_column_for_pr(BoardColumn::in_review, "closed", true, false),
            BoardColumn::done
        );
        assert_eq!(
            next_column_for_pr(BoardColumn::in_review, "closed", false, false),
            BoardColumn::in_progress
        );
    }
}
