use chrono::Utc;
use cratestack::{CratestackContext, CratestackError};
use uuid::Uuid;

use crate::cratestack_schema::inputs::{
    CreateBoardCardInput, CreateProjectInput, CreateStorePreflightInput, UpdateBoardCardInput,
    UpdateProjectInput, UpdateStorePreflightInput,
};
use crate::cratestack_schema::procedures as p;
use crate::cratestack_schema::{
    BoardCard, BoardColumn, Cratestack, DeleteCardResult, Project, StorePreflight, store_preflight,
};
use crate::idempotency::execute_idempotent;

#[derive(Clone, Default)]
pub struct BoardProcedures;

impl p::ProcedureRegistry for BoardProcedures {
    async fn create_project(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::create_project::Args,
        _authorized: p::create_project::Authorized,
    ) -> Result<Project, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "createProject",
            &idempotency_args,
            || async move {
                let subject = ctx
                    .subject()
                    .ok_or_else(|| {
                        CratestackError::Forbidden("authenticated subject required".to_owned())
                    })?
                    .into_owned();

                let project_id = Uuid::now_v7();
                let created = db
                    .project()
                    .create(CreateProjectInput {
                        id: project_id,
                        name: input.name,
                        slug: input.slug,
                        repoFullName: input.repoFullName,
                        storePreflightId: None,
                        deployUrl: input.deployUrl,
                        createdBy: subject,
                    })
                    .run(ctx)
                    .await?;

                if let Some(branch) = input.defaultBranch
                    && branch != created.defaultBranch
                {
                    return db
                        .project()
                        .update(project_id)
                        .set(UpdateProjectInput {
                            name: None,
                            slug: None,
                            repoFullName: None,
                            defaultBranch: Some(branch),
                            storePreflightId: None,
                            deployUrl: None,
                            createdBy: None,
                            createdAt: None,
                        })
                        .run(ctx)
                        .await;
                }

                Ok(created)
            },
        )
        .await
    }

    async fn upsert_store_preflight(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::upsert_store_preflight::Args,
        _authorized: p::upsert_store_preflight::Authorized,
    ) -> Result<StorePreflight, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "upsertStorePreflight",
            &idempotency_args,
            || async move {
                let project = db
                    .project()
                    .find_unique(input.projectId)
                    .run(ctx)
                    .await?
                    .ok_or_else(|| {
                        CratestackError::NotFound(format!("project {} not found", input.projectId))
                    })?;

                let existing = db
                    .store_preflight()
                    .find_many()
                    .where_(store_preflight::projectId().eq(project.id))
                    .run(ctx)
                    .await?;

                let verified_at =
                    if input.playAppCreated && input.ascAppCreated && input.signingReady {
                        Some(Utc::now())
                    } else {
                        None
                    };

                let preflight = if let Some(current) = existing.into_iter().next() {
                    db.store_preflight()
                        .update(current.id)
                        .set(UpdateStorePreflightInput {
                            projectId: None,
                            androidPackageName: Some(input.androidPackageName),
                            iosBundleId: Some(input.iosBundleId),
                            playAppCreated: Some(input.playAppCreated),
                            ascAppCreated: Some(input.ascAppCreated),
                            signingReady: Some(input.signingReady),
                            verifiedAt: Some(verified_at),
                        })
                        .run(ctx)
                        .await?
                } else {
                    let preflight_id = Uuid::now_v7();
                    let created = db
                        .store_preflight()
                        .create(CreateStorePreflightInput {
                            id: preflight_id,
                            projectId: project.id,
                            androidPackageName: input.androidPackageName,
                            iosBundleId: input.iosBundleId,
                            verifiedAt: verified_at,
                        })
                        .run(ctx)
                        .await?;

                    if input.playAppCreated || input.ascAppCreated || input.signingReady {
                        db.store_preflight()
                            .update(preflight_id)
                            .set(UpdateStorePreflightInput {
                                projectId: None,
                                androidPackageName: None,
                                iosBundleId: None,
                                playAppCreated: Some(input.playAppCreated),
                                ascAppCreated: Some(input.ascAppCreated),
                                signingReady: Some(input.signingReady),
                                verifiedAt: None,
                            })
                            .run(ctx)
                            .await?
                    } else {
                        created
                    }
                };

                if project.storePreflightId != Some(preflight.id) {
                    db.project()
                        .update(project.id)
                        .set(UpdateProjectInput {
                            name: None,
                            slug: None,
                            repoFullName: None,
                            defaultBranch: None,
                            storePreflightId: Some(Some(preflight.id)),
                            deployUrl: None,
                            createdBy: None,
                            createdAt: None,
                        })
                        .run(ctx)
                        .await?;
                }

                Ok(preflight)
            },
        )
        .await
    }

    async fn create_card(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::create_card::Args,
        _authorized: p::create_card::Authorized,
    ) -> Result<BoardCard, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "createCard",
            &idempotency_args,
            || async move {
                let _project = db
                    .project()
                    .find_unique(input.projectId)
                    .run(ctx)
                    .await?
                    .ok_or_else(|| {
                        CratestackError::NotFound(format!("project {} not found", input.projectId))
                    })?;

                // Explicitly generate UUIDv7 in Rust for both id and 1:1 orchestrator thread_id.
                let card_id = Uuid::now_v7();
                let thread_id = Uuid::now_v7();

                let created = db
                    .board_card()
                    .create(CreateBoardCardInput {
                        id: card_id,
                        projectId: input.projectId,
                        title: input.title,
                        threadId: thread_id,
                        agentId: input.agentId,
                        toolPreset: input.toolPreset,
                        branchName: input.branchName,
                        prNumber: None,
                        prUrl: None,
                        ciStatus: None,
                        deployStatus: None,
                        storeStatus: None,
                    })
                    .run(ctx)
                    .await?;

                let needs_desc = input.description.as_deref().is_some_and(|d| !d.is_empty());
                let needs_col = input.column.is_some_and(|c| c != BoardColumn::backlog);
                let needs_pos = input.position.is_some_and(|p| p != 0);

                if needs_desc || needs_col || needs_pos {
                    return db
                        .board_card()
                        .update(card_id)
                        .set(UpdateBoardCardInput {
                            projectId: None,
                            title: None,
                            description: input.description,
                            column: input.column,
                            position: input.position,
                            threadId: None,
                            agentId: None,
                            toolPreset: None,
                            branchName: None,
                            prNumber: None,
                            prUrl: None,
                            ciStatus: None,
                            deployStatus: None,
                            storeStatus: None,
                            createdAt: None,
                            updatedAt: None,
                        })
                        .run(ctx)
                        .await;
                }

                Ok(created)
            },
        )
        .await
    }

    async fn update_card(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::update_card::Args,
        _authorized: p::update_card::Authorized,
    ) -> Result<BoardCard, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "updateCard",
            &idempotency_args,
            || async move {
                let _existing = db
                    .board_card()
                    .find_unique(input.id)
                    .run(ctx)
                    .await?
                    .ok_or_else(|| {
                        CratestackError::NotFound(format!("card {} not found", input.id))
                    })?;

                db.board_card()
                    .update(input.id)
                    .set(UpdateBoardCardInput {
                        projectId: None,
                        title: input.title,
                        description: input.description,
                        column: input.column,
                        position: input.position,
                        threadId: None,
                        agentId: input.agentId,
                        toolPreset: input.toolPreset.map(Some),
                        branchName: input.branchName.map(Some),
                        prNumber: input.prNumber.map(Some),
                        prUrl: input.prUrl.map(Some),
                        ciStatus: input.ciStatus.map(Some),
                        deployStatus: input.deployStatus.map(Some),
                        storeStatus: input.storeStatus.map(Some),
                        createdAt: None,
                        updatedAt: Some(Utc::now()),
                    })
                    .run(ctx)
                    .await
            },
        )
        .await
    }

    async fn move_card(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::move_card::Args,
        _authorized: p::move_card::Authorized,
    ) -> Result<BoardCard, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "moveCard",
            &idempotency_args,
            || async move {
                let _existing = db
                    .board_card()
                    .find_unique(input.id)
                    .run(ctx)
                    .await?
                    .ok_or_else(|| {
                        CratestackError::NotFound(format!("card {} not found", input.id))
                    })?;

                db.board_card()
                    .update(input.id)
                    .set(UpdateBoardCardInput {
                        projectId: None,
                        title: None,
                        description: None,
                        column: Some(input.column),
                        position: Some(input.position),
                        threadId: None,
                        agentId: None,
                        toolPreset: None,
                        branchName: None,
                        prNumber: None,
                        prUrl: None,
                        ciStatus: None,
                        deployStatus: None,
                        storeStatus: None,
                        createdAt: None,
                        updatedAt: Some(Utc::now()),
                    })
                    .run(ctx)
                    .await
            },
        )
        .await
    }

    async fn delete_card(
        &self,
        db: &Cratestack,
        ctx: &CratestackContext,
        args: p::delete_card::Args,
        _authorized: p::delete_card::Authorized,
    ) -> Result<DeleteCardResult, CratestackError> {
        let input = args.args;
        let idempotency_args = input.clone();
        execute_idempotent(
            db.pool(),
            ctx,
            "deleteCard",
            &idempotency_args,
            || async move {
                let _existing = db
                    .board_card()
                    .find_unique(input.id)
                    .run(ctx)
                    .await?
                    .ok_or_else(|| {
                        CratestackError::NotFound(format!("card {} not found", input.id))
                    })?;

                db.board_card().delete(input.id).run(ctx).await?;
                Ok(DeleteCardResult {
                    deleted: true,
                    id: input.id,
                })
            },
        )
        .await
    }
}
