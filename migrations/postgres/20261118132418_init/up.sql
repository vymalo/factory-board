CREATE TABLE board_cards (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '',
    board_column TEXT NOT NULL DEFAULT 'backlog',
    position BIGINT NOT NULL DEFAULT 0,
    thread_id UUID NOT NULL,
    agent_id TEXT NOT NULL,
    tool_preset TEXT,
    branch_name TEXT,
    pr_number BIGINT,
    pr_url TEXT,
    ci_status TEXT,
    deploy_status TEXT,
    store_status TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (id)
);

CREATE TABLE projects (
    id UUID NOT NULL,
    name TEXT NOT NULL,
    slug TEXT NOT NULL,
    repo_full_name TEXT NOT NULL,
    default_branch TEXT NOT NULL DEFAULT 'main',
    store_preflight_id UUID,
    deploy_url TEXT,
    created_by TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (id)
);

CREATE TABLE store_preflights (
    id UUID NOT NULL,
    project_id UUID NOT NULL,
    android_package_name TEXT NOT NULL,
    ios_bundle_id TEXT NOT NULL,
    play_app_created BOOLEAN NOT NULL DEFAULT false,
    asc_app_created BOOLEAN NOT NULL DEFAULT false,
    signing_ready BOOLEAN NOT NULL DEFAULT false,
    verified_at TIMESTAMPTZ,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX board_cards_thread_id_key ON board_cards (thread_id);

CREATE UNIQUE INDEX projects_slug_key ON projects (slug);

CREATE UNIQUE INDEX store_preflights_project_id_key ON store_preflights (project_id);

ALTER TABLE board_cards ADD CONSTRAINT board_cards_board_column_enum_check CHECK (board_column IN ('backlog', 'ready', 'in_progress', 'in_review', 'done'));

ALTER TABLE board_cards ADD CONSTRAINT board_cards_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE;

ALTER TABLE store_preflights ADD CONSTRAINT store_preflights_project_id_fkey FOREIGN KEY (project_id) REFERENCES projects (id) ON DELETE CASCADE;

