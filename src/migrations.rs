use cratestack::{Migration, PgPoolConfig, sqlx::PgPool};
use include_dir::{Dir, include_dir};

static POSTGRES_MIGRATIONS_DIR: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/migrations/postgres");

pub fn load_postgres_migrations() -> Result<Vec<Migration>, String> {
    let mut dirs: Vec<_> = POSTGRES_MIGRATIONS_DIR.dirs().collect();
    dirs.sort_by_key(|d| d.path().to_string_lossy().to_string());

    let mut migrations = Vec::with_capacity(dirs.len());
    for dir in dirs {
        let id = dir
            .path()
            .file_name()
            .and_then(|n| n.to_str())
            .ok_or_else(|| format!("invalid migration dir name: {:?}", dir.path()))?
            .to_owned();

        let up = dir
            .get_file(dir.path().join("up.sql"))
            .and_then(|f| f.contents_utf8())
            .ok_or_else(|| format!("migration '{id}' is missing UTF-8 up.sql"))?
            .to_owned();

        let up_pre = dir
            .get_file(dir.path().join("up_pre.sql"))
            .and_then(|f| f.contents_utf8())
            .map(ToOwned::to_owned);

        let down = dir
            .get_file(dir.path().join("down.sql"))
            .and_then(|f| f.contents_utf8())
            .map(ToOwned::to_owned);

        migrations.push(Migration {
            id: id.clone(),
            description: format!("migration {id}"),
            up_pre,
            up,
            down,
        });
    }

    Ok(migrations)
}

pub async fn connect_and_migrate(database_url: &str) -> Result<PgPool, String> {
    let pool = PgPoolConfig::from_url(database_url)
        .map_err(|e| format!("invalid DATABASE_URL: {e}"))?
        .connect()
        .await
        .map_err(|e| format!("failed to connect to Postgres: {e}"))?;

    let migrations = load_postgres_migrations()?;
    let applied = cratestack::apply_pending(&pool, &migrations)
        .await
        .map_err(|e| format!("startup migrations failed: {e}"))?;

    if applied.is_empty() {
        tracing::info!("database migrations up to date");
    } else {
        tracing::info!(?applied, "applied startup database migrations");
    }

    Ok(pool)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_migrations_include_board_column_and_idempotency() {
        let migrations = load_postgres_migrations().expect("load embedded migrations");
        assert!(
            migrations.len() >= 2,
            "expected at least init and post_auth_idempotency migrations, got {}",
            migrations.len()
        );
        let all_up: String = migrations
            .iter()
            .map(|m| m.up.as_str())
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            all_up.contains("board_column TEXT NOT NULL DEFAULT 'backlog'"),
            "board_cards must map column -> board_column"
        );
        assert!(
            all_up.contains("CREATE TABLE post_auth_idempotency"),
            "post_auth_idempotency table migration must be present"
        );
    }
}
