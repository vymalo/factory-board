use std::net::SocketAddr;

#[derive(Debug, Clone)]
pub struct BoardConfig {
    pub listen_addr: SocketAddr,
    pub database_url: String,
    pub oidc_issuer: Option<String>,
    pub oidc_jwks_url: Option<String>,
    pub oidc_audiences: Vec<String>,
    pub oidc_require_kid: bool,
    pub github_webhook_secret: Option<String>,
    pub deploy_webhook_secret: Option<String>,
}

impl BoardConfig {
    pub fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    pub fn from_lookup<F>(lookup: F) -> Result<Self, String>
    where
        F: Fn(&str) -> Option<String>,
    {
        let listen_addr = match lookup("LISTEN_ADDR") {
            Some(raw) if !raw.trim().is_empty() => raw
                .parse::<SocketAddr>()
                .map_err(|e| format!("invalid LISTEN_ADDR '{raw}': {e}"))?,
            _ => {
                let port = lookup("PORT")
                    .filter(|s| !s.trim().is_empty())
                    .unwrap_or_else(|| "8090".to_owned());
                format!("0.0.0.0:{port}")
                    .parse::<SocketAddr>()
                    .map_err(|e| format!("invalid PORT '{port}': {e}"))?
            }
        };

        let database_url =
            lookup("DATABASE_URL").ok_or_else(|| "DATABASE_URL must be set".to_owned())?;
        if database_url.trim().is_empty() {
            return Err("DATABASE_URL must not be empty".to_owned());
        }

        let oidc_issuer = lookup("OIDC_ISSUER")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let oidc_jwks_url = lookup("OIDC_JWKS_URL")
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());

        let oidc_audiences = lookup("OIDC_AUDIENCE")
            .map(|raw| {
                raw.split(',')
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned)
                    .collect()
            })
            .unwrap_or_default();

        let oidc_require_kid = lookup("OIDC_REQUIRE_KID")
            .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes"))
            .unwrap_or(true);

        let github_webhook_secret = lookup("GITHUB_WEBHOOK_SECRET").filter(|s| !s.is_empty());

        let deploy_webhook_secret = lookup("DEPLOY_WEBHOOK_SECRET").filter(|s| !s.is_empty());

        Ok(Self {
            listen_addr,
            database_url,
            oidc_issuer,
            oidc_jwks_url,
            oidc_audiences,
            oidc_require_kid,
            github_webhook_secret,
            deploy_webhook_secret,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    #[test]
    fn config_parses_defaults_and_audiences() {
        let env = HashMap::from([
            (
                "DATABASE_URL",
                "postgres://postgres:postgres@127.0.0.1:5432/board",
            ),
            ("OIDC_ISSUER", "http://mock-oidc:8080"),
            ("OIDC_AUDIENCE", "dev-chat, factory-web"),
            ("OIDC_REQUIRE_KID", "false"),
        ]);
        let cfg = BoardConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(
            cfg.listen_addr,
            "0.0.0.0:8090".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(cfg.oidc_audiences, vec!["dev-chat", "factory-web"]);
        assert!(!cfg.oidc_require_kid);
    }

    #[test]
    fn config_rejects_missing_database_url() {
        let env: HashMap<&str, &str> = HashMap::new();
        let err = BoardConfig::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap_err();
        assert!(err.contains("DATABASE_URL"));
    }
}
