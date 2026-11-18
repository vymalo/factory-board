use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use authkestra::core::token::Claims;
use authkestra::resource::Guard;
use authkestra::resource::jwt::{Jwks, JwtStrategy, ValidationConfig};
use axum::http::{Request, header};
use cratestack::{
    AuthProvider, AuthRefusal, CratestackContext, CratestackError, RequestContext, Value,
};

#[derive(Debug, Clone)]
pub struct AuthSettings {
    pub issuer: Option<String>,
    pub jwks_url: Option<String>,
    pub static_jwks: Option<Jwks>,
    pub audiences: Vec<String>,
    pub require_kid: bool,
    pub leeway_secs: u64,
}

#[derive(Clone)]
pub struct BoardAuthProvider {
    guard: Arc<Guard<Claims>>,
    jwks_url: Option<String>,
    jwks_ready: Arc<AtomicBool>,
}

impl BoardAuthProvider {
    pub fn from_settings(settings: AuthSettings) -> Result<Self, String> {
        let mut builder = ValidationConfig::builder()
            .require_kid(settings.require_kid)
            .leeway(settings.leeway_secs);

        if let Some(issuer) = &settings.issuer {
            builder = builder.issuer(issuer);
        }

        if !settings.audiences.is_empty() {
            builder = builder.audiences(settings.audiences.iter().map(String::as_str));
        }

        let (jwks_url, initially_ready) = if let Some(static_jwks) = settings.static_jwks {
            builder = builder.static_jwks(static_jwks);
            (None, true)
        } else if let Some(jwks_url) = settings.jwks_url {
            builder = builder.jwks_url(&jwks_url);
            (Some(jwks_url), false)
        } else if let Some(issuer) = &settings.issuer {
            let derived = format!("{}/.well-known/jwks.json", issuer.trim_end_matches('/'));
            builder = builder.jwks_url(&derived);
            (Some(derived), false)
        } else {
            return Err(
                "OIDC authentication requires OIDC_JWKS_URL, OIDC_ISSUER, or static JWKS"
                    .to_owned(),
            );
        };

        let config = builder.build();
        let jwt_strategy = JwtStrategy::<Claims>::new(config);
        let guard = Arc::new(Guard::builder().strategy(jwt_strategy).build());

        Ok(Self {
            guard,
            jwks_url,
            jwks_ready: Arc::new(AtomicBool::new(initially_ready)),
        })
    }

    pub async fn check_readiness(&self) -> Result<(), String> {
        if self.jwks_ready.load(Ordering::Acquire) {
            return Ok(());
        }
        let Some(url) = &self.jwks_url else {
            self.jwks_ready.store(true, Ordering::Release);
            return Ok(());
        };
        let fetch = tokio::time::timeout(Duration::from_secs(3), Jwks::fetch(url)).await;
        match fetch {
            Ok(Ok(jwks)) if !jwks.keys.is_empty() => {
                self.jwks_ready.store(true, Ordering::Release);
                Ok(())
            }
            Ok(Ok(_)) => Err(format!("JWKS endpoint '{url}' returned zero keys")),
            Ok(Err(err)) => Err(format!("JWKS fetch from '{url}' failed: {err}")),
            Err(_) => Err(format!("JWKS fetch from '{url}' timed out")),
        }
    }
}

fn validate_idempotency_key(raw: &axum::http::HeaderValue) -> Result<String, CratestackError> {
    let key = raw.to_str().map_err(|_| {
        CratestackError::BadRequest("Idempotency-Key must be valid ASCII".to_owned())
    })?;
    if key.is_empty() || key.len() > 255 || !key.is_ascii() {
        return Err(CratestackError::BadRequest(
            "Idempotency-Key must be non-empty ASCII of at most 255 characters".to_owned(),
        ));
    }
    Ok(key.to_owned())
}

fn extract_roles(claims: &Claims) -> Vec<String> {
    let mut roles = Vec::new();
    if let Some(serde_json::Value::Array(arr)) = claims.extra.get("roles") {
        for item in arr {
            if let Some(role) = item.as_str() {
                roles.push(role.to_owned());
            }
        }
    }
    if roles.is_empty()
        && let Some(serde_json::Value::String(role)) = claims.extra.get("role")
    {
        roles.push(role.to_owned());
    }
    if roles.is_empty()
        && let Some(identity) = &claims.identity
        && let Some(role) = identity.attributes.get("role")
    {
        roles.push(role.clone());
    }
    roles
}

fn map_resource_refusal(refusal: authkestra::resource::ResourceRefusal) -> CratestackError {
    if refusal.status == 503 {
        return CratestackError::Unavailable(
            refusal
                .error_description
                .unwrap_or_else(|| "authentication verifier temporarily unavailable".to_owned()),
        );
    }
    if refusal.status >= 500 {
        let desc = refusal
            .error_description
            .as_deref()
            .unwrap_or(refusal.error.as_str());
        let desc_lower = desc.to_ascii_lowercase();

        // authkestra-resource 0.15.3 surfaces ValidationError::MissingKid and
        // ValidationError::KeyNotFound via ResourceRefusal::internal_error (status = 500).
        // Both are invalid client-supplied credentials and must return 401 Unauthorized.
        if refusal.status == 500
            && (desc_lower.contains("missing a 'kid' header")
                || desc_lower.contains("missing 'kid'")
                || desc_lower.contains("key not found")
                || desc_lower.contains("no matching key"))
        {
            return AuthRefusal::unauthenticated(desc.to_owned())
                .with_challenge("Bearer error=\"invalid_token\"")
                .with_member("error", Value::String("invalid_token".to_owned()))
                .into_error();
        }

        // Upstream JWKS / OIDC discovery HTTP/network errors surfaced via status 500
        // represent temporary verifier unavailability rather than an internal bug.
        if refusal.status == 500
            && (desc_lower.starts_with("http error:") || desc_lower.starts_with("discovery error:"))
        {
            return CratestackError::Unavailable(desc.to_owned());
        }

        return CratestackError::Internal(
            refusal
                .error_description
                .unwrap_or_else(|| "authentication internal error".to_owned()),
        );
    }

    let message = refusal
        .error_description
        .as_deref()
        .unwrap_or(refusal.error.as_str())
        .to_owned();
    let mut out = AuthRefusal::unauthenticated(message)
        .with_member("error", Value::String(refusal.error.clone()));
    if let Some(challenge) = refusal.www_authenticate() {
        out = out.with_challenge(challenge);
    }
    out.into_error()
}

impl AuthProvider for BoardAuthProvider {
    type Error = CratestackError;

    async fn authenticate(
        &self,
        request: &RequestContext<'_>,
    ) -> Result<CratestackContext, Self::Error> {
        let uri = match request.query {
            Some(q) if !q.is_empty() => format!("{}?{}", request.path, q),
            _ => request.path.to_owned(),
        };

        let mut req_builder = Request::builder().method(request.method).uri(&uri);
        if let Some(headers) = req_builder.headers_mut() {
            *headers = request.headers.clone();
        }
        let req = req_builder
            .body(())
            .map_err(|e| CratestackError::Internal(e.to_string()))?;
        let (parts, _) = req.into_parts();

        if !parts.headers.contains_key(header::AUTHORIZATION) {
            return Err(
                AuthRefusal::unauthenticated("Missing Authorization Bearer token")
                    .with_challenge("Bearer")
                    .with_member("error", Value::String("invalid_request".to_owned()))
                    .into_error(),
            );
        }

        let claims = match self.guard.authenticate_with_refusal(&parts).await {
            Ok(Some(claims)) => claims,
            Ok(None) => {
                return Err(AuthRefusal::unauthenticated(
                    "Unsupported or missing Bearer credential",
                )
                .with_challenge("Bearer error=\"invalid_token\"")
                .with_member("error", Value::String("invalid_token".to_owned()))
                .into_error());
            }
            Err(refusal) => {
                return Err(map_resource_refusal(refusal));
            }
        };

        self.jwks_ready.store(true, Ordering::Release);

        // Post-auth Idempotency-Key capture: ONLY inspected after JWT verification succeeds.
        let idempotency_key = request
            .headers
            .get("idempotency-key")
            .map(validate_idempotency_key)
            .transpose()?;

        let roles = extract_roles(&claims);
        let mut ctx_builder = CratestackContext::builder(claims.sub.clone())
            .roles(roles)
            .claim("sub", Value::String(claims.sub));

        if let Some(email) = claims
            .extra
            .get("email")
            .and_then(|v| v.as_str())
            .or_else(|| claims.identity.as_ref().and_then(|i| i.email.as_deref()))
        {
            ctx_builder = ctx_builder.claim("email", Value::String(email.to_owned()));
        }

        if let Some(key) = idempotency_key {
            ctx_builder = ctx_builder.claim("idempotency_key", Value::String(key));
        }

        Ok(ctx_builder.build())
    }
}

#[cfg(test)]
mod tests {
    use authkestra::resource::ResourceRefusal;
    use axum::http::StatusCode;

    use super::map_resource_refusal;

    #[test]
    fn map_resource_refusal_maps_missing_and_unknown_kid_to_401() {
        let missing_kid = ResourceRefusal::internal_error(
            "Token is missing a 'kid' header, which is required by this JWKS cache's strict validation policy",
        );
        let err = map_resource_refusal(missing_kid);
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);

        let key_not_found = ResourceRefusal::internal_error("Key not found in JWKS");
        let err = map_resource_refusal(key_not_found);
        assert_eq!(err.status_code(), StatusCode::UNAUTHORIZED);
    }

    #[test]
    fn map_resource_refusal_maps_jwks_http_to_503_and_preserves_real_500() {
        let http_err = ResourceRefusal::internal_error("HTTP error: error sending request for url");
        let err = map_resource_refusal(http_err);
        assert_eq!(err.status_code(), StatusCode::SERVICE_UNAVAILABLE);

        let unexpected = ResourceRefusal::internal_error("unexpected state machine failure");
        let err = map_resource_refusal(unexpected);
        assert_eq!(err.status_code(), StatusCode::INTERNAL_SERVER_ERROR);
    }
}
