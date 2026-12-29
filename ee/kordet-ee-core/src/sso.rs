//! Self-hosted Enterprise SSO / OIDC configuration, PKCE S256 flow, and role mapping.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
use url::Url;

#[derive(Debug, Error)]
pub enum SsoError {
    #[error("invalid OIDC configuration: {0}")]
    Config(String),
    #[error("invalid ID token: {0}")]
    InvalidToken(String),
    #[error("OIDC token expired")]
    TokenExpired,
    #[error("audience or issuer mismatch: {0}")]
    ClaimsMismatch(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterpriseRole {
    Admin,
    Sender,
    Viewer,
}

/// Self-hosted OIDC provider settings (Okta, Entra ID, Keycloak, Authentik, Google Workspace).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcConfig {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default = "default_scopes")]
    pub scopes: Vec<String>,
    #[serde(default)]
    pub admin_groups: Vec<String>,
    #[serde(default)]
    pub sender_groups: Vec<String>,
}

fn default_scopes() -> Vec<String> {
    vec![
        "openid".into(),
        "email".into(),
        "profile".into(),
        "groups".into(),
    ]
}

/// Generated PKCE S256 authorization request parameters.
#[derive(Debug, Clone)]
pub struct PkceAuthRequest {
    pub authorization_url: String,
    pub code_verifier: String,
    pub code_challenge: String,
    pub state: String,
}

/// Parsed identity claims extracted from an OIDC ID token.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OidcClaims {
    pub iss: String,
    pub aud: String,
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub groups: Vec<String>,
    pub exp: i64,
}

/// Generates a PKCE S256 verifier, challenge, CSRF state, and OIDC authorization URL.
pub fn build_pkce_auth_request(config: &OidcConfig) -> Result<PkceAuthRequest, SsoError> {
    let mut verifier_bytes = [0u8; 32];
    rand::fill(&mut verifier_bytes);
    let code_verifier = URL_SAFE_NO_PAD.encode(verifier_bytes);

    let challenge_digest = Sha256::digest(code_verifier.as_bytes());
    let code_challenge = URL_SAFE_NO_PAD.encode(challenge_digest);

    let mut state_bytes = [0u8; 16];
    rand::fill(&mut state_bytes);
    let state = URL_SAFE_NO_PAD.encode(state_bytes);

    let mut url = Url::parse(&config.authorization_endpoint)
        .map_err(|e| SsoError::Config(format!("invalid authorization_endpoint: {e}")))?;
    let scope = config.scopes.join(" ");
    url.query_pairs_mut()
        .append_pair("response_type", "code")
        .append_pair("client_id", &config.client_id)
        .append_pair("redirect_uri", &config.redirect_uri)
        .append_pair("scope", &scope)
        .append_pair("state", &state)
        .append_pair("code_challenge", &code_challenge)
        .append_pair("code_challenge_method", "S256");

    Ok(PkceAuthRequest {
        authorization_url: url.to_string(),
        code_verifier,
        code_challenge,
        state,
    })
}

/// Decodes and validates core OIDC claims (`iss`, `aud`, `exp`) and maps groups to a Kordet role.
///
/// NOTE: Production deployments MUST verify the JWS signature against the IdP's JWKS before
/// invoking claim-based role mapping.
pub fn validate_claims_and_map_role(
    id_token_jwt: &str,
    config: &OidcConfig,
    now_unix: Option<i64>,
) -> Result<(OidcClaims, EnterpriseRole), SsoError> {
    let segments: Vec<&str> = id_token_jwt.trim().split('.').collect();
    if segments.len() != 3 {
        return Err(SsoError::InvalidToken("expected 3 JWT segments".into()));
    }
    let payload_bytes = URL_SAFE_NO_PAD
        .decode(segments[1])
        .map_err(|e| SsoError::InvalidToken(format!("invalid base64url payload: {e}")))?;
    let claims: OidcClaims = serde_json::from_slice(&payload_bytes)
        .map_err(|e| SsoError::InvalidToken(format!("invalid claims JSON: {e}")))?;

    if claims.iss.trim_end_matches('/') != config.issuer.trim_end_matches('/') {
        return Err(SsoError::ClaimsMismatch(format!(
            "issuer '{}' != expected '{}'",
            claims.iss, config.issuer
        )));
    }
    if claims.aud != config.client_id {
        return Err(SsoError::ClaimsMismatch(format!(
            "audience '{}' != client_id '{}'",
            claims.aud, config.client_id
        )));
    }
    let now = now_unix.unwrap_or_else(|| Utc::now().timestamp());
    if claims.exp <= now {
        return Err(SsoError::TokenExpired);
    }

    let role = if claims
        .groups
        .iter()
        .any(|g| config.admin_groups.iter().any(|ag| ag == g))
    {
        EnterpriseRole::Admin
    } else if config.sender_groups.is_empty()
        || claims
            .groups
            .iter()
            .any(|g| config.sender_groups.iter().any(|sg| sg == g))
    {
        EnterpriseRole::Sender
    } else {
        EnterpriseRole::Viewer
    };

    Ok((claims, role))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_cfg() -> OidcConfig {
        OidcConfig {
            issuer: "https://idp.studio.example".into(),
            authorization_endpoint: "https://idp.studio.example/authorize".into(),
            token_endpoint: "https://idp.studio.example/token".into(),
            client_id: "kordet-desktop".into(),
            redirect_uri: "kordet://sso/callback".into(),
            scopes: default_scopes(),
            admin_groups: vec!["kordet-admins".into()],
            sender_groups: vec!["vfx-artists".into()],
        }
    }

    #[test]
    fn test_pkce_request_contains_s256_challenge() {
        let req = build_pkce_auth_request(&sample_cfg()).unwrap();
        assert!(req.authorization_url.contains("code_challenge_method=S256"));
        assert!(req.authorization_url.contains(&req.code_challenge));
        assert!(req.code_verifier.len() >= 43);
    }

    #[test]
    fn test_claims_validation_and_role_mapping() {
        let cfg = sample_cfg();
        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"RS256"}"#);
        let claims = OidcClaims {
            iss: cfg.issuer.clone(),
            aud: cfg.client_id.clone(),
            sub: "u-1".into(),
            email: Some("lead@studio.example".into()),
            name: Some("Lead".into()),
            groups: vec!["kordet-admins".into()],
            exp: Utc::now().timestamp() + 3600,
        };
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let jwt = format!("{hdr}.{payload}.sig");

        let (parsed, role) = validate_claims_and_map_role(&jwt, &cfg, None).unwrap();
        assert_eq!(parsed.sub, "u-1");
        assert_eq!(role, EnterpriseRole::Admin);
    }
}
