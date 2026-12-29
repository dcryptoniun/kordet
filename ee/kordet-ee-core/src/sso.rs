//! Self-hosted Enterprise SSO / OIDC configuration, PKCE S256 flow, real JWS/JWKS signature
//! verification (`EdDSA` / Ed25519 and `ES256` / P-256), and role mapping.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{
    Signature as EdSignature, Verifier as EdVerifier, VerifyingKey as EdVerifyingKey,
};
use jiff::Timestamp;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey as P256VerifyingKey};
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
    #[error("unsupported JWS algorithm '{0}' (allowed: EdDSA, ES256)")]
    UnsupportedAlgorithm(String),
    #[error("no matching JWK found for kid '{0}'")]
    UnknownKeyId(String),
    #[error("JWS signature verification failed")]
    InvalidSignature,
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

/// Minimal JWK Set representation (RFC 7517) for `EdDSA` (OKP/Ed25519) and `ES256` (EC/P-256).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct JwkSet {
    pub keys: Vec<Jwk>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Jwk {
    pub kty: String,
    #[serde(default)]
    pub crv: Option<String>,
    #[serde(default)]
    pub kid: Option<String>,
    #[serde(default)]
    pub alg: Option<String>,
    /// Base64url-encoded public key (`Ed25519` x coordinate or `P-256` x coordinate).
    #[serde(default)]
    pub x: Option<String>,
    /// Base64url-encoded `P-256` y coordinate (EC keys only).
    #[serde(default)]
    pub y: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct JwsHeader {
    alg: String,
    #[serde(default)]
    kid: Option<String>,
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

/// Verifies a JWT's cryptographic JWS signature against `jwks`, validates `iss`, `aud`, and `exp`,
/// and maps groups to an [`EnterpriseRole`]. Rejects `"none"` and unsupported algorithms.
pub fn verify_id_token_jwks(
    id_token_jwt: &str,
    jwks: &JwkSet,
    config: &OidcConfig,
    now_unix: Option<i64>,
) -> Result<(OidcClaims, EnterpriseRole), SsoError> {
    let segments: Vec<&str> = id_token_jwt.trim().split('.').collect();
    if segments.len() != 3 {
        return Err(SsoError::InvalidToken("expected 3 JWT segments".into()));
    }
    let header_bytes = URL_SAFE_NO_PAD
        .decode(segments[0])
        .map_err(|e| SsoError::InvalidToken(format!("invalid header base64url: {e}")))?;
    let header: JwsHeader = serde_json::from_slice(&header_bytes)
        .map_err(|e| SsoError::InvalidToken(format!("invalid header JSON: {e}")))?;

    let signing_input = format!("{}.{}", segments[0], segments[1]);
    let sig_bytes = URL_SAFE_NO_PAD
        .decode(segments[2])
        .map_err(|e| SsoError::InvalidToken(format!("invalid signature base64url: {e}")))?;

    let jwk = select_jwk(jwks, header.kid.as_deref(), &header.alg)?;

    match header.alg.as_str() {
        "EdDSA" => {
            if jwk.kty != "OKP" || jwk.crv.as_deref() != Some("Ed25519") {
                return Err(SsoError::InvalidToken(
                    "EdDSA requires OKP/Ed25519 JWK".into(),
                ));
            }
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| SsoError::InvalidToken("OKP JWK missing 'x'".into()))?;
            let x_raw = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|e| SsoError::InvalidToken(format!("invalid JWK x: {e}")))?;
            let pk_arr: [u8; 32] = x_raw
                .try_into()
                .map_err(|_| SsoError::InvalidToken("Ed25519 JWK x must be 32 bytes".into()))?;
            let sig_arr: [u8; 64] = sig_bytes
                .try_into()
                .map_err(|_| SsoError::InvalidToken("EdDSA signature must be 64 bytes".into()))?;
            let vk = EdVerifyingKey::from_bytes(&pk_arr)
                .map_err(|e| SsoError::InvalidToken(format!("invalid Ed25519 key: {e}")))?;
            vk.verify(signing_input.as_bytes(), &EdSignature::from_bytes(&sig_arr))
                .map_err(|_| SsoError::InvalidSignature)?;
        }
        "ES256" => {
            if jwk.kty != "EC" || jwk.crv.as_deref() != Some("P-256") {
                return Err(SsoError::InvalidToken("ES256 requires EC/P-256 JWK".into()));
            }
            let x_b64 = jwk
                .x
                .as_deref()
                .ok_or_else(|| SsoError::InvalidToken("EC JWK missing 'x'".into()))?;
            let y_b64 = jwk
                .y
                .as_deref()
                .ok_or_else(|| SsoError::InvalidToken("EC JWK missing 'y'".into()))?;
            let x_raw = URL_SAFE_NO_PAD
                .decode(x_b64)
                .map_err(|e| SsoError::InvalidToken(format!("invalid JWK x: {e}")))?;
            let y_raw = URL_SAFE_NO_PAD
                .decode(y_b64)
                .map_err(|e| SsoError::InvalidToken(format!("invalid JWK y: {e}")))?;
            if x_raw.len() != 32 || y_raw.len() != 32 {
                return Err(SsoError::InvalidToken(
                    "P-256 JWK x and y must each be 32 bytes".into(),
                ));
            }
            let mut sec1 = Vec::with_capacity(65);
            sec1.push(0x04);
            sec1.extend_from_slice(&x_raw);
            sec1.extend_from_slice(&y_raw);
            let vk = P256VerifyingKey::from_sec1_bytes(&sec1)
                .map_err(|e| SsoError::InvalidToken(format!("invalid P-256 key: {e}")))?;
            let sig = P256Signature::from_slice(&sig_bytes)
                .map_err(|e| SsoError::InvalidToken(format!("invalid ES256 signature: {e}")))?;
            vk.verify(signing_input.as_bytes(), &sig)
                .map_err(|_| SsoError::InvalidSignature)?;
        }
        other => return Err(SsoError::UnsupportedAlgorithm(other.to_string())),
    }

    validate_claims_and_map_role(id_token_jwt, config, now_unix)
}

fn select_jwk<'a>(jwks: &'a JwkSet, kid: Option<&str>, alg: &str) -> Result<&'a Jwk, SsoError> {
    if let Some(target_kid) = kid {
        return jwks
            .keys
            .iter()
            .find(|k| k.kid.as_deref() == Some(target_kid))
            .ok_or_else(|| SsoError::UnknownKeyId(target_kid.to_string()));
    }
    jwks.keys
        .iter()
        .find(|k| k.alg.as_deref().is_none_or(|a| a == alg))
        .ok_or_else(|| SsoError::UnknownKeyId("(missing kid)".into()))
}

/// Decodes and validates core OIDC claims (`iss`, `aud`, `exp`) and maps groups to a Kordet role.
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
    let now = now_unix.unwrap_or_else(|| Timestamp::now().as_second());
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
    use ed25519_dalek::{Signer, SigningKey};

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
    fn test_eddsa_jwks_signature_verification_and_alg_none_rejected() {
        let cfg = sample_cfg();
        let mut seed = [0u8; 32];
        rand::fill(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let jwks = JwkSet {
            keys: vec![Jwk {
                kty: "OKP".into(),
                crv: Some("Ed25519".into()),
                kid: Some("key-1".into()),
                alg: Some("EdDSA".into()),
                x: Some(URL_SAFE_NO_PAD.encode(sk.verifying_key().to_bytes())),
                y: None,
            }],
        };

        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"EdDSA","kid":"key-1"}"#);
        let claims = OidcClaims {
            iss: cfg.issuer.clone(),
            aud: cfg.client_id.clone(),
            sub: "u-1".into(),
            email: Some("lead@studio.example".into()),
            name: Some("Lead".into()),
            groups: vec!["kordet-admins".into()],
            exp: Timestamp::now().as_second() + 3600,
        };
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{hdr}.{payload}");
        let sig = sk.sign(signing_input.as_bytes());
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let (parsed, role) = verify_id_token_jwks(&jwt, &jwks, &cfg, None).unwrap();
        assert_eq!(parsed.sub, "u-1");
        assert_eq!(role, EnterpriseRole::Admin);

        // Tampered payload rejected.
        let bad = format!(
            "{hdr}.{}.{}",
            URL_SAFE_NO_PAD.encode(b"{}"),
            URL_SAFE_NO_PAD.encode(sig.to_bytes())
        );
        assert!(matches!(
            verify_id_token_jwks(&bad, &jwks, &cfg, None),
            Err(SsoError::InvalidSignature)
        ));

        // alg=none rejected immediately.
        let none_hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","kid":"key-1"}"#);
        let none_jwt = format!("{none_hdr}.{payload}.");
        assert!(matches!(
            verify_id_token_jwks(&none_jwt, &jwks, &cfg, None),
            Err(SsoError::UnsupportedAlgorithm(_))
        ));
    }

    #[test]
    fn test_es256_jwks_signature_verification() {
        use p256::ecdsa::{SigningKey as P256SigningKey, signature::Signer as _};
        let cfg = sample_cfg();
        let mut sk_bytes = [7u8; 32];
        sk_bytes[0] = 0x11;
        let sk = P256SigningKey::from_bytes((&sk_bytes).into()).unwrap();
        let pt = sk.verifying_key().to_sec1_point(false);

        let jwks = JwkSet {
            keys: vec![Jwk {
                kty: "EC".into(),
                crv: Some("P-256".into()),
                kid: Some("ec-1".into()),
                alg: Some("ES256".into()),
                x: Some(URL_SAFE_NO_PAD.encode(pt.x().unwrap())),
                y: Some(URL_SAFE_NO_PAD.encode(pt.y().unwrap())),
            }],
        };

        let hdr = URL_SAFE_NO_PAD.encode(br#"{"alg":"ES256","kid":"ec-1"}"#);
        let claims = OidcClaims {
            iss: cfg.issuer.clone(),
            aud: cfg.client_id.clone(),
            sub: "u-ec".into(),
            email: Some("artist@studio.example".into()),
            name: None,
            groups: vec!["vfx-artists".into()],
            exp: Timestamp::now().as_second() + 3600,
        };
        let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&claims).unwrap());
        let signing_input = format!("{hdr}.{payload}");
        let sig: P256Signature = sk.sign(signing_input.as_bytes());
        let jwt = format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()));

        let (parsed, role) = verify_id_token_jwks(&jwt, &jwks, &cfg, None).unwrap();
        assert_eq!(parsed.sub, "u-ec");
        assert_eq!(role, EnterpriseRole::Sender);
    }
}
