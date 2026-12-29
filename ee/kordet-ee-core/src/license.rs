//! Offline Ed25519-signed commercial license verification for Kordet Enterprise.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use jiff::{SignedDuration, Timestamp};
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const LICENSE_PREFIX: &str = "KRD-EE";
pub const DEFAULT_GRACE_DAYS: i64 = 14;

#[derive(Debug, Error)]
pub enum LicenseError {
    #[error("malformed license token: {0}")]
    Malformed(String),
    #[error("invalid public key: {0}")]
    InvalidKey(String),
    #[error("invalid cryptographic signature")]
    InvalidSignature,
    #[error("license expired on {0}")]
    Expired(Timestamp),
    #[error("seat limit exceeded: active={active}, max={max}")]
    SeatLimitExceeded { active: u32, max: u32 },
    #[error("feature '{0}' is not enabled by this license")]
    FeatureNotLicensed(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnterpriseTier {
    SelfHostedTeam,
    SelfHostedEnterprise,
    StudioAnnual,
}

/// Signed payload inside a Kordet Enterprise license envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicensePayload {
    pub license_id: String,
    pub org_name: String,
    pub tier: EnterpriseTier,
    pub max_seats: u32,
    pub issued_at: Timestamp,
    pub expires_at: Timestamp,
    pub features: Vec<String>,
}

/// Issues a signed `KRD-EE.<payload_b64>.<sig_b64>` commercial license token.
pub fn sign_license(
    payload: &LicensePayload,
    signing_key: &SigningKey,
) -> Result<String, LicenseError> {
    let json = serde_json::to_vec(payload).map_err(|e| LicenseError::Malformed(e.to_string()))?;
    let payload_b64 = URL_SAFE_NO_PAD.encode(&json);
    let sig: Signature = signing_key.sign(payload_b64.as_bytes());
    let sig_b64 = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    Ok(format!("{LICENSE_PREFIX}.{payload_b64}.{sig_b64}"))
}

/// Verifies an offline Ed25519 commercial license token against `pubkey_bytes`.
pub fn verify_license(
    token: &str,
    pubkey_bytes: &[u8; 32],
    now: Timestamp,
    grace_days: i64,
) -> Result<LicensePayload, LicenseError> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != LICENSE_PREFIX {
        return Err(LicenseError::Malformed(
            "expected KRD-EE.<payload>.<signature>".into(),
        ));
    }
    let payload_b64 = parts[1];
    let sig_raw = URL_SAFE_NO_PAD
        .decode(parts[2])
        .map_err(|e| LicenseError::Malformed(format!("invalid signature encoding: {e}")))?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| LicenseError::Malformed("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&sig_arr);

    let verifying_key = VerifyingKey::from_bytes(pubkey_bytes)
        .map_err(|e| LicenseError::InvalidKey(e.to_string()))?;
    verifying_key
        .verify(payload_b64.as_bytes(), &sig)
        .map_err(|_| LicenseError::InvalidSignature)?;

    let payload_json = URL_SAFE_NO_PAD
        .decode(payload_b64)
        .map_err(|e| LicenseError::Malformed(format!("invalid payload encoding: {e}")))?;
    let payload: LicensePayload = serde_json::from_slice(&payload_json)
        .map_err(|e| LicenseError::Malformed(format!("invalid payload JSON: {e}")))?;

    let deadline = payload
        .expires_at
        .checked_add(SignedDuration::from_hours(grace_days.max(0) * 24))
        .unwrap_or(payload.expires_at);
    if now > deadline {
        return Err(LicenseError::Expired(payload.expires_at));
    }
    Ok(payload)
}

/// Parses a license payload WITHOUT verifying its signature (for inspection/debugging only).
pub fn inspect_license_unverified(token: &str) -> Result<LicensePayload, LicenseError> {
    let parts: Vec<&str> = token.trim().split('.').collect();
    if parts.len() != 3 || parts[0] != LICENSE_PREFIX {
        return Err(LicenseError::Malformed(
            "expected KRD-EE.<payload>.<signature>".into(),
        ));
    }
    let payload_json = URL_SAFE_NO_PAD
        .decode(parts[1])
        .map_err(|e| LicenseError::Malformed(format!("invalid payload encoding: {e}")))?;
    serde_json::from_slice(&payload_json)
        .map_err(|e| LicenseError::Malformed(format!("invalid payload JSON: {e}")))
}

impl LicensePayload {
    pub fn check_seat_quota(&self, active_seats: u32) -> Result<(), LicenseError> {
        if active_seats > self.max_seats {
            return Err(LicenseError::SeatLimitExceeded {
                active: active_seats,
                max: self.max_seats,
            });
        }
        Ok(())
    }

    pub fn require_feature(&self, feature: &str) -> Result<(), LicenseError> {
        if self.features.iter().any(|f| f == "*" || f == feature) {
            Ok(())
        } else {
            Err(LicenseError::FeatureNotLicensed(feature.to_string()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify_and_tamper_rejection() {
        let mut seed = [0u8; 32];
        rand::fill(&mut seed);
        let sk = SigningKey::from_bytes(&seed);
        let pk = sk.verifying_key().to_bytes();

        let now = Timestamp::now();
        let payload = LicensePayload {
            license_id: "lic-001".into(),
            org_name: "Acme VFX".into(),
            tier: EnterpriseTier::SelfHostedEnterprise,
            max_seats: 25,
            issued_at: now,
            expires_at: now
                .checked_add(SignedDuration::from_hours(365 * 24))
                .unwrap(),
            features: vec!["sso".into(), "audit_log".into(), "branding".into()],
        };
        let token = sign_license(&payload, &sk).unwrap();
        let verified = verify_license(&token, &pk, now, DEFAULT_GRACE_DAYS).unwrap();
        assert_eq!(verified.org_name, "Acme VFX");
        verified.check_seat_quota(25).unwrap();
        assert!(verified.check_seat_quota(26).is_err());
        verified.require_feature("sso").unwrap();
        assert!(verified.require_feature("unknown").is_err());

        // Expired past grace period fails.
        let future = now
            .checked_add(SignedDuration::from_hours(400 * 24))
            .unwrap();
        assert!(verify_license(&token, &pk, future, 14).is_err());

        // Tampered payload fails signature check.
        let mut broken = token.clone();
        broken.push('A');
        assert!(verify_license(&broken, &pk, now, 14).is_err());
    }
}
