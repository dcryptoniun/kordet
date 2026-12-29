//! Organization-wide security policies, quotas, and white-label branding.

use serde::{Deserialize, Serialize};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy violation: {0}")]
    Violation(String),
}

/// Organization policy enforced across Kordet Enterprise clients & self-hosted endpoints.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OrgPolicy {
    #[serde(default = "default_true")]
    pub require_encryption: bool,
    #[serde(default = "default_max_expiry_days")]
    pub max_expiry_days: u32,
    #[serde(default)]
    pub max_bandwidth_bps: Option<u64>,
    #[serde(default)]
    pub max_transfer_bytes: Option<u64>,
    #[serde(default)]
    pub allowed_endpoints: Vec<String>,
    #[serde(default)]
    pub allowed_buckets: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_max_expiry_days() -> u32 {
    30
}

impl Default for OrgPolicy {
    fn default() -> Self {
        Self {
            require_encryption: true,
            max_expiry_days: 30,
            max_bandwidth_bps: None,
            max_transfer_bytes: None,
            allowed_endpoints: Vec::new(),
            allowed_buckets: Vec::new(),
        }
    }
}

/// Parameters of a proposed transfer checked against [`OrgPolicy`].
#[derive(Debug, Clone)]
pub struct TransferPolicyCheck<'a> {
    pub encrypted: bool,
    pub expiry_days: u32,
    pub size_bytes: u64,
    pub endpoint: &'a str,
    pub bucket: &'a str,
}

impl OrgPolicy {
    /// Validates a proposed transfer against all active org policy guardrails.
    pub fn validate(&self, req: &TransferPolicyCheck<'_>) -> Result<(), PolicyError> {
        if self.require_encryption && !req.encrypted {
            return Err(PolicyError::Violation(
                "organization policy requires XChaCha20-Poly1305 encryption".into(),
            ));
        }
        if req.expiry_days > self.max_expiry_days {
            return Err(PolicyError::Violation(format!(
                "requested expiry {}d exceeds organization maximum {}d",
                req.expiry_days, self.max_expiry_days
            )));
        }
        if let Some(max_bytes) = self.max_transfer_bytes
            && req.size_bytes > max_bytes
        {
            return Err(PolicyError::Violation(format!(
                "transfer size {} bytes exceeds quota {} bytes",
                req.size_bytes, max_bytes
            )));
        }
        if !self.allowed_endpoints.is_empty()
            && !self
                .allowed_endpoints
                .iter()
                .any(|allowed| req.endpoint.eq_ignore_ascii_case(allowed))
        {
            return Err(PolicyError::Violation(format!(
                "endpoint '{}' is not in allowed_endpoints",
                req.endpoint
            )));
        }
        if !self.allowed_buckets.is_empty() && !self.allowed_buckets.iter().any(|b| b == req.bucket)
        {
            return Err(PolicyError::Violation(format!(
                "bucket '{}' is not in allowed_buckets",
                req.bucket
            )));
        }
        Ok(())
    }
}

/// White-label branding configuration for self-hosted Kordet Enterprise portals & desktop apps.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BrandingConfig {
    pub org_name: String,
    pub product_title: String,
    pub portal_domain: String,
    pub accent_hex: String,
    #[serde(default)]
    pub logo_path: Option<String>,
    #[serde(default)]
    pub support_email: Option<String>,
}

impl BrandingConfig {
    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.org_name.trim().is_empty() {
            return Err(PolicyError::Violation("org_name cannot be empty".into()));
        }
        let hex = self.accent_hex.trim().trim_start_matches('#');
        if hex.len() != 6 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(PolicyError::Violation(format!(
                "accent_hex '{}' must be #RRGGBB",
                self.accent_hex
            )));
        }
        if !self.portal_domain.starts_with("https://") {
            return Err(PolicyError::Violation(
                "portal_domain must use https://".into(),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_org_policy_enforces_encryption_expiry_and_allowlists() {
        let policy = OrgPolicy {
            require_encryption: true,
            max_expiry_days: 14,
            max_bandwidth_bps: Some(100_000_000),
            max_transfer_bytes: Some(5_000_000_000_000),
            allowed_endpoints: vec!["https://acct.r2.cloudflarestorage.com".into()],
            allowed_buckets: vec!["studio-prod".into()],
        };

        assert!(
            policy
                .validate(&TransferPolicyCheck {
                    encrypted: true,
                    expiry_days: 7,
                    size_bytes: 1000,
                    endpoint: "https://acct.r2.cloudflarestorage.com",
                    bucket: "studio-prod",
                })
                .is_ok()
        );
        assert!(
            policy
                .validate(&TransferPolicyCheck {
                    encrypted: false,
                    expiry_days: 7,
                    size_bytes: 1000,
                    endpoint: "https://acct.r2.cloudflarestorage.com",
                    bucket: "studio-prod",
                })
                .is_err()
        );
        assert!(
            policy
                .validate(&TransferPolicyCheck {
                    encrypted: true,
                    expiry_days: 30,
                    size_bytes: 1000,
                    endpoint: "https://acct.r2.cloudflarestorage.com",
                    bucket: "studio-prod",
                })
                .is_err()
        );
        assert!(
            policy
                .validate(&TransferPolicyCheck {
                    encrypted: true,
                    expiry_days: 7,
                    size_bytes: 1000,
                    endpoint: "https://evil.example.com",
                    bucket: "studio-prod",
                })
                .is_err()
        );
    }

    #[test]
    fn test_branding_validation() {
        let b = BrandingConfig {
            org_name: "PixelForge Studios".into(),
            product_title: "PixelForge Drop".into(),
            portal_domain: "https://drop.pixelforge.example".into(),
            accent_hex: "#E11D48".into(),
            logo_path: None,
            support_email: Some("it@pixelforge.example".into()),
        };
        assert!(b.validate().is_ok());
    }
}
