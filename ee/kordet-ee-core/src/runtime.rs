//! Enterprise runtime guard (`EnterpriseGuard`) enforcing commercial license quotas, org policies,
//! tamper-evident audit logging, and white-label branded receiver portal rendering.

use crate::audit::{AuditAction, AuditEntry, AuditError, append_audit_event};
use crate::license::{LicenseError, LicensePayload};
use crate::policy::{BrandingConfig, OrgPolicy, PolicyError, TransferPolicyCheck};
use std::path::{Path, PathBuf};
use thiserror::Error;

#[derive(Debug, Error)]
pub enum GuardError {
    #[error(transparent)]
    License(#[from] LicenseError),
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Audit(#[from] AuditError),
}

/// Runtime enforcement wrapper around self-hosted Kordet Enterprise operations.
pub struct EnterpriseGuard {
    license: LicensePayload,
    policy: OrgPolicy,
    audit_log_path: PathBuf,
    active_seats: u32,
}

impl EnterpriseGuard {
    pub fn new(
        license: LicensePayload,
        policy: OrgPolicy,
        audit_log_path: impl AsRef<Path>,
        active_seats: u32,
    ) -> Self {
        Self {
            license,
            policy,
            audit_log_path: audit_log_path.as_ref().to_path_buf(),
            active_seats,
        }
    }

    /// Validates seat quota + org policy before starting a transfer, logging either
    /// `TransferStarted` or `PolicyViolation` to the hash-chained audit log.
    pub fn authorize_transfer(
        &self,
        actor: &str,
        transfer_id: &str,
        check: &TransferPolicyCheck<'_>,
    ) -> Result<AuditEntry, GuardError> {
        if let Err(err) = self.license.check_seat_quota(self.active_seats) {
            let _ = append_audit_event(
                &self.audit_log_path,
                actor,
                AuditAction::PolicyViolation,
                transfer_id,
                serde_json::json!({ "reason": err.to_string() }),
            );
            return Err(err.into());
        }
        if let Err(err) = self.policy.validate(check) {
            let _ = append_audit_event(
                &self.audit_log_path,
                actor,
                AuditAction::PolicyViolation,
                transfer_id,
                serde_json::json!({ "reason": err.to_string() }),
            );
            return Err(err.into());
        }
        Ok(append_audit_event(
            &self.audit_log_path,
            actor,
            AuditAction::TransferStarted,
            transfer_id,
            serde_json::json!({
                "encrypted": check.encrypted,
                "expiry_days": check.expiry_days,
                "size_bytes": check.size_bytes,
                "bucket": check.bucket,
            }),
        )?)
    }

    /// Records a completed upload event into the hash-chained audit log.
    pub fn record_completed(
        &self,
        actor: &str,
        transfer_id: &str,
        merkle_root: &str,
    ) -> Result<AuditEntry, GuardError> {
        Ok(append_audit_event(
            &self.audit_log_path,
            actor,
            AuditAction::TransferCompleted,
            transfer_id,
            serde_json::json!({ "merkle_root": merkle_root }),
        )?)
    }

    /// Records a verified download event into the hash-chained audit log.
    pub fn record_downloaded(
        &self,
        actor: &str,
        transfer_id: &str,
    ) -> Result<AuditEntry, GuardError> {
        Ok(append_audit_event(
            &self.audit_log_path,
            actor,
            AuditAction::TransferDownloaded,
            transfer_id,
            serde_json::json!({}),
        )?)
    }

    /// Records an immediate object purge into the hash-chained audit log.
    pub fn record_purged(&self, actor: &str, transfer_id: &str) -> Result<AuditEntry, GuardError> {
        Ok(append_audit_event(
            &self.audit_log_path,
            actor,
            AuditAction::TransferPurged,
            transfer_id,
            serde_json::json!({}),
        )?)
    }
}

/// Renders a white-label branded receiver portal HTML page for a self-hosted Enterprise org.
///
/// The `#k=` decryption key stays strictly inside `window.location.hash` on the client.
pub fn render_branded_receiver_html(
    transfer_id: &str,
    branding: &BrandingConfig,
) -> Result<String, PolicyError> {
    branding.validate()?;
    let safe_id = escape_html(transfer_id);
    let safe_org = escape_html(&branding.org_name);
    let safe_title = escape_html(&branding.product_title);
    let safe_domain = escape_html(branding.portal_domain.trim_end_matches('/'));
    let safe_accent = escape_html(&branding.accent_hex);
    let support_html = branding
        .support_email
        .as_deref()
        .map(|e| {
            format!(
                r#"<p class="support">Need help? Contact {}</p>"#,
                escape_html(e)
            )
        })
        .unwrap_or_default();
    let logo_html = branding
        .logo_path
        .as_deref()
        .map(|l| {
            format!(
                r#"<img class="logo" src="{}" alt="{safe_org}" />"#,
                escape_html(l)
            )
        })
        .unwrap_or_default();

    Ok(format!(
        r#"<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <meta name="referrer" content="no-referrer" />
  <title>{safe_title} · {safe_id}</title>
  <style>
    body {{ margin:0; min-height:100vh; display:grid; place-items:center; background:#0E1014; color:#F3F4F6; font-family:Inter,system-ui,sans-serif; padding:24px; }}
    .card {{ width:100%; max-width:620px; background:#161920; border:1px solid #262B36; border-radius:16px; padding:32px; }}
    .logo {{ height:36px; margin-bottom:14px; }}
    .org {{ color:{safe_accent}; font-size:12px; font-weight:700; letter-spacing:.08em; text-transform:uppercase; }}
    .btn {{ display:inline-block; background:{safe_accent}; color:#0E1014; font-weight:700; padding:12px 18px; border-radius:10px; text-decoration:none; margin-top:16px; }}
    pre {{ background:#0B0D11; border:1px solid #262B36; border-radius:10px; padding:12px; overflow:auto; font-size:12px; }}
    .support {{ color:#9CA3AF; font-size:12px; margin-top:16px; }}
  </style>
</head>
<body>
  <main class="card">
    {logo_html}
    <div class="org">{safe_org}</div>
    <h1>{safe_title}</h1>
    <p>Encrypted zero-knowledge transfer <code>{safe_id}</code>. Keys stay strictly in your browser URL fragment.</p>
    <a id="open-app" class="btn" href="kordet://t/{safe_id}">Open in Desktop App</a>
    <pre id="cli">kordet get "{safe_domain}/t/{safe_id}" -o ./received</pre>
    {support_html}
  </main>
  <script>
    (function () {{
      var h = window.location.hash || "";
      document.getElementById("open-app").href = "kordet://t/{safe_id}" + h;
      document.getElementById("cli").textContent = 'kordet get "' + window.location.href + '" -o ./received';
    }})();
  </script>
</body>
</html>"#
    ))
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::verify_audit_chain;
    use crate::license::EnterpriseTier;
    use jiff::{SignedDuration, Timestamp};

    #[test]
    fn test_enterprise_guard_enforces_and_audits() {
        let dir = tempfile::tempdir().unwrap();
        let audit_path = dir.path().join("ee-audit.jsonl");
        let now = Timestamp::now();
        let license = LicensePayload {
            license_id: "lic-ee".into(),
            org_name: "PixelForge".into(),
            tier: EnterpriseTier::SelfHostedEnterprise,
            max_seats: 10,
            issued_at: now,
            expires_at: now
                .checked_add(SignedDuration::from_hours(30 * 24))
                .unwrap(),
            features: vec!["*".into()],
        };
        let guard = EnterpriseGuard::new(license, OrgPolicy::default(), &audit_path, 5);

        // Allowed transfer writes TransferStarted.
        guard
            .authorize_transfer(
                "alice@pixelforge.test",
                "tx-ok",
                &TransferPolicyCheck {
                    encrypted: true,
                    expiry_days: 7,
                    size_bytes: 5000,
                    endpoint: "https://acct.r2.cloudflarestorage.com",
                    bucket: "studio-prod",
                },
            )
            .unwrap();
        guard
            .record_completed("alice@pixelforge.test", "tx-ok", "abcd1234")
            .unwrap();

        // Unencrypted transfer violates policy and records PolicyViolation.
        let denied = guard.authorize_transfer(
            "bob@pixelforge.test",
            "tx-bad",
            &TransferPolicyCheck {
                encrypted: false,
                expiry_days: 7,
                size_bytes: 5000,
                endpoint: "https://acct.r2.cloudflarestorage.com",
                bucket: "studio-prod",
            },
        );
        assert!(denied.is_err());
        assert_eq!(verify_audit_chain(&audit_path).unwrap(), 3);
    }

    #[test]
    fn test_branded_receiver_html() {
        let html = render_branded_receiver_html(
            "tx-brand-1",
            &BrandingConfig {
                org_name: "PixelForge Studios".into(),
                product_title: "PixelForge Drop".into(),
                portal_domain: "https://drop.pixelforge.example".into(),
                accent_hex: "#E11D48".into(),
                logo_path: None,
                support_email: Some("it@pixelforge.example".into()),
            },
        )
        .unwrap();
        assert!(html.contains("PixelForge Studios"));
        assert!(html.contains("#E11D48"));
        assert!(html.contains("no-referrer"));
    }
}
