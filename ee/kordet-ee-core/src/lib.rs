//! **Kordet Enterprise Core (`kordet-ee-core`)**
//!
//! Proprietary Phase 2 self-hosted enterprise modules (see `ee/LICENSE`).
//! Completely isolated from the AGPL-3.0-only Community Edition workspace under `crates/`.

pub mod audit;
pub mod license;
pub mod policy;
pub mod runtime;
pub mod sso;

pub use audit::{
    AuditAction, AuditEntry, AuditError, append_audit_event, export_audit_ndjson,
    verify_audit_chain,
};
pub use license::{
    DEFAULT_GRACE_DAYS, EnterpriseTier, LICENSE_PREFIX, LicenseError, LicensePayload,
    inspect_license_unverified, sign_license, verify_license,
};
pub use policy::{BrandingConfig, OrgPolicy, PolicyError, TransferPolicyCheck};
pub use runtime::{EnterpriseGuard, GuardError, render_branded_receiver_html};
pub use sso::{
    EnterpriseRole, Jwk, JwkSet, OidcClaims, OidcConfig, PkceAuthRequest, SsoError,
    build_pkce_auth_request, validate_claims_and_map_role, verify_id_token_jwks,
};
