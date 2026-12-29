//! Kordet Enterprise self-hosted administration CLI (`kordet-ee-admin`).

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use jiff::Timestamp;
use kordet_ee_core::{
    AuditAction, BrandingConfig, DEFAULT_GRACE_DAYS, JwkSet, OidcConfig, OrgPolicy,
    TransferPolicyCheck, append_audit_event, build_pkce_auth_request, export_audit_ndjson,
    inspect_license_unverified, render_branded_receiver_html, verify_audit_chain,
    verify_id_token_jwks, verify_license,
};
use std::fs;
use std::path::PathBuf;

#[derive(Debug, Parser)]
#[command(
    name = "kordet-ee-admin",
    version,
    about = "Self-hosted administration CLI for Kordet Enterprise (Commercial License)."
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Inspect, verify, or generate keys for offline Ed25519-signed license tokens.
    License {
        #[command(subcommand)]
        action: LicenseCmd,
    },
    /// Append, verify, or export tamper-evident BLAKE3 hash-chained audit logs.
    Audit {
        #[command(subcommand)]
        action: AuditCmd,
    },
    /// Validate a proposed transfer against an organization policy TOML file.
    PolicyCheck {
        policy_toml: PathBuf,
        #[arg(long)]
        encrypted: bool,
        #[arg(long)]
        expiry_days: u32,
        #[arg(long, default_value_t = 0)]
        size_bytes: u64,
        #[arg(long)]
        endpoint: String,
        #[arg(long)]
        bucket: String,
    },
    /// Render a white-label branded receiver portal HTML page from a branding TOML file.
    BrandPortal {
        branding_toml: PathBuf,
        transfer_id: String,
    },
    /// OIDC/SSO helpers (PKCE generation and EdDSA/ES256 JWKS verification).
    Sso {
        #[command(subcommand)]
        action: SsoCmd,
    },
}

#[derive(Debug, Subcommand)]
enum LicenseCmd {
    Inspect {
        token: String,
    },
    Verify {
        token: String,
        #[arg(long)]
        pubkey_hex: String,
    },
    Keygen,
}

#[derive(Debug, Subcommand)]
enum AuditCmd {
    Verify {
        log_path: PathBuf,
    },
    ExportNdjson {
        log_path: PathBuf,
    },
    Append {
        log_path: PathBuf,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        action: String,
        #[arg(long)]
        resource: String,
    },
}

#[derive(Debug, Subcommand)]
enum SsoCmd {
    Pkce {
        oidc_json: PathBuf,
    },
    VerifyJwt {
        jwt: String,
        #[arg(long)]
        oidc_json: PathBuf,
        #[arg(long)]
        jwks_json: PathBuf,
    },
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();
    match cli.command {
        Commands::License { action } => match action {
            LicenseCmd::Inspect { token } => {
                let payload = inspect_license_unverified(&token)?;
                println!("{}", serde_json::to_string_pretty(&payload)?);
            }
            LicenseCmd::Verify { token, pubkey_hex } => {
                let raw = hex::decode(pubkey_hex.trim())?;
                let pk: [u8; 32] = raw
                    .try_into()
                    .map_err(|_| "pubkey_hex must decode to exactly 32 bytes")?;
                let payload = verify_license(&token, &pk, Timestamp::now(), DEFAULT_GRACE_DAYS)?;
                println!(
                    "VALID license for '{}' (tier={:?}, max_seats={}, expires={})",
                    payload.org_name, payload.tier, payload.max_seats, payload.expires_at
                );
            }
            LicenseCmd::Keygen => {
                let mut seed = [0u8; 32];
                rand::fill(&mut seed);
                let sk = SigningKey::from_bytes(&seed);
                println!(
                    "{}",
                    serde_json::json!({
                        "seed_hex": hex::encode(seed),
                        "pubkey_hex": hex::encode(sk.verifying_key().to_bytes()),
                    })
                );
            }
        },
        Commands::Audit { action } => match action {
            AuditCmd::Verify { log_path } => {
                let count = verify_audit_chain(&log_path)?;
                println!(
                    "OK: verified {count} hash-chained audit entries in {}",
                    log_path.display()
                );
            }
            AuditCmd::ExportNdjson { log_path } => {
                print!("{}", export_audit_ndjson(&log_path)?);
            }
            AuditCmd::Append {
                log_path,
                actor,
                action,
                resource,
            } => {
                let act = match action.as_str() {
                    "transfer_started" => AuditAction::TransferStarted,
                    "transfer_completed" => AuditAction::TransferCompleted,
                    "transfer_downloaded" => AuditAction::TransferDownloaded,
                    "transfer_purged" => AuditAction::TransferPurged,
                    "policy_updated" => AuditAction::PolicyUpdated,
                    "policy_violation" => AuditAction::PolicyViolation,
                    "sso_login" => AuditAction::SsoLogin,
                    "license_activated" => AuditAction::LicenseActivated,
                    "seat_assigned" => AuditAction::SeatAssigned,
                    other => return Err(format!("unknown audit action '{other}'").into()),
                };
                let entry =
                    append_audit_event(&log_path, &actor, act, &resource, serde_json::json!({}))?;
                println!("{}", serde_json::to_string_pretty(&entry)?);
            }
        },
        Commands::PolicyCheck {
            policy_toml,
            encrypted,
            expiry_days,
            size_bytes,
            endpoint,
            bucket,
        } => {
            let raw = fs::read_to_string(&policy_toml)?;
            let policy: OrgPolicy = toml::from_str(&raw)?;
            policy.validate(&TransferPolicyCheck {
                encrypted,
                expiry_days,
                size_bytes,
                endpoint: &endpoint,
                bucket: &bucket,
            })?;
            println!("POLICY CHECK: ALLOWED");
        }
        Commands::BrandPortal {
            branding_toml,
            transfer_id,
        } => {
            let raw = fs::read_to_string(&branding_toml)?;
            let branding: BrandingConfig = toml::from_str(&raw)?;
            print!("{}", render_branded_receiver_html(&transfer_id, &branding)?);
        }
        Commands::Sso { action } => match action {
            SsoCmd::Pkce { oidc_json } => {
                let raw = fs::read_to_string(&oidc_json)?;
                let cfg: OidcConfig = serde_json::from_str(&raw)?;
                let req = build_pkce_auth_request(&cfg)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "authorization_url": req.authorization_url,
                        "state": req.state,
                        "code_challenge": req.code_challenge,
                    })
                );
            }
            SsoCmd::VerifyJwt {
                jwt,
                oidc_json,
                jwks_json,
            } => {
                let cfg: OidcConfig = serde_json::from_str(&fs::read_to_string(&oidc_json)?)?;
                let jwks: JwkSet = serde_json::from_str(&fs::read_to_string(&jwks_json)?)?;
                let (claims, role) = verify_id_token_jwks(&jwt, &jwks, &cfg, None)?;
                println!(
                    "{}",
                    serde_json::json!({
                        "valid": true,
                        "sub": claims.sub,
                        "email": claims.email,
                        "role": role,
                    })
                );
            }
        },
    }
    Ok(())
}
