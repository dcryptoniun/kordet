//! **Kordet R2 Setup & Credential Management**
//!
//! Eliminates complex BYO-S3 configuration with a 60-second Cloudflare R2 wizard:
//! - Opens pre-scoped Cloudflare API token creation (`Account.Cloudflare R2 Storage:Edit`).
//! - Creates a dedicated Standard-storage bucket (`kordet-transfers-<shortid>`).
//! - Applies CORS policy for ranged uploads/downloads.
//! - Configures lifecycle auto-expiry (default 7d) and incomplete multipart abort (48h).
//! - Stores secrets in OS Keychain with `0600` headless fallback.

pub mod cloudflare;
pub mod config;
pub mod keychain;

pub use cloudflare::{
    CLOUDFLARE_API_BASE, CLOUDFLARE_TOKEN_SETUP_URL, CfAccount, ProvisionedBucket, R2SetupClient,
    derive_r2_s3_secret_from_token, generate_bucket_name, r2_s3_endpoint,
};
pub use config::{KordetConfig, ProviderKind, StorageProfile};
pub use keychain::{
    CredentialStore, FileCredentialStore, KEYCHAIN_SERVICE, MemoryCredentialStore, OsKeyringStore,
    Result, SetupError, SmartCredentialStore,
};
