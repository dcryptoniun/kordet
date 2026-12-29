//! Kordet TOML configuration and S3-compatible provider profiles.

use crate::keychain::{CredentialStore, Result, SetupError};
use directories::ProjectDirs;
use kordet_core::StorageConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

/// Supported object storage providers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProviderKind {
    CloudflareR2,
    BackblazeB2,
    AwsS3,
    Minio,
    Wasabi,
    CustomS3,
}

impl ProviderKind {
    pub fn display_name(&self) -> &'static str {
        match self {
            Self::CloudflareR2 => "Cloudflare R2",
            Self::BackblazeB2 => "Backblaze B2",
            Self::AwsS3 => "AWS S3",
            Self::Minio => "MinIO",
            Self::Wasabi => "Wasabi",
            Self::CustomS3 => "Custom S3-Compatible",
        }
    }
}

/// Named storage profile (secrets live in OS Keychain, never in plaintext TOML).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StorageProfile {
    pub name: String,
    pub provider: ProviderKind,
    pub endpoint: String,
    pub region: String,
    pub bucket: String,
    pub access_key_id: String,
    #[serde(default = "default_true")]
    pub force_path_style: bool,
    #[serde(default = "default_expiry_days")]
    pub default_expiry_days: u32,
    #[serde(default = "default_abort_hours")]
    pub abort_incomplete_hours: u32,
    #[serde(default)]
    pub portal_base_url: Option<String>,
    #[serde(default)]
    pub account_id: Option<String>,
}

fn default_true() -> bool {
    true
}
fn default_expiry_days() -> u32 {
    7
}
fn default_abort_hours() -> u32 {
    48
}

/// Top-level user configuration persisted to `~/.config/kordet/config.toml`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KordetConfig {
    pub active_profile: Option<String>,
    #[serde(default = "default_theme")]
    pub theme: String,
    #[serde(default = "default_encrypt")]
    pub default_encrypt: bool,
    #[serde(default = "default_concurrency")]
    pub default_concurrency: usize,
    #[serde(default)]
    pub profiles: BTreeMap<String, StorageProfile>,
}

fn default_theme() -> String {
    "kordet-obsidian".into()
}
fn default_encrypt() -> bool {
    true
}
fn default_concurrency() -> usize {
    8
}

impl Default for KordetConfig {
    fn default() -> Self {
        Self {
            active_profile: None,
            theme: default_theme(),
            default_encrypt: default_encrypt(),
            default_concurrency: default_concurrency(),
            profiles: BTreeMap::new(),
        }
    }
}

impl KordetConfig {
    /// Returns the OS-appropriate config file path (`~/.config/kordet/config.toml` on Linux).
    pub fn default_path() -> PathBuf {
        if let Some(proj) = ProjectDirs::from("com", "mayank", "kordet") {
            proj.config_dir().join("config.toml")
        } else {
            PathBuf::from(".kordet/config.toml")
        }
    }

    /// Loads config from disk, returning `Default` if the file does not exist yet.
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        let raw = fs::read_to_string(path)?;
        Ok(toml::from_str(&raw)?)
    }

    /// Saves config atomically to disk.
    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = toml::to_string_pretty(self)?;
        let tmp = path.with_extension("toml.tmp");
        fs::write(&tmp, encoded)?;
        fs::rename(&tmp, path)?;
        Ok(())
    }

    /// Returns the currently active profile, if configured.
    pub fn active(&self) -> Option<&StorageProfile> {
        self.active_profile
            .as_deref()
            .and_then(|name| self.profiles.get(name))
    }

    /// Keychain account identifier for a profile's secret access key.
    pub fn secret_account_key(profile_name: &str) -> String {
        format!("profile:{profile_name}:secret_access_key")
    }

    /// Registers a profile and stores its `secret_access_key` securely in the credential store.
    pub fn add_profile(
        &mut self,
        profile: StorageProfile,
        secret_access_key: &str,
        creds: &dyn CredentialStore,
        make_active: bool,
    ) -> Result<()> {
        creds.set_secret(&Self::secret_account_key(&profile.name), secret_access_key)?;
        if make_active || self.active_profile.is_none() {
            self.active_profile = Some(profile.name.clone());
        }
        self.profiles.insert(profile.name.clone(), profile);
        Ok(())
    }

    /// Resolves a profile (active by default) + keychain secret into a `kordet_core::StorageConfig`.
    pub fn resolve_storage_config(
        &self,
        profile_name: Option<&str>,
        creds: &dyn CredentialStore,
    ) -> Result<StorageConfig> {
        let name = profile_name
            .or(self.active_profile.as_deref())
            .ok_or_else(|| {
                SetupError::Config("no active storage profile; run `kordet init`".into())
            })?;
        let profile = self
            .profiles
            .get(name)
            .ok_or_else(|| SetupError::Config(format!("storage profile '{name}' not found")))?;
        let secret = creds
            .get_secret(&Self::secret_account_key(name))?
            .ok_or_else(|| {
                SetupError::Config(format!(
                    "missing secret_access_key in keychain for profile '{name}'; re-run `kordet init`"
                ))
            })?;
        Ok(StorageConfig {
            endpoint: profile.endpoint.clone(),
            region: profile.region.clone(),
            bucket: profile.bucket.clone(),
            access_key_id: profile.access_key_id.clone(),
            secret_access_key: secret,
            force_path_style: profile.force_path_style,
            portal_base_url: profile.portal_base_url.clone(),
        })
    }
}
