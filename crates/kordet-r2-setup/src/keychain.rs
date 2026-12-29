//! Error types and OS keychain credential storage for `kordet-r2-setup`.

use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use thiserror::Error;

pub type Result<T> = std::result::Result<T, SetupError>;

#[derive(Debug, Error)]
pub enum SetupError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),

    #[error("Cloudflare API error ({status}): {message}")]
    CloudflareApi { status: u16, message: String },

    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),

    #[error("TOML deserialize error: {0}")]
    TomlDe(#[from] toml::de::Error),

    #[error("TOML serialize error: {0}")]
    TomlSer(#[from] toml::ser::Error),

    #[error("keyring error: {0}")]
    Keyring(String),

    #[error("configuration error: {0}")]
    Config(String),
}

/// Service namespace used inside OS Keychain / Credential Manager / Secret Service.
pub const KEYCHAIN_SERVICE: &str = "mayank.kordet";

/// Abstraction over secret storage (OS keychain in production, mock/file fallback for headless CI).
pub trait CredentialStore: Send + Sync {
    fn set_secret(&self, account: &str, secret: &str) -> Result<()>;
    fn get_secret(&self, account: &str) -> Result<Option<String>>;
    fn delete_secret(&self, account: &str) -> Result<()>;
}

/// Production secret store backed by the native OS Keychain (macOS Keychain, Windows Credential
/// Manager, Linux Secret Service).
pub struct OsKeyringStore {
    service: String,
}

impl Default for OsKeyringStore {
    fn default() -> Self {
        Self::new(KEYCHAIN_SERVICE)
    }
}

impl OsKeyringStore {
    pub fn new(service: impl Into<String>) -> Self {
        Self {
            service: service.into(),
        }
    }
}

impl CredentialStore for OsKeyringStore {
    fn set_secret(&self, account: &str, secret: &str) -> Result<()> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| SetupError::Keyring(e.to_string()))?;
        entry
            .set_password(secret)
            .map_err(|e| SetupError::Keyring(e.to_string()))
    }

    fn get_secret(&self, account: &str) -> Result<Option<String>> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| SetupError::Keyring(e.to_string()))?;
        match entry.get_password() {
            Ok(pw) => Ok(Some(pw)),
            Err(keyring::Error::NoEntry) => Ok(None),
            Err(e) => Err(SetupError::Keyring(e.to_string())),
        }
    }

    fn delete_secret(&self, account: &str) -> Result<()> {
        let entry = keyring::Entry::new(&self.service, account)
            .map_err(|e| SetupError::Keyring(e.to_string()))?;
        match entry.delete_credential() {
            Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
            Err(e) => Err(SetupError::Keyring(e.to_string())),
        }
    }
}

/// Headless fallback secret store persisted in a `0600` JSON file when no OS keychain daemon runs.
pub struct FileCredentialStore {
    path: PathBuf,
}

impl FileCredentialStore {
    pub fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub fn default_path() -> PathBuf {
        if let Some(dirs) = directories::BaseDirs::new() {
            dirs.home_dir().join(".kordet").join("credentials.json")
        } else {
            PathBuf::from(".kordet/credentials.json")
        }
    }

    fn read_map(&self) -> Result<HashMap<String, String>> {
        if !self.path.exists() {
            return Ok(HashMap::new());
        }
        let raw = fs::read_to_string(&self.path)?;
        Ok(serde_json::from_str(&raw)?)
    }

    fn write_map(&self, map: &HashMap<String, String>) -> Result<()> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        let encoded = serde_json::to_string_pretty(map)?;
        fs::write(&self.path, encoded)?;
        set_owner_only_permissions(&self.path);
        Ok(())
    }
}

#[cfg(unix)]
fn set_owner_only_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn set_owner_only_permissions(_path: &Path) {}

impl CredentialStore for FileCredentialStore {
    fn set_secret(&self, account: &str, secret: &str) -> Result<()> {
        let mut map = self.read_map()?;
        map.insert(account.to_string(), secret.to_string());
        self.write_map(&map)
    }

    fn get_secret(&self, account: &str) -> Result<Option<String>> {
        Ok(self.read_map()?.get(account).cloned())
    }

    fn delete_secret(&self, account: &str) -> Result<()> {
        let mut map = self.read_map()?;
        map.remove(account);
        self.write_map(&map)
    }
}

/// Attempts OS Keychain first, falling back to a `0600` local credential file on headless Linux.
pub struct SmartCredentialStore {
    primary: OsKeyringStore,
    fallback: FileCredentialStore,
}

impl Default for SmartCredentialStore {
    fn default() -> Self {
        Self {
            primary: OsKeyringStore::default(),
            fallback: FileCredentialStore::new(FileCredentialStore::default_path()),
        }
    }
}

impl CredentialStore for SmartCredentialStore {
    fn set_secret(&self, account: &str, secret: &str) -> Result<()> {
        if self.primary.set_secret(account, secret).is_ok() {
            Ok(())
        } else {
            self.fallback.set_secret(account, secret)
        }
    }

    fn get_secret(&self, account: &str) -> Result<Option<String>> {
        match self.primary.get_secret(account) {
            Ok(Some(v)) => Ok(Some(v)),
            _ => self.fallback.get_secret(account),
        }
    }

    fn delete_secret(&self, account: &str) -> Result<()> {
        let _ = self.primary.delete_secret(account);
        self.fallback.delete_secret(account)
    }
}

/// In-memory credential store for unit and integration tests.
#[derive(Default, Clone)]
pub struct MemoryCredentialStore {
    map: Arc<Mutex<HashMap<String, String>>>,
}

impl CredentialStore for MemoryCredentialStore {
    fn set_secret(&self, account: &str, secret: &str) -> Result<()> {
        self.map
            .lock()
            .expect("memory store mutex poisoned")
            .insert(account.to_string(), secret.to_string());
        Ok(())
    }

    fn get_secret(&self, account: &str) -> Result<Option<String>> {
        Ok(self
            .map
            .lock()
            .expect("memory store mutex poisoned")
            .get(account)
            .cloned())
    }

    fn delete_secret(&self, account: &str) -> Result<()> {
        self.map
            .lock()
            .expect("memory store mutex poisoned")
            .remove(account);
        Ok(())
    }
}
