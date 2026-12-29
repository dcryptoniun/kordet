//! Crash-safe SQLite WAL state database (`~/.kordet/state.db`) for resumable transfers.

use crate::error::Result;
use chrono::{DateTime, Utc};
use directories::BaseDirs;
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

/// Persistent transfer lifecycle state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferStatus {
    Pending,
    InProgress,
    Paused,
    Completed,
    Failed,
    Purged,
}

impl TransferStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::InProgress => "in_progress",
            Self::Paused => "paused",
            Self::Completed => "completed",
            Self::Failed => "failed",
            Self::Purged => "purged",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "in_progress" => Self::InProgress,
            "paused" => Self::Paused,
            "completed" => Self::Completed,
            "failed" => Self::Failed,
            "purged" => Self::Purged,
            _ => Self::Pending,
        }
    }
}

/// Direction of a tracked transfer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferDirection {
    Upload,
    Download,
}

impl TransferDirection {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::Download => "download",
        }
    }

    pub fn from_db(s: &str) -> Self {
        match s {
            "download" => Self::Download,
            _ => Self::Upload,
        }
    }
}

/// Persisted record for an upload or download session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransferRecord {
    pub transfer_id: String,
    pub direction: TransferDirection,
    pub source_path: String,
    pub source_name: String,
    pub is_archive: bool,
    pub bucket: String,
    pub endpoint: String,
    pub payload_key: String,
    pub upload_id: Option<String>,
    pub encrypted: bool,
    /// Optional base64url key stored locally only for sender convenience when generating links.
    pub key_b64: Option<String>,
    pub share_link: Option<String>,
    pub chunk_size: u64,
    pub total_plaintext_bytes: u64,
    pub total_ciphertext_bytes: u64,
    pub total_parts: u32,
    pub completed_parts: u32,
    pub completed_bytes: u64,
    pub merkle_root: Option<String>,
    pub status: TransferStatus,
    pub last_error: Option<String>,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

/// Persisted checkpoint for one completed part (`part_number`, `ETag`, `blake3_hash`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CompletedPartRow {
    pub transfer_id: String,
    pub part_number: u32,
    pub plaintext_offset: u64,
    pub plaintext_len: u64,
    pub ciphertext_offset: u64,
    pub ciphertext_len: u64,
    pub etag: String,
    pub blake3_hash: String,
    pub wire_blake3_hash: String,
    pub completed_at: DateTime<Utc>,
}

/// Thread-safe handle to Kordet's local SQLite WAL checkpoint store.
#[derive(Clone)]
pub struct StateStore {
    conn: Arc<Mutex<Connection>>,
    path: Option<PathBuf>,
}

impl StateStore {
    /// Returns the default state database path (`~/.kordet/state.db`).
    pub fn default_path() -> PathBuf {
        if let Some(dirs) = BaseDirs::new() {
            dirs.home_dir().join(".kordet").join("state.db")
        } else {
            PathBuf::from(".kordet/state.db")
        }
    }

    /// Opens (or creates) the SQLite WAL database at `path`.
    pub fn open(path: &Path) -> Result<Self> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(path)?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: Some(path.to_path_buf()),
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Opens an in-memory SQLite database (useful for tests).
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        let store = Self {
            conn: Arc::new(Mutex::new(conn)),
            path: None,
        };
        store.init_schema()?;
        Ok(store)
    }

    /// Returns the path of the opened SQLite file, if backed by disk.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    fn init_schema(&self) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute_batch(
            "
            PRAGMA journal_mode = WAL;
            PRAGMA synchronous = FULL;
            PRAGMA foreign_keys = ON;

            CREATE TABLE IF NOT EXISTS transfers (
                transfer_id TEXT PRIMARY KEY,
                direction TEXT NOT NULL,
                source_path TEXT NOT NULL,
                source_name TEXT NOT NULL,
                is_archive INTEGER NOT NULL DEFAULT 0,
                bucket TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                payload_key TEXT NOT NULL,
                upload_id TEXT,
                encrypted INTEGER NOT NULL DEFAULT 1,
                key_b64 TEXT,
                share_link TEXT,
                chunk_size INTEGER NOT NULL,
                total_plaintext_bytes INTEGER NOT NULL,
                total_ciphertext_bytes INTEGER NOT NULL,
                total_parts INTEGER NOT NULL,
                merkle_root TEXT,
                status TEXT NOT NULL,
                last_error TEXT,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS parts (
                transfer_id TEXT NOT NULL,
                part_number INTEGER NOT NULL,
                plaintext_offset INTEGER NOT NULL,
                plaintext_len INTEGER NOT NULL,
                ciphertext_offset INTEGER NOT NULL,
                ciphertext_len INTEGER NOT NULL,
                etag TEXT NOT NULL,
                blake3_hash TEXT NOT NULL,
                wire_blake3_hash TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                PRIMARY KEY (transfer_id, part_number),
                FOREIGN KEY (transfer_id) REFERENCES transfers(transfer_id) ON DELETE CASCADE
            );

            CREATE INDEX IF NOT EXISTS idx_transfers_updated ON transfers(updated_at DESC);
            ",
        )?;
        Ok(())
    }

    /// Inserts or replaces a transfer session record.
    pub fn upsert_transfer(&self, record: &TransferRecord) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "
            INSERT INTO transfers (
                transfer_id, direction, source_path, source_name, is_archive,
                bucket, endpoint, payload_key, upload_id, encrypted,
                key_b64, share_link, chunk_size, total_plaintext_bytes,
                total_ciphertext_bytes, total_parts, merkle_root, status,
                last_error, created_at, expires_at, updated_at
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5,
                ?6, ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14,
                ?15, ?16, ?17, ?18,
                ?19, ?20, ?21, ?22
            )
            ON CONFLICT(transfer_id) DO UPDATE SET
                upload_id = excluded.upload_id,
                share_link = excluded.share_link,
                merkle_root = excluded.merkle_root,
                status = excluded.status,
                last_error = excluded.last_error,
                updated_at = excluded.updated_at
            ",
            params![
                record.transfer_id,
                record.direction.as_str(),
                record.source_path,
                record.source_name,
                record.is_archive as i32,
                record.bucket,
                record.endpoint,
                record.payload_key,
                record.upload_id,
                record.encrypted as i32,
                record.key_b64,
                record.share_link,
                record.chunk_size as i64,
                record.total_plaintext_bytes as i64,
                record.total_ciphertext_bytes as i64,
                record.total_parts as i64,
                record.merkle_root,
                record.status.as_str(),
                record.last_error,
                record.created_at.to_rfc3339(),
                record.expires_at.to_rfc3339(),
                record.updated_at.to_rfc3339(),
            ],
        )?;
        Ok(())
    }

    /// Commits one completed part checkpoint atomically.
    pub fn record_part_completed(&self, part: &CompletedPartRow) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "
            INSERT INTO parts (
                transfer_id, part_number, plaintext_offset, plaintext_len,
                ciphertext_offset, ciphertext_len, etag, blake3_hash,
                wire_blake3_hash, completed_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)
            ON CONFLICT(transfer_id, part_number) DO UPDATE SET
                etag = excluded.etag,
                blake3_hash = excluded.blake3_hash,
                wire_blake3_hash = excluded.wire_blake3_hash,
                completed_at = excluded.completed_at
            ",
            params![
                part.transfer_id,
                part.part_number as i64,
                part.plaintext_offset as i64,
                part.plaintext_len as i64,
                part.ciphertext_offset as i64,
                part.ciphertext_len as i64,
                part.etag,
                part.blake3_hash,
                part.wire_blake3_hash,
                part.completed_at.to_rfc3339(),
            ],
        )?;
        conn.execute(
            "UPDATE transfers SET updated_at = ?2 WHERE transfer_id = ?1",
            params![part.transfer_id, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Updates transfer status and optional error message.
    pub fn update_status(
        &self,
        transfer_id: &str,
        status: TransferStatus,
        last_error: Option<&str>,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE transfers SET status = ?2, last_error = ?3, updated_at = ?4 WHERE transfer_id = ?1",
            params![
                transfer_id,
                status.as_str(),
                last_error,
                Utc::now().to_rfc3339()
            ],
        )?;
        Ok(())
    }

    /// Records the finalized Merkle root and share link once upload completes.
    pub fn mark_upload_completed(
        &self,
        transfer_id: &str,
        merkle_root: &str,
        share_link: &str,
    ) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "UPDATE transfers SET status = 'completed', merkle_root = ?2, share_link = ?3, last_error = NULL, updated_at = ?4 WHERE transfer_id = ?1",
            params![transfer_id, merkle_root, share_link, Utc::now().to_rfc3339()],
        )?;
        Ok(())
    }

    /// Returns all completed parts for `transfer_id`, sorted by `part_number`.
    pub fn get_completed_parts(&self, transfer_id: &str) -> Result<Vec<CompletedPartRow>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT transfer_id, part_number, plaintext_offset, plaintext_len,
                   ciphertext_offset, ciphertext_len, etag, blake3_hash,
                   wire_blake3_hash, completed_at
            FROM parts
            WHERE transfer_id = ?1
            ORDER BY part_number ASC
            ",
        )?;
        let rows = stmt
            .query_map(params![transfer_id], |row| {
                let ts: String = row.get(9)?;
                Ok(CompletedPartRow {
                    transfer_id: row.get(0)?,
                    part_number: row.get::<_, i64>(1)? as u32,
                    plaintext_offset: row.get::<_, i64>(2)? as u64,
                    plaintext_len: row.get::<_, i64>(3)? as u64,
                    ciphertext_offset: row.get::<_, i64>(4)? as u64,
                    ciphertext_len: row.get::<_, i64>(5)? as u64,
                    etag: row.get(6)?,
                    blake3_hash: row.get(7)?,
                    wire_blake3_hash: row.get(8)?,
                    completed_at: DateTime::parse_from_rfc3339(&ts)
                        .map(|d| d.with_timezone(&Utc))
                        .unwrap_or_else(|_| Utc::now()),
                })
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Fetches a single transfer record by ID (including aggregated completed part counts).
    pub fn get_transfer(&self, transfer_id: &str) -> Result<Option<TransferRecord>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT t.transfer_id, t.direction, t.source_path, t.source_name, t.is_archive,
                   t.bucket, t.endpoint, t.payload_key, t.upload_id, t.encrypted,
                   t.key_b64, t.share_link, t.chunk_size, t.total_plaintext_bytes,
                   t.total_ciphertext_bytes, t.total_parts, t.merkle_root, t.status,
                   t.last_error, t.created_at, t.expires_at, t.updated_at,
                   COUNT(p.part_number) AS done_parts,
                   COALESCE(SUM(p.plaintext_len), 0) AS done_bytes
            FROM transfers t
            LEFT JOIN parts p ON p.transfer_id = t.transfer_id
            WHERE t.transfer_id = ?1
            GROUP BY t.transfer_id
            ",
        )?;
        let res = stmt
            .query_row(params![transfer_id], row_to_transfer)
            .optional()?;
        Ok(res)
    }

    /// Lists all tracked transfers ordered by most recently updated first.
    pub fn list_transfers(&self) -> Result<Vec<TransferRecord>> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        let mut stmt = conn.prepare(
            "
            SELECT t.transfer_id, t.direction, t.source_path, t.source_name, t.is_archive,
                   t.bucket, t.endpoint, t.payload_key, t.upload_id, t.encrypted,
                   t.key_b64, t.share_link, t.chunk_size, t.total_plaintext_bytes,
                   t.total_ciphertext_bytes, t.total_parts, t.merkle_root, t.status,
                   t.last_error, t.created_at, t.expires_at, t.updated_at,
                   COUNT(p.part_number) AS done_parts,
                   COALESCE(SUM(p.plaintext_len), 0) AS done_bytes
            FROM transfers t
            LEFT JOIN parts p ON p.transfer_id = t.transfer_id
            GROUP BY t.transfer_id
            ORDER BY t.updated_at DESC
            ",
        )?;
        let rows = stmt
            .query_map([], row_to_transfer)?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        Ok(rows)
    }

    /// Deletes a transfer record and all its checkpoints.
    pub fn delete_transfer(&self, transfer_id: &str) -> Result<()> {
        let conn = self.conn.lock().expect("state db mutex poisoned");
        conn.execute(
            "DELETE FROM transfers WHERE transfer_id = ?1",
            params![transfer_id],
        )?;
        Ok(())
    }
}

fn parse_rfc3339(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s)
        .map(|d| d.with_timezone(&Utc))
        .unwrap_or_else(|_| Utc::now())
}

fn row_to_transfer(row: &rusqlite::Row<'_>) -> rusqlite::Result<TransferRecord> {
    let dir: String = row.get(1)?;
    let status: String = row.get(17)?;
    let created: String = row.get(19)?;
    let expires: String = row.get(20)?;
    let updated: String = row.get(21)?;
    Ok(TransferRecord {
        transfer_id: row.get(0)?,
        direction: TransferDirection::from_db(&dir),
        source_path: row.get(2)?,
        source_name: row.get(3)?,
        is_archive: row.get::<_, i32>(4)? != 0,
        bucket: row.get(5)?,
        endpoint: row.get(6)?,
        payload_key: row.get(7)?,
        upload_id: row.get(8)?,
        encrypted: row.get::<_, i32>(9)? != 0,
        key_b64: row.get(10)?,
        share_link: row.get(11)?,
        chunk_size: row.get::<_, i64>(12)? as u64,
        total_plaintext_bytes: row.get::<_, i64>(13)? as u64,
        total_ciphertext_bytes: row.get::<_, i64>(14)? as u64,
        total_parts: row.get::<_, i64>(15)? as u32,
        completed_parts: row.get::<_, i64>(22)? as u32,
        completed_bytes: row.get::<_, i64>(23)? as u64,
        merkle_root: row.get(16)?,
        status: TransferStatus::from_db(&status),
        last_error: row.get(18)?,
        created_at: parse_rfc3339(&created),
        expires_at: parse_rfc3339(&expires),
        updated_at: parse_rfc3339(&updated),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Duration;

    #[test]
    fn test_state_store_checkpoint_and_resume_query() {
        let store = StateStore::open_in_memory().unwrap();
        let now = Utc::now();
        let tx = TransferRecord {
            transfer_id: "tx-001".into(),
            direction: TransferDirection::Upload,
            source_path: "/tmp/file.mov".into(),
            source_name: "file.mov".into(),
            is_archive: false,
            bucket: "kordet-test".into(),
            endpoint: "http://127.0.0.1:9000".into(),
            payload_key: "transfers/tx-001/payload.bin".into(),
            upload_id: Some("up-1".into()),
            encrypted: true,
            key_b64: None,
            share_link: None,
            chunk_size: 32 * 1024 * 1024,
            total_plaintext_bytes: 64 * 1024 * 1024,
            total_ciphertext_bytes: 64 * 1024 * 1024 + 32,
            total_parts: 2,
            completed_parts: 0,
            completed_bytes: 0,
            merkle_root: None,
            status: TransferStatus::InProgress,
            last_error: None,
            created_at: now,
            expires_at: now + Duration::days(7),
            updated_at: now,
        };
        store.upsert_transfer(&tx).unwrap();
        store
            .record_part_completed(&CompletedPartRow {
                transfer_id: "tx-001".into(),
                part_number: 1,
                plaintext_offset: 0,
                plaintext_len: 32 * 1024 * 1024,
                ciphertext_offset: 0,
                ciphertext_len: 32 * 1024 * 1024 + 16,
                etag: "\"etag-1\"".into(),
                blake3_hash: "aa".repeat(32),
                wire_blake3_hash: "bb".repeat(32),
                completed_at: now,
            })
            .unwrap();

        let loaded = store.get_transfer("tx-001").unwrap().unwrap();
        assert_eq!(loaded.completed_parts, 1);
        assert_eq!(loaded.completed_bytes, 32 * 1024 * 1024);

        let parts = store.get_completed_parts("tx-001").unwrap();
        assert_eq!(parts.len(), 1);
        assert_eq!(parts[0].etag, "\"etag-1\"");
    }
}
