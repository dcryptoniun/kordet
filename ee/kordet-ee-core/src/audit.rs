//! Tamper-evident append-only `BLAKE3` hash-chained audit logging (SIEM / NDJSON exportable).

use jiff::Timestamp;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use thiserror::Error;

pub const GENESIS_PREV_HASH: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum AuditError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("JSON error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("audit chain integrity broken at sequence {seq}: {reason}")]
    ChainBroken { seq: u64, reason: String },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditAction {
    TransferStarted,
    TransferCompleted,
    TransferDownloaded,
    TransferPurged,
    PolicyUpdated,
    PolicyViolation,
    SsoLogin,
    LicenseActivated,
    SeatAssigned,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEntry {
    pub seq: u64,
    pub timestamp: Timestamp,
    pub actor: String,
    pub action: AuditAction,
    pub resource: String,
    #[serde(default)]
    pub metadata: serde_json::Value,
    pub prev_hash: String,
    pub entry_hash: String,
}

impl AuditEntry {
    fn compute_hash(
        seq: u64,
        timestamp: &Timestamp,
        actor: &str,
        action: &AuditAction,
        resource: &str,
        metadata: &serde_json::Value,
        prev_hash: &str,
    ) -> Result<String, AuditError> {
        let canonical = serde_json::json!({
            "seq": seq,
            "timestamp": timestamp.to_string(),
            "actor": actor,
            "action": action,
            "resource": resource,
            "metadata": metadata,
            "prev_hash": prev_hash,
        });
        let bytes = serde_json::to_vec(&canonical)?;
        Ok(blake3::hash(&bytes).to_hex().to_string())
    }
}

/// Appends a new hash-chained audit entry to `log_path` (JSONL format).
pub fn append_audit_event(
    log_path: &Path,
    actor: &str,
    action: AuditAction,
    resource: &str,
    metadata: serde_json::Value,
) -> Result<AuditEntry, AuditError> {
    if let Some(parent) = log_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let (next_seq, prev_hash) = read_tail(log_path)?;
    let timestamp = Timestamp::now();
    let entry_hash = AuditEntry::compute_hash(
        next_seq, &timestamp, actor, &action, resource, &metadata, &prev_hash,
    )?;
    let entry = AuditEntry {
        seq: next_seq,
        timestamp,
        actor: actor.to_string(),
        action,
        resource: resource.to_string(),
        metadata,
        prev_hash,
        entry_hash,
    };
    let line = serde_json::to_string(&entry)?;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(log_path)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(entry)
}

/// Verifies every single link in the JSONL audit log chain.
pub fn verify_audit_chain(log_path: &Path) -> Result<u64, AuditError> {
    if !log_path.exists() {
        return Ok(0);
    }
    let file = fs::File::open(log_path)?;
    let reader = BufReader::new(file);
    let mut expected_seq = 1u64;
    let mut expected_prev = GENESIS_PREV_HASH.to_string();

    for line_res in reader.lines() {
        let line = line_res?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: AuditEntry = serde_json::from_str(&line)?;
        if entry.seq != expected_seq {
            return Err(AuditError::ChainBroken {
                seq: entry.seq,
                reason: format!("expected sequence {expected_seq}"),
            });
        }
        if entry.prev_hash != expected_prev {
            return Err(AuditError::ChainBroken {
                seq: entry.seq,
                reason: "previous hash mismatch (record deleted or reordered)".into(),
            });
        }
        let recomputed = AuditEntry::compute_hash(
            entry.seq,
            &entry.timestamp,
            &entry.actor,
            &entry.action,
            &entry.resource,
            &entry.metadata,
            &entry.prev_hash,
        )?;
        if entry.entry_hash != recomputed {
            return Err(AuditError::ChainBroken {
                seq: entry.seq,
                reason: "entry hash mismatch (record tampered)".into(),
            });
        }
        expected_prev = entry.entry_hash;
        expected_seq += 1;
    }

    Ok(expected_seq - 1)
}

/// Verifies the chain and exports normalized NDJSON suitable for SIEM ingestion.
pub fn export_audit_ndjson(log_path: &Path) -> Result<String, AuditError> {
    let _ = verify_audit_chain(log_path)?;
    if !log_path.exists() {
        return Ok(String::new());
    }
    Ok(fs::read_to_string(log_path)?)
}

fn read_tail(log_path: &Path) -> Result<(u64, String), AuditError> {
    if !log_path.exists() {
        return Ok((1, GENESIS_PREV_HASH.to_string()));
    }
    let file = fs::File::open(log_path)?;
    let reader = BufReader::new(file);
    let mut last_line: Option<String> = None;
    for line_res in reader.lines() {
        let line = line_res?;
        if !line.trim().is_empty() {
            last_line = Some(line);
        }
    }
    match last_line {
        Some(line) => {
            let entry: AuditEntry = serde_json::from_str(&line)?;
            Ok((entry.seq + 1, entry.entry_hash))
        }
        None => Ok((1, GENESIS_PREV_HASH.to_string())),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_audit_chain_append_verify_and_tamper_detection() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("audit.jsonl");

        append_audit_event(
            &path,
            "alice@acme.test",
            AuditAction::TransferStarted,
            "tx-1",
            serde_json::json!({"bytes": 2_000_000_000u64}),
        )
        .unwrap();
        append_audit_event(
            &path,
            "bob@acme.test",
            AuditAction::TransferDownloaded,
            "tx-1",
            serde_json::json!({}),
        )
        .unwrap();

        assert_eq!(verify_audit_chain(&path).unwrap(), 2);
        assert_eq!(export_audit_ndjson(&path).unwrap().lines().count(), 2);

        // Tamper with line 1 and confirm detection.
        let content = fs::read_to_string(&path).unwrap();
        let tampered = content.replace("alice@acme.test", "mallory@evil.test");
        fs::write(&path, tampered).unwrap();
        assert!(matches!(
            verify_audit_chain(&path),
            Err(AuditError::ChainBroken { seq: 1, .. })
        ));
    }
}
