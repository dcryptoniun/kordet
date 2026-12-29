//! Transfer manifest schema and Cloudflare R2 storage cost estimation.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Current manifest format version.
pub const MANIFEST_VERSION: u32 = 1;

/// Cloudflare R2 Standard storage pricing ($0.015 / GB-month, $0 egress).
pub const R2_STORAGE_USD_PER_GB_MONTH: f64 = 0.015;
const SECONDS_PER_MONTH: f64 = 30.0 * 24.0 * 3600.0;

/// Metadata for a single uploaded multipart chunk.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartRecord {
    pub part_number: u32,
    pub plaintext_offset: u64,
    pub plaintext_len: u64,
    pub ciphertext_offset: u64,
    pub ciphertext_len: u64,
    /// Lowercase hex `BLAKE3` digest of the plaintext chunk (verified after decryption).
    pub blake3_hash: String,
    /// Lowercase hex `BLAKE3` digest of the stored ciphertext/wire chunk (fast pre-decrypt check).
    pub wire_blake3_hash: String,
    /// S3/R2 `ETag` returned by `UploadPart`.
    pub etag: String,
}

/// Complete manifest stored alongside each transfer object at `<prefix>/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TransferManifest {
    pub version: u32,
    pub transfer_id: String,
    /// Original file or directory display name (e.g. `2tb_raw_footage`).
    pub source_name: String,
    /// True when the payload is a virtual uncompressed `.tar` archive of a directory.
    pub is_archive: bool,
    /// Remote object key for the payload stream.
    pub payload_key: String,
    /// Storage class enforced (always `"STANDARD"` for R2).
    pub storage_class: String,
    pub encrypted: bool,
    pub chunk_size: u64,
    pub total_plaintext_bytes: u64,
    pub total_ciphertext_bytes: u64,
    pub total_parts: u32,
    /// Hex-encoded binary `BLAKE3` Merkle root over ordered chunk plaintext hashes.
    pub merkle_root: String,
    pub created_at: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
    pub parts: Vec<PartRecord>,
}

/// Estimates Cloudflare R2 Standard storage cost in USD for storing `bytes` for `duration_secs`.
///
/// Egress is always `$0.00` on Cloudflare R2.
pub fn estimate_r2_cost_usd(bytes: u64, duration_secs: u64) -> f64 {
    let gb = bytes as f64 / 1_000_000_000.0;
    let months = duration_secs as f64 / SECONDS_PER_MONTH;
    gb * months * R2_STORAGE_USD_PER_GB_MONTH
}

/// Formats a byte count into a human-readable string (e.g., `1.82 TiB`, `256.0 MiB`).
pub fn format_bytes(bytes: u64) -> String {
    const UNITS: &[&str] = &["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    if bytes == 0 {
        return "0 B".into();
    }
    let mut val = bytes as f64;
    let mut idx = 0;
    while val >= 1024.0 && idx < UNITS.len() - 1 {
        val /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{bytes} B")
    } else {
        format!("{val:.2} {}", UNITS[idx])
    }
}

/// Formats a duration in seconds as `Xd Yh`, `Xh Ym`, or `Xm Ys`.
pub fn format_duration(secs: u64) -> String {
    if secs >= 86_400 {
        let d = secs / 86_400;
        let h = (secs % 86_400) / 3_600;
        format!("{d}d {h}h")
    } else if secs >= 3_600 {
        let h = secs / 3_600;
        let m = (secs % 3_600) / 60;
        format!("{h}h {m}m")
    } else if secs >= 60 {
        let m = secs / 60;
        let s = secs % 60;
        format!("{m}m {s}s")
    } else {
        format!("{secs}s")
    }
}

/// Parses human-readable expiry strings like `"24h"`, `"3d"`, `"7d"`, `"30m"`.
pub fn parse_expiry_seconds(input: &str) -> Option<u64> {
    let s = input.trim().to_ascii_lowercase();
    if s.is_empty() {
        return None;
    }
    let (num_part, unit) = if let Some(v) = s.strip_suffix('d') {
        (v, 86_400u64)
    } else if let Some(v) = s.strip_suffix('h') {
        (v, 3_600u64)
    } else if let Some(v) = s.strip_suffix('m') {
        (v, 60u64)
    } else if let Some(v) = s.strip_suffix('s') {
        (v, 1u64)
    } else {
        (s.as_str(), 86_400u64)
    };
    let n: u64 = num_part.trim().parse().ok()?;
    if n == 0 {
        return None;
    }
    n.checked_mul(unit)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_r2_cost_estimate_2tb_7d() {
        let two_tb = 2_000_000_000_000u64;
        let seven_days = 7 * 86_400u64;
        let cost = estimate_r2_cost_usd(two_tb, seven_days);
        assert!(cost > 6.5 && cost < 7.5, "unexpected cost: {cost}");
    }

    #[test]
    fn test_parse_expiry() {
        assert_eq!(parse_expiry_seconds("24h"), Some(86_400));
        assert_eq!(parse_expiry_seconds("3d"), Some(3 * 86_400));
        assert_eq!(parse_expiry_seconds("7d"), Some(7 * 86_400));
        assert_eq!(parse_expiry_seconds("30m"), Some(1_800));
        assert_eq!(parse_expiry_seconds("0d"), None);
    }
}
