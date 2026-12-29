//! Dynamic multipart chunking for Cloudflare R2 & S3 (10,000-part limit, uniform part sizes).

use crate::crypto::AEAD_TAG_LEN;
use crate::error::{KordetError, Result};
use serde::{Deserialize, Serialize};

/// S3 / Cloudflare R2 hard limit on multipart upload parts.
pub const MAX_MULTIPART_PARTS: u32 = 10_000;

/// Minimum standard S3/R2 non-final part size (5 MiB).
pub const MIN_STANDARD_PART_SIZE: u64 = 5 * 1024 * 1024;

pub const MIB: u64 = 1024 * 1024;
pub const GIB: u64 = 1024 * MIB;
pub const TIB: u64 = 1024 * GIB;

/// Dynamic tier boundaries from Kordet Master Plan §4.1.
pub const TIER_50_GB: u64 = 50 * 1_000_000_000;
pub const TIER_500_GB: u64 = 500 * 1_000_000_000;
pub const TIER_2_5_TB: u64 = 2_500 * 1_000_000_000;
pub const TIER_4_9_TB: u64 = 4_900 * 1_000_000_000;

/// Calculates the optimal uniform chunk size for a given payload size.
///
/// Matches the Kordet specification:
/// - `< 50 GB` -> `32 MiB`
/// - `50 GB - 500 GB` -> `128 MiB`
/// - `500 GB - 2.5 TB` -> `256 MiB`
/// - `2.5 TB - 4.9 TB` -> `512 MiB`
/// - `> 4.9 TB` -> scales up to the next power-of-two MiB that fits in 10,000 parts.
pub fn optimal_chunk_size(total_bytes: u64) -> Result<u64> {
    let base = if total_bytes < TIER_50_GB {
        32 * MIB
    } else if total_bytes < TIER_500_GB {
        128 * MIB
    } else if total_bytes < TIER_2_5_TB {
        256 * MIB
    } else if total_bytes <= TIER_4_9_TB {
        512 * MIB
    } else {
        // Scale above 512 MiB while keeping part sizes aligned to MiB.
        let needed = total_bytes.div_ceil(u64::from(MAX_MULTIPART_PARTS));
        let mib_aligned = needed.div_ceil(MIB) * MIB;
        if mib_aligned > 5 * GIB {
            return Err(KordetError::TooManyParts(format!(
                "{total_bytes} bytes exceeds single S3/R2 multipart object maximum (~5 TiB)"
            )));
        }
        mib_aligned
    };

    let part_count = if total_bytes == 0 {
        1
    } else {
        total_bytes.div_ceil(base)
    };
    if part_count > u64::from(MAX_MULTIPART_PARTS) {
        return Err(KordetError::TooManyParts(format!(
            "{total_bytes} bytes at {base} byte chunks requires {part_count} parts"
        )));
    }
    Ok(base)
}

/// Validates an explicit chunk size override against the 10,000-part limit.
pub fn resolve_chunk_size(total_bytes: u64, override_bytes: Option<u64>) -> Result<u64> {
    match override_bytes {
        Some(chunk) if chunk > 0 => {
            let parts = if total_bytes == 0 {
                1
            } else {
                total_bytes.div_ceil(chunk)
            };
            if parts > u64::from(MAX_MULTIPART_PARTS) {
                return Err(KordetError::TooManyParts(format!(
                    "{total_bytes} bytes with {chunk} byte parts requires {parts} parts (> {MAX_MULTIPART_PARTS})"
                )));
            }
            Ok(chunk)
        }
        _ => optimal_chunk_size(total_bytes),
    }
}

/// Describes one planned multipart chunk and its exact byte ranges in plaintext and ciphertext.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PartPlan {
    /// 1-based S3/R2 part number (`1..=10_000`).
    pub part_number: u32,
    pub plaintext_offset: u64,
    pub plaintext_len: u64,
    pub ciphertext_offset: u64,
    pub ciphertext_len: u64,
}

/// Generates the full ordered list of part plans for a payload.
pub fn plan_parts(
    total_plaintext_bytes: u64,
    chunk_size: u64,
    encrypted: bool,
) -> Result<Vec<PartPlan>> {
    if chunk_size == 0 {
        return Err(KordetError::Config("chunk size must be > 0".into()));
    }
    if total_plaintext_bytes == 0 {
        let ct_len = if encrypted { AEAD_TAG_LEN as u64 } else { 0 };
        return Ok(vec![PartPlan {
            part_number: 1,
            plaintext_offset: 0,
            plaintext_len: 0,
            ciphertext_offset: 0,
            ciphertext_len: ct_len,
        }]);
    }

    let part_count = total_plaintext_bytes.div_ceil(chunk_size);
    if part_count > u64::from(MAX_MULTIPART_PARTS) {
        return Err(KordetError::TooManyParts(format!(
            "{total_plaintext_bytes} bytes requires {part_count} parts at chunk size {chunk_size}"
        )));
    }

    let overhead = if encrypted { AEAD_TAG_LEN as u64 } else { 0 };
    let mut parts = Vec::with_capacity(part_count as usize);
    let mut pt_offset = 0u64;
    let mut ct_offset = 0u64;

    for idx in 0..part_count {
        let remaining = total_plaintext_bytes - pt_offset;
        let pt_len = remaining.min(chunk_size);
        let ct_len = pt_len + overhead;
        parts.push(PartPlan {
            part_number: (idx + 1) as u32,
            plaintext_offset: pt_offset,
            plaintext_len: pt_len,
            ciphertext_offset: ct_offset,
            ciphertext_len: ct_len,
        });
        pt_offset += pt_len;
        ct_offset += ct_len;
    }

    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_optimal_chunk_sizes_match_spec() {
        assert_eq!(optimal_chunk_size(10 * MIB).unwrap(), 32 * MIB);
        assert_eq!(optimal_chunk_size(49 * 1_000_000_000).unwrap(), 32 * MIB);
        assert_eq!(optimal_chunk_size(50 * 1_000_000_000).unwrap(), 128 * MIB);
        assert_eq!(optimal_chunk_size(499 * 1_000_000_000).unwrap(), 128 * MIB);
        assert_eq!(
            optimal_chunk_size(2 * 1_000_000_000_000).unwrap(),
            256 * MIB
        );
        assert_eq!(
            optimal_chunk_size(3 * 1_000_000_000_000).unwrap(),
            512 * MIB
        );
    }

    #[test]
    fn test_2tb_stays_well_under_10000_parts() {
        let two_tb = 2 * 1_000_000_000_000u64;
        let chunk = optimal_chunk_size(two_tb).unwrap();
        let parts = two_tb.div_ceil(chunk);
        assert!(parts <= 8_000);
        assert!(parts <= u64::from(MAX_MULTIPART_PARTS));
    }

    #[test]
    fn test_plan_parts_ciphertext_offsets() {
        let parts = plan_parts(100, 40, true).unwrap();
        assert_eq!(parts.len(), 3);
        assert_eq!(parts[0].part_number, 1);
        assert_eq!(parts[0].plaintext_len, 40);
        assert_eq!(parts[0].ciphertext_len, 56);
        assert_eq!(parts[1].ciphertext_offset, 56);
        assert_eq!(parts[2].plaintext_len, 20);
        assert_eq!(parts[2].ciphertext_len, 36);
    }

    #[test]
    fn test_too_many_parts_rejected() {
        let err = resolve_chunk_size(100_000, Some(5)).unwrap_err();
        assert!(matches!(err, KordetError::TooManyParts(_)));
    }
}
