//! **Kordet Core Transfer Engine**
//!
//! Solves multi-terabyte transfers over Cloudflare R2 and S3-compatible object storage:
//! - Dynamic multipart chunk sizing within the 10,000-part limit (`32 / 128 / 256 / 512 MiB`).
//! - Zero-temp-disk deterministic virtual `.tar` streaming for large directories.
//! - Zero-knowledge per-chunk `XChaCha20-Poly1305` AEAD with keys strictly in URL `#fragment`.
//! - Binary `BLAKE3` Merkle tree verification with automatic single-chunk retry.
//! - Crash-safe local SQLite WAL checkpointing (`~/.kordet/state.db`).
//! - Rolling presigned URL batches + direct AWS SigV4 signing.

pub mod chunker;
pub mod crypto;
pub mod engine;
pub mod error;
pub mod link;
pub mod manifest;
pub mod s3;
pub mod state;
pub mod tar_stream;
pub mod throttle;

pub use chunker::{PartPlan, optimal_chunk_size, plan_parts, resolve_chunk_size};
pub use crypto::{
    AEAD_TAG_LEN, EncryptionKey, KEY_LEN, NONCE_LEN, blake3_hex, compute_merkle_root,
    decrypt_chunk, encrypt_chunk,
};
pub use engine::{
    CancelToken, DownloadOptions, DownloadResult, SendOptions, TransferEngine, TransferEvent,
    UploadResult, download_from_presigned_link,
};
pub use error::{KordetError, Result};
pub use link::{DEFAULT_PORTAL_BASE_URL, ShareLink};
pub use manifest::{
    MANIFEST_VERSION, PartRecord, R2_STORAGE_USD_PER_GB_MONTH, TransferManifest,
    estimate_r2_cost_usd, format_bytes, format_duration, parse_expiry_seconds,
};
pub use s3::{
    DEFAULT_PRESIGN_BATCH_SIZE, DEFAULT_PRESIGN_TTL_SECS, PresignedPartUrl, S3Client,
    StorageConfig, get_object_anonymous, get_object_range_anonymous, manifest_object_key,
    payload_object_key,
};
pub use state::{CompletedPartRow, StateStore, TransferDirection, TransferRecord, TransferStatus};
pub use tar_stream::stream_virtual_tar_chunks_skip_parts;
pub use throttle::{BandwidthLimiter, parse_rate_bytes_per_sec};
