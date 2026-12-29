//! End-to-end parallel transfer engine tying together chunking, virtual tar streaming,
//! XChaCha20-Poly1305 AEAD, BLAKE3 Merkle integrity, SQLite WAL checkpoints, and S3/R2.

use crate::chunker::{PartPlan, plan_parts, resolve_chunk_size};
use crate::crypto::{EncryptionKey, blake3_hex, compute_merkle_root, decrypt_chunk, encrypt_chunk};
use crate::error::{KordetError, Result};
use crate::link::ShareLink;
use crate::manifest::{MANIFEST_VERSION, PartRecord, TransferManifest, estimate_r2_cost_usd};
use crate::s3::{
    DEFAULT_PRESIGN_BATCH_SIZE, DEFAULT_PRESIGN_TTL_SECS, S3Client, get_object_anonymous,
    get_object_range_anonymous, manifest_object_key, payload_object_key,
};
use crate::state::{
    CompletedPartRow, StateStore, TransferDirection, TransferRecord, TransferStatus,
};
use crate::tar_stream::{
    exact_virtual_tar_size, extract_tar_safe, scan_directory_deterministic,
    stream_virtual_tar_chunks_skip_parts,
};
use crate::throttle::BandwidthLimiter;
use bytes::Bytes;
use futures::stream::{self, StreamExt};
use jiff::{SignedDuration, Timestamp};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, mpsc};
use uuid::Uuid;

/// Options controlling an upload (`send`) transfer.
#[derive(Debug, Clone)]
pub struct SendOptions {
    pub transfer_id: Option<String>,
    pub expiry_secs: u64,
    pub encrypt: bool,
    pub concurrency: usize,
    pub max_rate_bps: Option<u64>,
    pub chunk_size_override: Option<u64>,
    pub presign_batch_size: usize,
    pub max_part_retries: u32,
    pub portal_base_url: Option<String>,
    /// Embed presigned GET URLs (`?m=...&p=...`) in the share link so external recipients
    /// can download anonymously without needing bucket credentials (max 7d TTL per SigV4).
    pub embed_presigned_download: bool,
}

impl Default for SendOptions {
    fn default() -> Self {
        Self {
            transfer_id: None,
            expiry_secs: 7 * 86_400,
            encrypt: true,
            concurrency: 8,
            max_rate_bps: None,
            chunk_size_override: None,
            presign_batch_size: DEFAULT_PRESIGN_BATCH_SIZE,
            max_part_retries: 4,
            portal_base_url: None,
            embed_presigned_download: false,
        }
    }
}

/// Options controlling a download (`get`) transfer.
#[derive(Debug, Clone)]
pub struct DownloadOptions {
    pub concurrency: usize,
    pub max_rate_bps: Option<u64>,
    pub max_part_retries: u32,
}

impl Default for DownloadOptions {
    fn default() -> Self {
        Self {
            concurrency: 8,
            max_rate_bps: None,
            max_part_retries: 4,
        }
    }
}

/// Result returned when an upload finishes.
#[derive(Debug, Clone)]
pub struct UploadResult {
    pub transfer_id: String,
    pub source_name: String,
    pub is_archive: bool,
    pub total_plaintext_bytes: u64,
    pub total_parts: u32,
    pub encrypted: bool,
    pub merkle_root: String,
    pub share_link: String,
    pub deep_link: String,
    pub estimated_r2_cost_usd: f64,
    pub manifest: TransferManifest,
}

/// Result returned when a download finishes and passes Merkle verification.
#[derive(Debug, Clone)]
pub struct DownloadResult {
    pub transfer_id: String,
    pub source_name: String,
    pub output_path: PathBuf,
    pub total_plaintext_bytes: u64,
    pub total_parts: u32,
    pub merkle_root: String,
    pub extracted_files: Option<u64>,
}

/// Real-time telemetry events emitted for CLI progress bars and GPUI Braid View animations.
#[derive(Debug, Clone)]
pub enum TransferEvent {
    Started {
        transfer_id: String,
        direction: TransferDirection,
        source_name: String,
        total_bytes: u64,
        total_parts: u32,
        share_link: Option<String>,
    },
    LaneState {
        lane: usize,
        part_number: u32,
        active: bool,
        verified: bool,
    },
    PartCompleted {
        part_number: u32,
        bytes_done: u64,
        total_bytes: u64,
        parts_done: u32,
        total_parts: u32,
        speed_bps: f64,
        eta_secs: Option<u64>,
    },
    PartRetrying {
        part_number: u32,
        attempt: u32,
        reason: String,
    },
    Completed {
        transfer_id: String,
        total_bytes: u64,
        elapsed_secs: f64,
    },
    Cancelled {
        transfer_id: String,
    },
}

/// Shared cancellation/pause token for active transfers.
#[derive(Clone, Default)]
pub struct CancelToken {
    cancelled: Arc<AtomicBool>,
    paused: Arc<AtomicBool>,
}

impl CancelToken {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::SeqCst);
    }

    pub fn pause(&self) {
        self.paused.store(true, Ordering::SeqCst);
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::SeqCst)
    }

    pub fn is_paused(&self) -> bool {
        self.paused.load(Ordering::SeqCst)
    }

    fn check(&self) -> Result<()> {
        if self.is_cancelled() {
            return Err(KordetError::Cancelled);
        }
        if self.is_paused() {
            return Err(KordetError::Paused);
        }
        Ok(())
    }
}

/// Orchestrates resumable, parallel, zero-knowledge transfers over S3/R2.
#[derive(Clone)]
pub struct TransferEngine {
    s3: S3Client,
    state: StateStore,
}

impl TransferEngine {
    pub fn new(s3: S3Client, state: StateStore) -> Self {
        Self { s3, state }
    }

    pub fn s3(&self) -> &S3Client {
        &self.s3
    }

    pub fn state(&self) -> &StateStore {
        &self.state
    }

    /// Uploads a single file or directory (as a zero-temp-disk virtual `.tar` stream).
    ///
    /// Automatically computes optimal chunk sizes, encrypts per chunk when enabled, checkpoints
    /// every completed part into SQLite WAL, uses rolling presigned URL batches, and emits live
    /// telemetry events.
    pub async fn send_path(
        &self,
        source: &Path,
        opts: SendOptions,
        events: Option<mpsc::UnboundedSender<TransferEvent>>,
        cancel: CancelToken,
    ) -> Result<UploadResult> {
        let meta = fs::metadata(source)?;
        let is_archive = meta.is_dir();
        let source_name = source
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "transfer".into());

        let (total_plaintext_bytes, archive_entries) = if is_archive {
            let entries = scan_directory_deterministic(source)?;
            let size = exact_virtual_tar_size(&entries)?;
            (size, Some(entries))
        } else {
            (meta.len(), None)
        };

        let transfer_id = opts
            .transfer_id
            .clone()
            .unwrap_or_else(|| Uuid::new_v4().to_string());
        let chunk_size = resolve_chunk_size(total_plaintext_bytes, opts.chunk_size_override)?;
        let plans = plan_parts(total_plaintext_bytes, chunk_size, opts.encrypt)?;
        let total_ciphertext_bytes: u64 = plans.iter().map(|p| p.ciphertext_len).sum();
        let payload_key = payload_object_key(&transfer_id, is_archive);

        // Resume existing transfer record if one exists with matching key/upload_id.
        let existing = self.state.get_transfer(&transfer_id)?;
        let (key, upload_id) = match existing {
            Some(rec) => {
                let k = if opts.encrypt {
                    let b64 = rec.key_b64.as_deref().ok_or_else(|| {
                        KordetError::Crypto("missing stored key for resumed upload".into())
                    })?;
                    Some(EncryptionKey::from_base64url(b64)?)
                } else {
                    None
                };
                let uid = match rec.upload_id {
                    Some(id) => id,
                    None => {
                        self.s3
                            .create_multipart_upload(&payload_key, "application/octet-stream")
                            .await?
                    }
                };
                (k, uid)
            }
            None => {
                let k = if opts.encrypt {
                    Some(EncryptionKey::generate())
                } else {
                    None
                };
                let uid = self
                    .s3
                    .create_multipart_upload(&payload_key, "application/octet-stream")
                    .await?;
                (k, uid)
            }
        };

        let mut link = ShareLink {
            transfer_id: transfer_id.clone(),
            key: key.clone(),
            portal_base: None,
            bucket: Some(self.s3.config().bucket.clone()),
            endpoint: Some(self.s3.config().endpoint.clone()),
            manifest_url: None,
            payload_url: None,
        };
        if opts.embed_presigned_download {
            let ttl = Duration::from_secs(opts.expiry_secs);
            link.manifest_url = Some(
                self.s3
                    .presign_get_object(&manifest_object_key(&transfer_id), ttl)?,
            );
            link.payload_url = Some(self.s3.presign_get_object(&payload_key, ttl)?);
        }
        let portal =
            opts.portal_base_url
                .as_deref()
                .or(self.s3.config().portal_base_url.as_deref());
        let share_link = link.to_https_url(portal);
        let deep_link = link.to_deep_link();

        let now = Timestamp::now();
        let expires_at = now
            .checked_add(SignedDuration::from_secs(opts.expiry_secs as i64))
            .unwrap_or(now);

        let record = TransferRecord {
            transfer_id: transfer_id.clone(),
            direction: TransferDirection::Upload,
            source_path: source.display().to_string(),
            source_name: source_name.clone(),
            is_archive,
            bucket: self.s3.config().bucket.clone(),
            endpoint: self.s3.config().endpoint.clone(),
            payload_key: payload_key.clone(),
            upload_id: Some(upload_id.clone()),
            encrypted: opts.encrypt,
            key_b64: key.as_ref().map(|k| k.to_base64url()),
            share_link: Some(share_link.clone()),
            chunk_size,
            total_plaintext_bytes,
            total_ciphertext_bytes,
            total_parts: plans.len() as u32,
            completed_parts: 0,
            completed_bytes: 0,
            merkle_root: None,
            status: TransferStatus::InProgress,
            last_error: None,
            created_at: now,
            expires_at,
            updated_at: now,
        };
        self.state.upsert_transfer(&record)?;

        if let Some(tx) = &events {
            let _ = tx.send(TransferEvent::Started {
                transfer_id: transfer_id.clone(),
                direction: TransferDirection::Upload,
                source_name: source_name.clone(),
                total_bytes: total_plaintext_bytes,
                total_parts: plans.len() as u32,
                share_link: Some(share_link.clone()),
            });
        }

        // Load already-checkpointed parts for instant resume.
        let prev_parts = self.state.get_completed_parts(&transfer_id)?;
        let done_map: HashMap<u32, CompletedPartRow> =
            prev_parts.into_iter().map(|r| (r.part_number, r)).collect();
        let done_set: HashSet<u32> = done_map.keys().copied().collect();

        let pending_plans: Vec<PartPlan> = plans
            .iter()
            .filter(|p| !done_set.contains(&p.part_number))
            .cloned()
            .collect();

        let already_bytes: u64 = done_map.values().map(|r| r.plaintext_len).sum();
        let bytes_done = Arc::new(AtomicU64::new(already_bytes));
        let parts_done = Arc::new(AtomicU64::new(done_map.len() as u64));
        let started_at = Instant::now();
        let concurrency = opts.concurrency.max(1);
        let batch_size = opts.presign_batch_size.max(1);
        let limiter = BandwidthLimiter::new(opts.max_rate_bps);
        let total_parts = plans.len() as u32;

        // Rolling presigned URL batches + parallel upload execution.
        let result = if is_archive {
            self.upload_archive_batches(
                archive_entries.unwrap(),
                chunk_size as usize,
                &plans,
                &done_set,
                &transfer_id,
                &payload_key,
                &upload_id,
                key.as_ref(),
                concurrency,
                batch_size,
                opts.max_part_retries,
                limiter,
                total_plaintext_bytes,
                total_parts,
                bytes_done.clone(),
                parts_done.clone(),
                started_at,
                events.as_ref(),
                &cancel,
            )
            .await
        } else {
            self.upload_file_batches(
                source,
                &pending_plans,
                &transfer_id,
                &payload_key,
                &upload_id,
                key.as_ref(),
                concurrency,
                batch_size,
                opts.max_part_retries,
                limiter,
                total_plaintext_bytes,
                total_parts,
                bytes_done.clone(),
                parts_done.clone(),
                started_at,
                events.as_ref(),
                &cancel,
            )
            .await
        };

        if let Err(err) = result {
            let status = match err {
                KordetError::Paused => TransferStatus::Paused,
                KordetError::Cancelled => TransferStatus::Failed,
                _ => TransferStatus::Failed,
            };
            let _ = self
                .state
                .update_status(&transfer_id, status, Some(&err.to_string()));
            if matches!(err, KordetError::Cancelled) {
                let _ = self
                    .s3
                    .abort_multipart_upload(&payload_key, &upload_id)
                    .await;
                if let Some(tx) = &events {
                    let _ = tx.send(TransferEvent::Cancelled {
                        transfer_id: transfer_id.clone(),
                    });
                }
            }
            return Err(err);
        }

        // Gather full ordered part list from SQLite WAL (includes resumed + newly uploaded parts).
        let all_rows = self.state.get_completed_parts(&transfer_id)?;
        let etags: Vec<(u32, String)> = all_rows
            .iter()
            .map(|r| (r.part_number, r.etag.clone()))
            .collect();
        self.s3
            .complete_multipart_upload(&payload_key, &upload_id, &etags)
            .await?;

        let hashes: Vec<String> = all_rows.iter().map(|r| r.blake3_hash.clone()).collect();
        let merkle_root = compute_merkle_root(&hashes)?;

        let parts: Vec<PartRecord> = all_rows
            .into_iter()
            .map(|r| PartRecord {
                part_number: r.part_number,
                plaintext_offset: r.plaintext_offset,
                plaintext_len: r.plaintext_len,
                ciphertext_offset: r.ciphertext_offset,
                ciphertext_len: r.ciphertext_len,
                blake3_hash: r.blake3_hash,
                wire_blake3_hash: r.wire_blake3_hash,
                etag: r.etag,
            })
            .collect();

        let manifest = TransferManifest {
            version: MANIFEST_VERSION,
            transfer_id: transfer_id.clone(),
            source_name: source_name.clone(),
            is_archive,
            payload_key,
            storage_class: "STANDARD".into(),
            encrypted: opts.encrypt,
            chunk_size,
            total_plaintext_bytes,
            total_ciphertext_bytes,
            total_parts,
            merkle_root: merkle_root.clone(),
            created_at: now,
            expires_at,
            parts,
        };

        let manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
        self.s3
            .put_object(
                &manifest_object_key(&transfer_id),
                "application/json",
                manifest_bytes,
            )
            .await?;

        self.state
            .mark_upload_completed(&transfer_id, &merkle_root, &share_link)?;

        let elapsed = started_at.elapsed().as_secs_f64();
        if let Some(tx) = &events {
            let _ = tx.send(TransferEvent::Completed {
                transfer_id: transfer_id.clone(),
                total_bytes: total_plaintext_bytes,
                elapsed_secs: elapsed,
            });
        }

        let estimated_r2_cost_usd = estimate_r2_cost_usd(total_ciphertext_bytes, opts.expiry_secs);

        Ok(UploadResult {
            transfer_id,
            source_name,
            is_archive,
            total_plaintext_bytes,
            total_parts,
            encrypted: opts.encrypt,
            merkle_root,
            share_link,
            deep_link,
            estimated_r2_cost_usd,
            manifest,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_file_batches(
        &self,
        source: &Path,
        pending_plans: &[PartPlan],
        transfer_id: &str,
        payload_key: &str,
        upload_id: &str,
        key: Option<&EncryptionKey>,
        concurrency: usize,
        batch_size: usize,
        max_retries: u32,
        limiter: BandwidthLimiter,
        total_plaintext_bytes: u64,
        total_parts: u32,
        bytes_done: Arc<AtomicU64>,
        parts_done: Arc<AtomicU64>,
        started_at: Instant,
        events: Option<&mpsc::UnboundedSender<TransferEvent>>,
        cancel: &CancelToken,
    ) -> Result<()> {
        let sem = Arc::new(Semaphore::new(concurrency));
        let lane_counter = Arc::new(AtomicU64::new(0));

        for batch in pending_plans.chunks(batch_size) {
            cancel.check()?;
            let part_nums: Vec<u32> = batch.iter().map(|p| p.part_number).collect();
            let signed_urls = self.s3.presign_upload_part_batch(
                payload_key,
                upload_id,
                &part_nums,
                Duration::from_secs(DEFAULT_PRESIGN_TTL_SECS),
            )?;
            let url_map: HashMap<u32, String> = signed_urls
                .into_iter()
                .map(|p| (p.part_number, p.url))
                .collect();

            let futs = batch.iter().cloned().map(|plan| {
                let s3 = self.s3.clone();
                let state = self.state.clone();
                let src = source.to_path_buf();
                let tid = transfer_id.to_string();
                let presigned = url_map[&plan.part_number].clone();
                let key_opt = key.cloned();
                let sem = sem.clone();
                let limiter = limiter.clone();
                let bytes_done = bytes_done.clone();
                let parts_done = parts_done.clone();
                let events = events.cloned();
                let cancel = cancel.clone();
                let lane_counter = lane_counter.clone();

                async move {
                    let _permit = sem.acquire_owned().await.unwrap();
                    cancel.check()?;
                    let lane =
                        (lane_counter.fetch_add(1, Ordering::Relaxed) as usize) % concurrency;
                    if let Some(tx) = &events {
                        let _ = tx.send(TransferEvent::LaneState {
                            lane,
                            part_number: plan.part_number,
                            active: true,
                            verified: false,
                        });
                    }

                    // Read exact plaintext range from disk on a blocking thread.
                    let offset = plan.plaintext_offset;
                    let len = plan.plaintext_len as usize;
                    let plaintext = tokio::task::spawn_blocking(move || -> Result<Vec<u8>> {
                        let mut file = File::open(&src)?;
                        file.seek(SeekFrom::Start(offset))?;
                        let mut buf = vec![0u8; len];
                        file.read_exact(&mut buf)?;
                        Ok(buf)
                    })
                    .await
                    .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;

                    upload_one_chunk(
                        &s3,
                        &state,
                        &tid,
                        &plan,
                        plaintext,
                        &presigned,
                        key_opt.as_ref(),
                        max_retries,
                        &limiter,
                        total_plaintext_bytes,
                        total_parts,
                        &bytes_done,
                        &parts_done,
                        started_at,
                        events.as_ref(),
                        &cancel,
                        lane,
                    )
                    .await
                }
            });

            let results: Vec<Result<()>> = stream::iter(futs)
                .buffer_unordered(concurrency)
                .collect()
                .await;
            for r in results {
                r?;
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn upload_archive_batches(
        &self,
        entries: Vec<crate::tar_stream::ArchiveEntry>,
        chunk_size: usize,
        plans: &[PartPlan],
        done_set: &HashSet<u32>,
        transfer_id: &str,
        payload_key: &str,
        upload_id: &str,
        key: Option<&EncryptionKey>,
        concurrency: usize,
        batch_size: usize,
        max_retries: u32,
        limiter: BandwidthLimiter,
        total_plaintext_bytes: u64,
        total_parts: u32,
        bytes_done: Arc<AtomicU64>,
        parts_done: Arc<AtomicU64>,
        started_at: Instant,
        events: Option<&mpsc::UnboundedSender<TransferEvent>>,
        cancel: &CancelToken,
    ) -> Result<()> {
        // Bounded channel provides strict backpressure so RAM usage stays bounded even for 2 TB folders.
        let (tx, mut rx) = mpsc::channel::<(u32, Vec<u8>)>(concurrency.max(2));
        let done_clone = done_set.clone();
        let cancel_producer = cancel.clone();

        let producer = tokio::task::spawn_blocking(move || {
            let (total, _skipped) = stream_virtual_tar_chunks_skip_parts(
                &entries,
                chunk_size,
                &done_clone,
                |part_num, data| {
                    if cancel_producer.is_cancelled() {
                        return Err(KordetError::Cancelled);
                    }
                    if cancel_producer.is_paused() {
                        return Err(KordetError::Paused);
                    }
                    tx.blocking_send((part_num, data))
                        .map_err(|_| KordetError::Cancelled)
                },
            )?;
            Ok::<u64, KordetError>(total)
        });

        let plan_map: HashMap<u32, PartPlan> =
            plans.iter().map(|p| (p.part_number, p.clone())).collect();
        let mut batch_buf: Vec<(PartPlan, Vec<u8>)> = Vec::with_capacity(batch_size);
        let lane_counter = Arc::new(AtomicU64::new(0));

        while let Some((part_num, data)) = rx.recv().await {
            let Some(plan) = plan_map.get(&part_num).cloned() else {
                continue;
            };
            batch_buf.push((plan, data));
            if batch_buf.len() >= batch_size {
                flush_archive_batch(
                    &self.s3,
                    &self.state,
                    transfer_id,
                    payload_key,
                    upload_id,
                    &mut batch_buf,
                    key,
                    concurrency,
                    max_retries,
                    &limiter,
                    total_plaintext_bytes,
                    total_parts,
                    &bytes_done,
                    &parts_done,
                    started_at,
                    events,
                    cancel,
                    &lane_counter,
                )
                .await?;
            }
        }

        if !batch_buf.is_empty() {
            flush_archive_batch(
                &self.s3,
                &self.state,
                transfer_id,
                payload_key,
                upload_id,
                &mut batch_buf,
                key,
                concurrency,
                max_retries,
                &limiter,
                total_plaintext_bytes,
                total_parts,
                &bytes_done,
                &parts_done,
                started_at,
                events,
                cancel,
                &lane_counter,
            )
            .await?;
        }

        producer
            .await
            .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;
        Ok(())
    }

    /// Downloads a transfer via parallel HTTP `Range` requests, decrypts each chunk, verifies
    /// `BLAKE3` hashes (re-fetching any corrupted chunk automatically), verifies the Merkle root,
    /// and extracts archives safely.
    pub async fn download_transfer(
        &self,
        link: &ShareLink,
        dest_dir: &Path,
        opts: DownloadOptions,
        events: Option<mpsc::UnboundedSender<TransferEvent>>,
        cancel: CancelToken,
    ) -> Result<DownloadResult> {
        fs::create_dir_all(dest_dir)?;
        let manifest_raw = self
            .s3
            .get_object(&manifest_object_key(&link.transfer_id))
            .await?;
        let manifest: TransferManifest = serde_json::from_slice(&manifest_raw)?;

        if manifest.encrypted && link.key.is_none() {
            return Err(KordetError::Crypto(
                "transfer is encrypted; share link must include #k=<key>".into(),
            ));
        }

        let staging_path = dest_dir.join(format!(".kordet-{}.part", manifest.transfer_id));
        let final_path = dest_dir.join(&manifest.source_name);

        let now = Timestamp::now();
        let dl_record_id = format!("dl-{}", manifest.transfer_id);
        self.state.upsert_transfer(&TransferRecord {
            transfer_id: dl_record_id.clone(),
            direction: TransferDirection::Download,
            source_path: dest_dir.display().to_string(),
            source_name: manifest.source_name.clone(),
            is_archive: manifest.is_archive,
            bucket: self.s3.config().bucket.clone(),
            endpoint: self.s3.config().endpoint.clone(),
            payload_key: manifest.payload_key.clone(),
            upload_id: None,
            encrypted: manifest.encrypted,
            key_b64: None,
            share_link: Some(link.to_https_url(self.s3.config().portal_base_url.as_deref())),
            chunk_size: manifest.chunk_size,
            total_plaintext_bytes: manifest.total_plaintext_bytes,
            total_ciphertext_bytes: manifest.total_ciphertext_bytes,
            total_parts: manifest.total_parts,
            completed_parts: 0,
            completed_bytes: 0,
            merkle_root: Some(manifest.merkle_root.clone()),
            status: TransferStatus::InProgress,
            last_error: None,
            created_at: now,
            expires_at: manifest.expires_at,
            updated_at: now,
        })?;

        if let Some(tx) = &events {
            let _ = tx.send(TransferEvent::Started {
                transfer_id: manifest.transfer_id.clone(),
                direction: TransferDirection::Download,
                source_name: manifest.source_name.clone(),
                total_bytes: manifest.total_plaintext_bytes,
                total_parts: manifest.total_parts,
                share_link: None,
            });
        }

        // Pre-allocate staging file for lock-free random-offset writes.
        {
            let file = OpenOptions::new()
                .create(true)
                .write(true)
                .truncate(false)
                .open(&staging_path)?;
            file.set_len(manifest.total_plaintext_bytes)?;
        }

        let prev_done = self.state.get_completed_parts(&dl_record_id)?;
        let done_set: HashSet<u32> = prev_done.iter().map(|r| r.part_number).collect();
        let already_bytes: u64 = prev_done.iter().map(|r| r.plaintext_len).sum();

        let bytes_done = Arc::new(AtomicU64::new(already_bytes));
        let parts_done = Arc::new(AtomicU64::new(done_set.len() as u64));
        let started_at = Instant::now();
        let concurrency = opts.concurrency.max(1);
        let limiter = BandwidthLimiter::new(opts.max_rate_bps);
        let lane_counter = Arc::new(AtomicU64::new(0));

        let pending: Vec<PartRecord> = manifest
            .parts
            .iter()
            .filter(|p| !done_set.contains(&p.part_number))
            .cloned()
            .collect();

        let futs = pending.into_iter().map(|part| {
            let s3 = self.s3.clone();
            let state = self.state.clone();
            let dl_id = dl_record_id.clone();
            let tid = manifest.transfer_id.clone();
            let payload_key = manifest.payload_key.clone();
            let key_opt = link.key.clone();
            let staging = staging_path.clone();
            let limiter = limiter.clone();
            let bytes_done = bytes_done.clone();
            let parts_done = parts_done.clone();
            let events = events.clone();
            let cancel = cancel.clone();
            let lane_counter = lane_counter.clone();
            let total_bytes = manifest.total_plaintext_bytes;
            let total_parts = manifest.total_parts;
            let max_retries = opts.max_part_retries;

            async move {
                let lane = (lane_counter.fetch_add(1, Ordering::Relaxed) as usize) % concurrency;
                if let Some(tx) = &events {
                    let _ = tx.send(TransferEvent::LaneState {
                        lane,
                        part_number: part.part_number,
                        active: true,
                        verified: false,
                    });
                }

                let start = part.ciphertext_offset;
                let end = part.ciphertext_offset + part.ciphertext_len.saturating_sub(1);

                let mut attempt = 0u32;
                let plaintext = loop {
                    cancel.check()?;
                    attempt += 1;

                    let chunk_res: Result<Vec<u8>> = async {
                        let wire = if part.ciphertext_len == 0 {
                            Bytes::new()
                        } else {
                            s3.get_object_range(&payload_key, start, end).await?
                        };
                        limiter.acquire(wire.len() as u64).await;

                        let wire_hash = blake3_hex(&wire);
                        if wire_hash != part.wire_blake3_hash {
                            return Err(KordetError::IntegrityMismatch {
                                part_number: part.part_number,
                                expected: part.wire_blake3_hash.clone(),
                                actual: wire_hash,
                            });
                        }

                        let pt = if let Some(key) = key_opt.as_ref() {
                            decrypt_chunk(key, &tid, part.part_number, part.plaintext_len, &wire)?
                        } else {
                            wire.to_vec()
                        };

                        let pt_hash = blake3_hex(&pt);
                        if pt_hash != part.blake3_hash {
                            return Err(KordetError::IntegrityMismatch {
                                part_number: part.part_number,
                                expected: part.blake3_hash.clone(),
                                actual: pt_hash,
                            });
                        }
                        Ok(pt)
                    }
                    .await;

                    match chunk_res {
                        Ok(pt) => break pt,
                        Err(err) if attempt <= max_retries => {
                            if let Some(tx) = &events {
                                let _ = tx.send(TransferEvent::PartRetrying {
                                    part_number: part.part_number,
                                    attempt,
                                    reason: err.to_string(),
                                });
                            }
                            tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt)))
                                .await;
                        }
                        Err(err) => return Err(err),
                    }
                };

                // Write verified plaintext chunk to exact offset.
                let offset = part.plaintext_offset;
                tokio::task::spawn_blocking(move || -> Result<()> {
                    let mut f = OpenOptions::new().write(true).open(&staging)?;
                    f.seek(SeekFrom::Start(offset))?;
                    f.write_all(&plaintext)?;
                    Ok(())
                })
                .await
                .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;

                state.record_part_completed(&CompletedPartRow {
                    transfer_id: dl_id,
                    part_number: part.part_number,
                    plaintext_offset: part.plaintext_offset,
                    plaintext_len: part.plaintext_len,
                    ciphertext_offset: part.ciphertext_offset,
                    ciphertext_len: part.ciphertext_len,
                    etag: part.etag.clone(),
                    blake3_hash: part.blake3_hash.clone(),
                    wire_blake3_hash: part.wire_blake3_hash.clone(),
                    completed_at: Timestamp::now(),
                })?;

                let done_b =
                    bytes_done.fetch_add(part.plaintext_len, Ordering::SeqCst) + part.plaintext_len;
                let done_p = (parts_done.fetch_add(1, Ordering::SeqCst) + 1) as u32;
                let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
                let speed = done_b as f64 / elapsed;
                let eta = if speed > 1.0 && total_bytes > done_b {
                    Some(((total_bytes - done_b) as f64 / speed).round() as u64)
                } else {
                    Some(0)
                };

                if let Some(tx) = &events {
                    let _ = tx.send(TransferEvent::LaneState {
                        lane,
                        part_number: part.part_number,
                        active: false,
                        verified: true,
                    });
                    let _ = tx.send(TransferEvent::PartCompleted {
                        part_number: part.part_number,
                        bytes_done: done_b,
                        total_bytes,
                        parts_done: done_p,
                        total_parts,
                        speed_bps: speed,
                        eta_secs: eta,
                    });
                }
                Ok::<(), KordetError>(())
            }
        });

        let results: Vec<Result<()>> = stream::iter(futs)
            .buffer_unordered(concurrency)
            .collect()
            .await;
        for r in results {
            if let Err(err) = r {
                let status = if matches!(err, KordetError::Paused) {
                    TransferStatus::Paused
                } else {
                    TransferStatus::Failed
                };
                let _ = self
                    .state
                    .update_status(&dl_record_id, status, Some(&err.to_string()));
                return Err(err);
            }
        }

        // Verify complete Merkle root across all checkpointed parts.
        let verified_rows = self.state.get_completed_parts(&dl_record_id)?;
        let hashes: Vec<String> = verified_rows
            .iter()
            .map(|r| r.blake3_hash.clone())
            .collect();
        let actual_root = compute_merkle_root(&hashes)?;
        if actual_root != manifest.merkle_root {
            return Err(KordetError::MerkleRootMismatch {
                expected: manifest.merkle_root,
                actual: actual_root,
            });
        }

        let (output_path, extracted_files) = if manifest.is_archive {
            let target_dir = final_path.clone();
            let sp = staging_path.clone();
            let count = tokio::task::spawn_blocking(move || -> Result<u64> {
                let file = File::open(&sp)?;
                let count = extract_tar_safe(file, &target_dir)?;
                Ok(count)
            })
            .await
            .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;
            let _ = fs::remove_file(&staging_path);
            (final_path, Some(count))
        } else {
            fs::rename(&staging_path, &final_path)?;
            (final_path, None)
        };

        self.state
            .update_status(&dl_record_id, TransferStatus::Completed, None)?;

        let elapsed = started_at.elapsed().as_secs_f64();
        if let Some(tx) = &events {
            let _ = tx.send(TransferEvent::Completed {
                transfer_id: manifest.transfer_id.clone(),
                total_bytes: manifest.total_plaintext_bytes,
                elapsed_secs: elapsed,
            });
        }

        Ok(DownloadResult {
            transfer_id: manifest.transfer_id,
            source_name: manifest.source_name,
            output_path,
            total_plaintext_bytes: manifest.total_plaintext_bytes,
            total_parts: manifest.total_parts,
            merkle_root: actual_root,
            extracted_files,
        })
    }

    /// Immediately purges remote objects and marks the transfer purged locally.
    pub async fn purge_transfer(&self, transfer_id: &str) -> Result<()> {
        let rec = self
            .state
            .get_transfer(transfer_id)?
            .ok_or_else(|| KordetError::TransferNotFound(transfer_id.to_string()))?;
        self.s3
            .purge_transfer(transfer_id, &rec.payload_key, rec.upload_id.as_deref())
            .await?;
        self.state
            .update_status(transfer_id, TransferStatus::Purged, None)?;
        Ok(())
    }

    /// Fetches only the remote manifest for inspecting metadata before downloading.
    pub async fn fetch_manifest(&self, transfer_id: &str) -> Result<TransferManifest> {
        let raw = self
            .s3
            .get_object(&manifest_object_key(transfer_id))
            .await?;
        Ok(serde_json::from_slice(&raw)?)
    }
}

#[allow(clippy::too_many_arguments)]
async fn flush_archive_batch(
    s3: &S3Client,
    state: &StateStore,
    transfer_id: &str,
    payload_key: &str,
    upload_id: &str,
    batch: &mut Vec<(PartPlan, Vec<u8>)>,
    key: Option<&EncryptionKey>,
    concurrency: usize,
    max_retries: u32,
    limiter: &BandwidthLimiter,
    total_plaintext_bytes: u64,
    total_parts: u32,
    bytes_done: &Arc<AtomicU64>,
    parts_done: &Arc<AtomicU64>,
    started_at: Instant,
    events: Option<&mpsc::UnboundedSender<TransferEvent>>,
    cancel: &CancelToken,
    lane_counter: &Arc<AtomicU64>,
) -> Result<()> {
    let items = std::mem::take(batch);
    let part_nums: Vec<u32> = items.iter().map(|(p, _)| p.part_number).collect();
    let signed = s3.presign_upload_part_batch(
        payload_key,
        upload_id,
        &part_nums,
        Duration::from_secs(DEFAULT_PRESIGN_TTL_SECS),
    )?;
    let url_map: HashMap<u32, String> =
        signed.into_iter().map(|p| (p.part_number, p.url)).collect();

    let futs = items.into_iter().map(|(plan, data)| {
        let s3 = s3.clone();
        let state = state.clone();
        let tid = transfer_id.to_string();
        let presigned = url_map[&plan.part_number].clone();
        let key_opt = key.cloned();
        let limiter = limiter.clone();
        let bytes_done = bytes_done.clone();
        let parts_done = parts_done.clone();
        let events = events.cloned();
        let cancel = cancel.clone();
        let lane_counter = lane_counter.clone();

        async move {
            let lane = (lane_counter.fetch_add(1, Ordering::Relaxed) as usize) % concurrency;
            if let Some(tx) = &events {
                let _ = tx.send(TransferEvent::LaneState {
                    lane,
                    part_number: plan.part_number,
                    active: true,
                    verified: false,
                });
            }
            upload_one_chunk(
                &s3,
                &state,
                &tid,
                &plan,
                data,
                &presigned,
                key_opt.as_ref(),
                max_retries,
                &limiter,
                total_plaintext_bytes,
                total_parts,
                &bytes_done,
                &parts_done,
                started_at,
                events.as_ref(),
                &cancel,
                lane,
            )
            .await
        }
    });

    let results: Vec<Result<()>> = stream::iter(futs)
        .buffer_unordered(concurrency)
        .collect()
        .await;
    for r in results {
        r?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn upload_one_chunk(
    s3: &S3Client,
    state: &StateStore,
    transfer_id: &str,
    plan: &PartPlan,
    plaintext: Vec<u8>,
    presigned_url: &str,
    key: Option<&EncryptionKey>,
    max_retries: u32,
    limiter: &BandwidthLimiter,
    total_plaintext_bytes: u64,
    total_parts: u32,
    bytes_done: &Arc<AtomicU64>,
    parts_done: &Arc<AtomicU64>,
    started_at: Instant,
    events: Option<&mpsc::UnboundedSender<TransferEvent>>,
    cancel: &CancelToken,
    lane: usize,
) -> Result<()> {
    let pt_hash = blake3_hex(&plaintext);
    let wire_vec = if let Some(k) = key {
        encrypt_chunk(k, transfer_id, plan.part_number, &plaintext)?
    } else {
        plaintext
    };
    let wire_hash = blake3_hex(&wire_vec);
    let wire = Bytes::from(wire_vec);

    let mut attempt = 0u32;
    let etag = loop {
        cancel.check()?;
        attempt += 1;
        limiter.acquire(wire.len() as u64).await;
        match s3.upload_part_presigned(presigned_url, wire.clone()).await {
            Ok(etag) => break etag,
            Err(err) if attempt <= max_retries => {
                if let Some(tx) = events {
                    let _ = tx.send(TransferEvent::PartRetrying {
                        part_number: plan.part_number,
                        attempt,
                        reason: err.to_string(),
                    });
                }
                tokio::time::sleep(Duration::from_millis(120 * u64::from(attempt))).await;
            }
            Err(err) => return Err(err),
        }
    };

    state.record_part_completed(&CompletedPartRow {
        transfer_id: transfer_id.to_string(),
        part_number: plan.part_number,
        plaintext_offset: plan.plaintext_offset,
        plaintext_len: plan.plaintext_len,
        ciphertext_offset: plan.ciphertext_offset,
        ciphertext_len: plan.ciphertext_len,
        etag,
        blake3_hash: pt_hash,
        wire_blake3_hash: wire_hash,
        completed_at: Timestamp::now(),
    })?;

    let done_b = bytes_done.fetch_add(plan.plaintext_len, Ordering::SeqCst) + plan.plaintext_len;
    let done_p = (parts_done.fetch_add(1, Ordering::SeqCst) + 1) as u32;
    let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
    let speed = done_b as f64 / elapsed;
    let eta = if speed > 1.0 && total_plaintext_bytes > done_b {
        Some(((total_plaintext_bytes - done_b) as f64 / speed).round() as u64)
    } else {
        Some(0)
    };

    if let Some(tx) = events {
        let _ = tx.send(TransferEvent::LaneState {
            lane,
            part_number: plan.part_number,
            active: false,
            verified: true,
        });
        let _ = tx.send(TransferEvent::PartCompleted {
            part_number: plan.part_number,
            bytes_done: done_b,
            total_bytes: total_plaintext_bytes,
            parts_done: done_p,
            total_parts,
            speed_bps: speed,
            eta_secs: eta,
        });
    }

    Ok(())
}

/// Downloads, decrypts, verifies (per-chunk `BLAKE3` + Merkle root), and safely extracts a
/// transfer using **zero bucket credentials** via embedded presigned GET URLs (`?m=...&p=...#k=...`).
pub async fn download_from_presigned_link(
    link: &ShareLink,
    dest_dir: &Path,
    state: &StateStore,
    opts: DownloadOptions,
    events: Option<mpsc::UnboundedSender<TransferEvent>>,
    cancel: CancelToken,
) -> Result<DownloadResult> {
    let manifest_url = link.manifest_url.as_deref().ok_or_else(|| {
        KordetError::InvalidLink("share link missing presigned manifest URL (m=)".into())
    })?;
    let payload_url = link.payload_url.as_deref().ok_or_else(|| {
        KordetError::InvalidLink("share link missing presigned payload URL (p=)".into())
    })?;

    let http = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(20))
        .timeout(Duration::from_secs(600))
        .pool_max_idle_per_host(32)
        .build()?;

    fs::create_dir_all(dest_dir)?;
    let manifest_raw = get_object_anonymous(&http, manifest_url).await?;
    let manifest: TransferManifest = serde_json::from_slice(&manifest_raw)?;

    if manifest.encrypted && link.key.is_none() {
        return Err(KordetError::Crypto(
            "transfer is encrypted; share link must include #k=<key>".into(),
        ));
    }

    let staging_path = dest_dir.join(format!(".kordet-{}.part", manifest.transfer_id));
    let final_path = dest_dir.join(&manifest.source_name);
    let now = Timestamp::now();
    let dl_record_id = format!("dl-{}", manifest.transfer_id);

    state.upsert_transfer(&TransferRecord {
        transfer_id: dl_record_id.clone(),
        direction: TransferDirection::Download,
        source_path: dest_dir.display().to_string(),
        source_name: manifest.source_name.clone(),
        is_archive: manifest.is_archive,
        bucket: link.bucket.clone().unwrap_or_else(|| "presigned".into()),
        endpoint: link.endpoint.clone().unwrap_or_else(|| "presigned".into()),
        payload_key: manifest.payload_key.clone(),
        upload_id: None,
        encrypted: manifest.encrypted,
        key_b64: None,
        share_link: Some(link.to_https_url(None)),
        chunk_size: manifest.chunk_size,
        total_plaintext_bytes: manifest.total_plaintext_bytes,
        total_ciphertext_bytes: manifest.total_ciphertext_bytes,
        total_parts: manifest.total_parts,
        completed_parts: 0,
        completed_bytes: 0,
        merkle_root: Some(manifest.merkle_root.clone()),
        status: TransferStatus::InProgress,
        last_error: None,
        created_at: now,
        expires_at: manifest.expires_at,
        updated_at: now,
    })?;

    if let Some(tx) = &events {
        let _ = tx.send(TransferEvent::Started {
            transfer_id: manifest.transfer_id.clone(),
            direction: TransferDirection::Download,
            source_name: manifest.source_name.clone(),
            total_bytes: manifest.total_plaintext_bytes,
            total_parts: manifest.total_parts,
            share_link: None,
        });
    }

    {
        let file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(false)
            .open(&staging_path)?;
        file.set_len(manifest.total_plaintext_bytes)?;
    }

    let prev_done = state.get_completed_parts(&dl_record_id)?;
    let done_set: HashSet<u32> = prev_done.iter().map(|r| r.part_number).collect();
    let already_bytes: u64 = prev_done.iter().map(|r| r.plaintext_len).sum();
    let bytes_done = Arc::new(AtomicU64::new(already_bytes));
    let parts_done = Arc::new(AtomicU64::new(done_set.len() as u64));
    let started_at = Instant::now();
    let concurrency = opts.concurrency.max(1);
    let limiter = BandwidthLimiter::new(opts.max_rate_bps);
    let lane_counter = Arc::new(AtomicU64::new(0));

    let pending: Vec<PartRecord> = manifest
        .parts
        .iter()
        .filter(|p| !done_set.contains(&p.part_number))
        .cloned()
        .collect();

    let futs = pending.into_iter().map(|part| {
        let http = http.clone();
        let state = state.clone();
        let dl_id = dl_record_id.clone();
        let tid = manifest.transfer_id.clone();
        let payload_url = payload_url.to_string();
        let key_opt = link.key.clone();
        let staging = staging_path.clone();
        let limiter = limiter.clone();
        let bytes_done = bytes_done.clone();
        let parts_done = parts_done.clone();
        let events = events.clone();
        let cancel = cancel.clone();
        let lane_counter = lane_counter.clone();
        let total_bytes = manifest.total_plaintext_bytes;
        let total_parts = manifest.total_parts;
        let max_retries = opts.max_part_retries;

        async move {
            let lane = (lane_counter.fetch_add(1, Ordering::Relaxed) as usize) % concurrency;
            let start = part.ciphertext_offset;
            let end = part.ciphertext_offset + part.ciphertext_len.saturating_sub(1);
            let mut attempt = 0u32;

            let plaintext = loop {
                cancel.check()?;
                attempt += 1;
                let res: Result<Vec<u8>> = async {
                    let wire = if part.ciphertext_len == 0 {
                        Bytes::new()
                    } else {
                        get_object_range_anonymous(&http, &payload_url, start, end).await?
                    };
                    limiter.acquire(wire.len() as u64).await;
                    let wire_hash = blake3_hex(&wire);
                    if wire_hash != part.wire_blake3_hash {
                        return Err(KordetError::IntegrityMismatch {
                            part_number: part.part_number,
                            expected: part.wire_blake3_hash.clone(),
                            actual: wire_hash,
                        });
                    }
                    let pt = if let Some(key) = key_opt.as_ref() {
                        decrypt_chunk(key, &tid, part.part_number, part.plaintext_len, &wire)?
                    } else {
                        wire.to_vec()
                    };
                    let pt_hash = blake3_hex(&pt);
                    if pt_hash != part.blake3_hash {
                        return Err(KordetError::IntegrityMismatch {
                            part_number: part.part_number,
                            expected: part.blake3_hash.clone(),
                            actual: pt_hash,
                        });
                    }
                    Ok(pt)
                }
                .await;

                match res {
                    Ok(pt) => break pt,
                    Err(err) if attempt <= max_retries => {
                        if let Some(tx) = &events {
                            let _ = tx.send(TransferEvent::PartRetrying {
                                part_number: part.part_number,
                                attempt,
                                reason: err.to_string(),
                            });
                        }
                        tokio::time::sleep(Duration::from_millis(100 * u64::from(attempt))).await;
                    }
                    Err(err) => return Err(err),
                }
            };

            let offset = part.plaintext_offset;
            tokio::task::spawn_blocking(move || -> Result<()> {
                let mut f = OpenOptions::new().write(true).open(&staging)?;
                f.seek(SeekFrom::Start(offset))?;
                f.write_all(&plaintext)?;
                Ok(())
            })
            .await
            .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;

            state.record_part_completed(&CompletedPartRow {
                transfer_id: dl_id,
                part_number: part.part_number,
                plaintext_offset: part.plaintext_offset,
                plaintext_len: part.plaintext_len,
                ciphertext_offset: part.ciphertext_offset,
                ciphertext_len: part.ciphertext_len,
                etag: part.etag.clone(),
                blake3_hash: part.blake3_hash.clone(),
                wire_blake3_hash: part.wire_blake3_hash.clone(),
                completed_at: Timestamp::now(),
            })?;

            let done_b =
                bytes_done.fetch_add(part.plaintext_len, Ordering::SeqCst) + part.plaintext_len;
            let done_p = (parts_done.fetch_add(1, Ordering::SeqCst) + 1) as u32;
            let elapsed = started_at.elapsed().as_secs_f64().max(0.001);
            let speed = done_b as f64 / elapsed;
            let eta = if speed > 1.0 && total_bytes > done_b {
                Some(((total_bytes - done_b) as f64 / speed).round() as u64)
            } else {
                Some(0)
            };

            if let Some(tx) = &events {
                let _ = tx.send(TransferEvent::LaneState {
                    lane,
                    part_number: part.part_number,
                    active: false,
                    verified: true,
                });
                let _ = tx.send(TransferEvent::PartCompleted {
                    part_number: part.part_number,
                    bytes_done: done_b,
                    total_bytes,
                    parts_done: done_p,
                    total_parts,
                    speed_bps: speed,
                    eta_secs: eta,
                });
            }
            Ok::<(), KordetError>(())
        }
    });

    let results: Vec<Result<()>> = stream::iter(futs)
        .buffer_unordered(concurrency)
        .collect()
        .await;
    for r in results {
        r?;
    }

    let verified_rows = state.get_completed_parts(&dl_record_id)?;
    let hashes: Vec<String> = verified_rows
        .iter()
        .map(|r| r.blake3_hash.clone())
        .collect();
    let actual_root = compute_merkle_root(&hashes)?;
    if actual_root != manifest.merkle_root {
        return Err(KordetError::MerkleRootMismatch {
            expected: manifest.merkle_root,
            actual: actual_root,
        });
    }

    let (output_path, extracted_files) = if manifest.is_archive {
        let target_dir = final_path.clone();
        let sp = staging_path.clone();
        let count = tokio::task::spawn_blocking(move || -> Result<u64> {
            let file = File::open(&sp)?;
            extract_tar_safe(file, &target_dir)
        })
        .await
        .map_err(|e| KordetError::Io(std::io::Error::other(e.to_string())))??;
        let _ = fs::remove_file(&staging_path);
        (final_path, Some(count))
    } else {
        fs::rename(&staging_path, &final_path)?;
        (final_path, None)
    };

    state.update_status(&dl_record_id, TransferStatus::Completed, None)?;
    if let Some(tx) = &events {
        let _ = tx.send(TransferEvent::Completed {
            transfer_id: manifest.transfer_id.clone(),
            total_bytes: manifest.total_plaintext_bytes,
            elapsed_secs: started_at.elapsed().as_secs_f64(),
        });
    }

    Ok(DownloadResult {
        transfer_id: manifest.transfer_id,
        source_name: manifest.source_name,
        output_path,
        total_plaintext_bytes: manifest.total_plaintext_bytes,
        total_parts: manifest.total_parts,
        merkle_root: actual_root,
        extracted_files,
    })
}
