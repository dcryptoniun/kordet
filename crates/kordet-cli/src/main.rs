//! Kordet CLI (`kordet`) — effortless, resumable, zero-knowledge 2 TB+ transfers.

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};
use indicatif::{ProgressBar, ProgressStyle};
use jiff::Timestamp;
use kordet_core::{
    CancelToken, DownloadOptions, SendOptions, ShareLink, StateStore, TransferEngine,
    TransferEvent, TransferStatus, estimate_r2_cost_usd, format_bytes, format_duration,
    parse_expiry_seconds, parse_rate_bytes_per_sec,
};
use kordet_r2_setup::{
    CLOUDFLARE_TOKEN_SETUP_URL, KordetConfig, ProviderKind, R2SetupClient, SmartCredentialStore,
    StorageProfile, derive_r2_s3_secret_from_token,
};
use kordet_theme::{default_themes_dir, load_all_themes};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use tokio::sync::mpsc;

#[derive(Debug, Parser)]
#[command(
    name = "kordet",
    version,
    about = "Effortless, resumable, zero-knowledge encrypted 2 TB+ file transfers over BYO Cloudflare R2 / S3."
)]
struct Cli {
    /// Override storage profile name (defaults to active profile).
    #[arg(long, global = true)]
    profile: Option<String>,

    /// Emit machine-readable JSON output.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// 60-second Cloudflare R2 setup wizard (or --manual for B2 / S3 / MinIO / Wasabi).
    Init {
        /// Profile name to save (defaults to "default").
        #[arg(long, default_value = "default")]
        name: String,

        /// Configure an S3-compatible provider manually instead of the R2 API wizard.
        #[arg(long)]
        manual: bool,

        /// Provider kind for manual setup (r2, b2, s3, minio, wasabi, custom).
        #[arg(long, default_value = "custom")]
        provider: String,

        /// Direct S3 endpoint URL (e.g. https://<account>.r2.cloudflarestorage.com).
        #[arg(long)]
        endpoint: Option<String>,

        /// Bucket region (use "auto" for Cloudflare R2).
        #[arg(long, default_value = "auto")]
        region: String,

        /// Bucket name.
        #[arg(long)]
        bucket: Option<String>,

        /// S3 access key ID (or Cloudflare API token ID).
        #[arg(long)]
        access_key_id: Option<String>,

        /// S3 secret access key (reads from env KORDET_SECRET_KEY or prompts if omitted).
        #[arg(long, env = "KORDET_SECRET_KEY")]
        secret_access_key: Option<String>,

        /// Cloudflare API token for automated R2 bucket/CORS/lifecycle provisioning.
        #[arg(long, env = "CLOUDFLARE_API_TOKEN")]
        cloudflare_token: Option<String>,

        /// Cloudflare Account ID (auto-detected if token has access to one account).
        #[arg(long)]
        account_id: Option<String>,

        /// Auto-expiry lifecycle days for completed transfers.
        #[arg(long, default_value_t = 7)]
        expire_days: u32,

        /// Hours after which incomplete multipart uploads are auto-aborted.
        #[arg(long, default_value_t = 48)]
        abort_hours: u32,

        /// Optional custom self-hosted receiver portal base URL.
        #[arg(long)]
        portal_url: Option<String>,
    },

    /// Upload a file or directory (streamed as virtual .tar) and print its encrypted share link.
    Send {
        /// File or directory to transfer.
        path: PathBuf,

        /// Expiry duration (e.g. 24h, 3d, 7d).
        #[arg(long, default_value = "7d")]
        expire: String,

        /// Disable zero-knowledge XChaCha20-Poly1305 encryption.
        #[arg(long)]
        no_encrypt: bool,

        /// Bandwidth cap (e.g. 50MB, 100Mbps, unlimited).
        #[arg(long)]
        max_rate: Option<String>,

        /// Number of parallel upload lanes.
        #[arg(long, default_value_t = 8)]
        concurrency: usize,

        /// Custom chunk size override in bytes (e.g. for testing).
        #[arg(long)]
        chunk_size: Option<u64>,

        /// Override portal base URL for the generated share link.
        #[arg(long)]
        portal_url: Option<String>,

        /// Embed presigned GET URLs so recipients can download without bucket credentials (max 7d TTL).
        #[arg(long)]
        presigned_link: bool,

        /// Suppress terminal progress bar.
        #[arg(long)]
        no_progress: bool,
    },

    /// Download and verify a transfer from a Kordet link (`https://...#k=...` or `kordet://...`).
    Get {
        /// Share link including `#k=<key>` for encrypted transfers.
        link: String,

        /// Destination directory (defaults to current directory).
        #[arg(short, long, default_value = ".")]
        output: PathBuf,

        /// Bandwidth cap (e.g. 50MB, 100Mbps, unlimited).
        #[arg(long)]
        max_rate: Option<String>,

        /// Number of parallel HTTP Range download lanes.
        #[arg(long, default_value_t = 8)]
        concurrency: usize,

        /// Suppress terminal progress bar.
        #[arg(long)]
        no_progress: bool,
    },

    /// Resume a paused or interrupted upload from local SQLite WAL checkpoints.
    Resume {
        /// Transfer ID to resume.
        transfer_id: String,

        /// Number of parallel upload lanes.
        #[arg(long, default_value_t = 8)]
        concurrency: usize,

        /// Bandwidth cap (e.g. 50MB, 100Mbps, unlimited).
        #[arg(long)]
        max_rate: Option<String>,

        /// Suppress terminal progress bar.
        #[arg(long)]
        no_progress: bool,
    },

    /// Show live status of active transfers or details for a specific transfer ID.
    Status {
        /// Optional transfer ID filter.
        transfer_id: Option<String>,
    },

    /// List transfer history, remaining expiry, and estimated R2 storage cost.
    List,

    /// Immediately purge remote objects and abort any active multipart upload.
    Purge {
        /// Transfer ID to delete from the bucket.
        transfer_id: String,

        /// Skip confirmation prompt.
        #[arg(short, long)]
        yes: bool,
    },

    /// Inspect active configuration or verify bucket connectivity.
    Config {
        /// Probe bucket connectivity with a signed HEAD request.
        #[arg(long)]
        check: bool,
    },

    /// List built-in and custom JSON themes.
    Themes,
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    let cli = Cli::parse();
    let cfg_path = KordetConfig::default_path();
    let creds = SmartCredentialStore::default();

    match cli.command {
        Commands::Init {
            name,
            manual,
            provider,
            endpoint,
            region,
            bucket,
            access_key_id,
            secret_access_key,
            cloudflare_token,
            account_id,
            expire_days,
            abort_hours,
            portal_url,
        } => {
            cmd_init(
                &cfg_path,
                &creds,
                cli.json,
                name,
                manual,
                provider,
                endpoint,
                region,
                bucket,
                access_key_id,
                secret_access_key,
                cloudflare_token,
                account_id,
                expire_days,
                abort_hours,
                portal_url,
            )
            .await
        }
        Commands::Send {
            path,
            expire,
            no_encrypt,
            max_rate,
            concurrency,
            chunk_size,
            portal_url,
            presigned_link,
            no_progress,
        } => {
            let engine = build_engine(&cfg_path, &creds, cli.profile.as_deref())?;
            let expiry_secs = parse_expiry_seconds(&expire).with_context(|| {
                format!("invalid --expire value '{expire}' (use e.g. 24h, 3d, 7d)")
            })?;
            let max_rate_bps = match max_rate.as_deref() {
                Some(r) => parse_rate_bytes_per_sec(r)?,
                None => None,
            };

            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let show_bar = !no_progress && !cli.json;
            let bar_task = tokio::spawn(drive_progress_bar(ev_rx, show_bar));

            let res = engine
                .send_path(
                    &path,
                    SendOptions {
                        expiry_secs,
                        encrypt: !no_encrypt,
                        concurrency,
                        max_rate_bps,
                        chunk_size_override: chunk_size,
                        portal_base_url: portal_url,
                        embed_presigned_download: presigned_link,
                        ..Default::default()
                    },
                    Some(ev_tx),
                    CancelToken::new(),
                )
                .await;
            let _ = bar_task.await;
            let up = res?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "transfer_id": up.transfer_id,
                        "source_name": up.source_name,
                        "is_archive": up.is_archive,
                        "total_plaintext_bytes": up.total_plaintext_bytes,
                        "total_parts": up.total_parts,
                        "encrypted": up.encrypted,
                        "merkle_root": up.merkle_root,
                        "share_link": up.share_link,
                        "deep_link": up.deep_link,
                        "estimated_r2_cost_usd": up.estimated_r2_cost_usd,
                    }))?
                );
            } else {
                println!();
                println!("Transfer complete: {}", up.source_name);
                println!("  ID:           {}", up.transfer_id);
                println!(
                    "  Size:         {} ({} parts{})",
                    format_bytes(up.total_plaintext_bytes),
                    up.total_parts,
                    if up.is_archive { ", virtual tar" } else { "" }
                );
                println!(
                    "  Encryption:   {}",
                    if up.encrypted {
                        "XChaCha20-Poly1305 (zero-knowledge)"
                    } else {
                        "Disabled"
                    }
                );
                println!("  BLAKE3 Root:  {}", up.merkle_root);
                println!(
                    "  Est. R2 Cost: ${:.4} ({} retention, $0 egress)",
                    up.estimated_r2_cost_usd,
                    format_duration(expiry_secs)
                );
                println!();
                println!("  Share Link:   {}", up.share_link);
                println!("  Deep Link:    {}", up.deep_link);
            }
            Ok(())
        }
        Commands::Get {
            link,
            output,
            max_rate,
            concurrency,
            no_progress,
        } => {
            let parsed_link = ShareLink::parse(&link)?;
            let max_rate_bps = match max_rate.as_deref() {
                Some(r) => parse_rate_bytes_per_sec(r)?,
                None => None,
            };

            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let show_bar = !no_progress && !cli.json;
            let bar_task = tokio::spawn(drive_progress_bar(ev_rx, show_bar));

            let dl_opts = DownloadOptions {
                concurrency,
                max_rate_bps,
                ..Default::default()
            };

            let res = if parsed_link.has_presigned_download() {
                let state = StateStore::open(&StateStore::default_path())?;
                kordet_core::download_from_presigned_link(
                    &parsed_link,
                    &output,
                    &state,
                    dl_opts,
                    Some(ev_tx),
                    CancelToken::new(),
                )
                .await
            } else {
                let engine = build_engine(&cfg_path, &creds, cli.profile.as_deref())?;
                engine
                    .download_transfer(
                        &parsed_link,
                        &output,
                        dl_opts,
                        Some(ev_tx),
                        CancelToken::new(),
                    )
                    .await
            };
            let _ = bar_task.await;
            let dl = res?;

            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "transfer_id": dl.transfer_id,
                        "source_name": dl.source_name,
                        "output_path": dl.output_path,
                        "total_plaintext_bytes": dl.total_plaintext_bytes,
                        "total_parts": dl.total_parts,
                        "merkle_root": dl.merkle_root,
                        "extracted_files": dl.extracted_files,
                    }))?
                );
            } else {
                println!();
                println!("Download verified & complete: {}", dl.output_path.display());
                println!(
                    "  Size:         {} ({} parts)",
                    format_bytes(dl.total_plaintext_bytes),
                    dl.total_parts
                );
                if let Some(files) = dl.extracted_files {
                    println!("  Extracted:    {files} files");
                }
                println!("  BLAKE3 Root:  {} (verified)", dl.merkle_root);
            }
            Ok(())
        }
        Commands::Resume {
            transfer_id,
            concurrency,
            max_rate,
            no_progress,
        } => {
            let engine = build_engine(&cfg_path, &creds, cli.profile.as_deref())?;
            let rec = engine
                .state()
                .get_transfer(&transfer_id)?
                .with_context(|| format!("transfer '{transfer_id}' not found in local state"))?;
            let max_rate_bps = match max_rate.as_deref() {
                Some(r) => parse_rate_bytes_per_sec(r)?,
                None => None,
            };
            let remaining_secs = rec
                .expires_at
                .duration_since(Timestamp::now())
                .as_secs()
                .max(3600) as u64;
            let (ev_tx, ev_rx) = mpsc::unbounded_channel();
            let bar_task = tokio::spawn(drive_progress_bar(ev_rx, !no_progress && !cli.json));
            let up = engine
                .send_path(
                    &PathBuf::from(&rec.source_path),
                    SendOptions {
                        transfer_id: Some(rec.transfer_id),
                        expiry_secs: remaining_secs,
                        encrypt: rec.encrypted,
                        concurrency,
                        max_rate_bps,
                        chunk_size_override: Some(rec.chunk_size),
                        ..Default::default()
                    },
                    Some(ev_tx),
                    CancelToken::new(),
                )
                .await;
            let _ = bar_task.await;
            let up = up?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::json!({ "transfer_id": up.transfer_id, "share_link": up.share_link })
                );
            } else {
                println!("Resumed & completed: {}", up.share_link);
            }
            Ok(())
        }
        Commands::Status { transfer_id } => {
            let store = StateStore::open(&StateStore::default_path())?;
            let items = if let Some(id) = transfer_id {
                store.get_transfer(&id)?.into_iter().collect::<Vec<_>>()
            } else {
                store
                    .list_transfers()?
                    .into_iter()
                    .filter(|t| {
                        matches!(
                            t.status,
                            TransferStatus::Pending
                                | TransferStatus::InProgress
                                | TransferStatus::Paused
                                | TransferStatus::Failed
                        )
                    })
                    .collect()
            };

            if cli.json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No active transfers. Use `kordet list` to view completed history.");
            } else {
                for t in items {
                    let pct = if t.total_parts > 0 {
                        (t.completed_parts as f64 / t.total_parts as f64) * 100.0
                    } else {
                        0.0
                    };
                    println!(
                        "{}  [{:?}]  {}  {:.1}% ({}/{} parts, {}/{})",
                        t.transfer_id,
                        t.status,
                        t.source_name,
                        pct,
                        t.completed_parts,
                        t.total_parts,
                        format_bytes(t.completed_bytes),
                        format_bytes(t.total_plaintext_bytes)
                    );
                }
            }
            Ok(())
        }
        Commands::List => {
            let store = StateStore::open(&StateStore::default_path())?;
            let items = store.list_transfers()?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&items)?);
            } else if items.is_empty() {
                println!("No transfers recorded yet. Try `kordet send <path>`.");
            } else {
                println!(
                    "{:<38} {:<10} {:<12} {:<12} {:<10} NAME",
                    "ID", "DIR", "STATUS", "SIZE", "EST. COST"
                );
                for t in items {
                    let dur_secs =
                        t.expires_at.duration_since(t.created_at).as_secs().max(0) as u64;
                    let cost = estimate_r2_cost_usd(t.total_ciphertext_bytes, dur_secs);
                    println!(
                        "{:<38} {:<10} {:<12} {:<12} ${:<9.4} {}",
                        t.transfer_id,
                        t.direction.as_str(),
                        t.status.as_str(),
                        format_bytes(t.total_plaintext_bytes),
                        cost,
                        t.source_name
                    );
                }
            }
            Ok(())
        }
        Commands::Purge { transfer_id, yes } => {
            if !yes && !cli.json {
                print!("Purge transfer '{transfer_id}' from remote bucket immediately? [y/N]: ");
                io::stdout().flush()?;
                let mut answer = String::new();
                io::stdin().read_line(&mut answer)?;
                if !answer.trim().eq_ignore_ascii_case("y") {
                    println!("Aborted.");
                    return Ok(());
                }
            }
            let engine = build_engine(&cfg_path, &creds, cli.profile.as_deref())?;
            engine.purge_transfer(&transfer_id).await?;
            if cli.json {
                println!("{}", serde_json::json!({ "purged": transfer_id }));
            } else {
                println!("Purged transfer '{transfer_id}' from bucket.");
            }
            Ok(())
        }
        Commands::Config { check } => {
            let cfg = KordetConfig::load(&cfg_path)?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&cfg)?);
            } else {
                println!("Config path:    {}", cfg_path.display());
                println!(
                    "Active profile: {}",
                    cfg.active_profile.as_deref().unwrap_or("(none)")
                );
                println!("Theme:          {}", cfg.theme);
                println!("Encrypt def:    {}", cfg.default_encrypt);
                for p in cfg.profiles.values() {
                    println!(
                        "  - {} ({}) -> {} / {} (expiry {}d, abort {}h)",
                        p.name,
                        p.provider.display_name(),
                        p.endpoint,
                        p.bucket,
                        p.default_expiry_days,
                        p.abort_incomplete_hours
                    );
                }
            }
            if check {
                let s3_cfg = cfg.resolve_storage_config(cli.profile.as_deref(), &creds)?;
                let client = kordet_core::S3Client::new(s3_cfg)?;
                client.head_bucket().await?;
                if !cli.json {
                    println!("Bucket connectivity check: OK");
                }
            }
            Ok(())
        }
        Commands::Themes => {
            let themes = load_all_themes(&default_themes_dir());
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&themes)?);
            } else {
                for t in themes {
                    println!(
                        "{:<18} {:<16} ({:?})  accent={}",
                        t.id, t.name, t.mode, t.colors.accent
                    );
                }
            }
            Ok(())
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn cmd_init(
    cfg_path: &Path,
    creds: &SmartCredentialStore,
    json_out: bool,
    name: String,
    manual: bool,
    provider: String,
    endpoint: Option<String>,
    region: String,
    bucket: Option<String>,
    access_key_id: Option<String>,
    secret_access_key: Option<String>,
    cloudflare_token: Option<String>,
    account_id: Option<String>,
    expire_days: u32,
    abort_hours: u32,
    portal_url: Option<String>,
) -> Result<()> {
    let mut cfg = KordetConfig::load(cfg_path)?;

    if manual {
        let kind = match provider.to_ascii_lowercase().as_str() {
            "r2" | "cloudflare" | "cloudflare-r2" => ProviderKind::CloudflareR2,
            "b2" | "backblaze" => ProviderKind::BackblazeB2,
            "s3" | "aws" => ProviderKind::AwsS3,
            "minio" => ProviderKind::Minio,
            "wasabi" => ProviderKind::Wasabi,
            _ => ProviderKind::CustomS3,
        };
        let ep = prompt_if_missing(endpoint, "S3 Endpoint URL")?;
        let bkt = prompt_if_missing(bucket, "Bucket name")?;
        let ak = prompt_if_missing(access_key_id, "Access Key ID")?;
        let sk = match secret_access_key {
            Some(v) => v,
            None => rpassword::prompt_password("Secret Access Key: ")?,
        };

        let profile = StorageProfile {
            name: name.clone(),
            provider: kind,
            endpoint: ep,
            region,
            bucket: bkt,
            access_key_id: ak,
            force_path_style: true,
            default_expiry_days: expire_days,
            abort_incomplete_hours: abort_hours,
            portal_base_url: portal_url,
            account_id: None,
        };
        // Validate endpoint safety immediately.
        let check = kordet_core::StorageConfig {
            endpoint: profile.endpoint.clone(),
            region: profile.region.clone(),
            bucket: profile.bucket.clone(),
            access_key_id: profile.access_key_id.clone(),
            secret_access_key: sk.clone(),
            force_path_style: true,
            portal_base_url: profile.portal_base_url.clone(),
        };
        check.validate()?;
        cfg.add_profile(profile.clone(), &sk, creds, true)?;
        cfg.save(cfg_path)?;

        if json_out {
            println!("{}", serde_json::to_string_pretty(&profile)?);
        } else {
            println!(
                "Saved {} profile '{}' ({}/{}) to {}",
                kind.display_name(),
                profile.name,
                profile.endpoint,
                profile.bucket,
                cfg_path.display()
            );
        }
        return Ok(());
    }

    // Guided 60-second Cloudflare R2 wizard.
    if !json_out {
        println!("Kordet 60-Second Cloudflare R2 Setup Wizard");
        println!("------------------------------------------");
        println!("1. Create a scoped API token (`Account.Cloudflare R2 Storage:Edit`):");
        println!("   {CLOUDFLARE_TOKEN_SETUP_URL}");
        println!();
    }

    let token = match cloudflare_token {
        Some(t) => t,
        None => rpassword::prompt_password("Paste Cloudflare API Token: ")?,
    };
    if token.trim().is_empty() {
        bail!("Cloudflare API token cannot be empty");
    }

    let r2 = R2SetupClient::new(token.trim());
    let resolved_account = match account_id {
        Some(id) => id,
        None => {
            let accounts = r2.list_accounts().await?;
            match accounts.as_slice() {
                [] => bail!("no Cloudflare accounts accessible by this API token"),
                [single] => single.id.clone(),
                many => {
                    if json_out {
                        bail!("multiple Cloudflare accounts found; pass --account-id");
                    }
                    println!("Available accounts:");
                    for (idx, a) in many.iter().enumerate() {
                        println!("  [{}] {} ({})", idx + 1, a.name, a.id);
                    }
                    prompt_if_missing(None, "Enter Cloudflare Account ID")?
                }
            }
        }
    };

    let provisioned = r2
        .provision_kordet_bucket(
            &resolved_account,
            bucket.as_deref(),
            expire_days,
            abort_hours,
        )
        .await?;

    let token_id = prompt_if_missing(access_key_id, "R2 Access Key ID (Token ID)")?;
    let derived_secret =
        secret_access_key.unwrap_or_else(|| derive_r2_s3_secret_from_token(&token));

    let profile = StorageProfile {
        name: name.clone(),
        provider: ProviderKind::CloudflareR2,
        endpoint: provisioned.endpoint.clone(),
        region: "auto".into(),
        bucket: provisioned.bucket_name.clone(),
        access_key_id: token_id,
        force_path_style: true,
        default_expiry_days: expire_days,
        abort_incomplete_hours: abort_hours,
        portal_base_url: portal_url,
        account_id: Some(resolved_account),
    };
    cfg.add_profile(profile, &derived_secret, creds, true)?;
    cfg.save(cfg_path)?;

    if json_out {
        println!("{}", serde_json::to_string_pretty(&provisioned)?);
    } else {
        println!();
        println!("Cloudflare R2 bucket provisioned & ready!");
        println!("  Bucket:     {}", provisioned.bucket_name);
        println!("  Endpoint:   {}", provisioned.endpoint);
        println!("  CORS:       applied (GET/HEAD/PUT/DELETE + Range)");
        println!(
            "  Lifecycle:  auto-delete after {}d, abort incomplete after {}h",
            provisioned.expire_days, provisioned.abort_incomplete_hours
        );
        println!("  Config:     {}", cfg_path.display());
    }
    Ok(())
}

fn build_engine(
    cfg_path: &Path,
    creds: &SmartCredentialStore,
    profile: Option<&str>,
) -> Result<TransferEngine> {
    let cfg = KordetConfig::load(cfg_path)?;
    let storage = cfg.resolve_storage_config(profile, creds)?;
    let s3 = kordet_core::S3Client::new(storage)?;
    let state = StateStore::open(&StateStore::default_path())?;
    Ok(TransferEngine::new(s3, state))
}

fn prompt_if_missing(val: Option<String>, label: &str) -> Result<String> {
    if let Some(v) = val {
        return Ok(v);
    }
    print!("{label}: ");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    let trimmed = line.trim().to_string();
    if trimmed.is_empty() {
        bail!("{label} cannot be empty");
    }
    Ok(trimmed)
}

async fn drive_progress_bar(mut rx: mpsc::UnboundedReceiver<TransferEvent>, show: bool) {
    let mut pb: Option<ProgressBar> = None;
    while let Some(ev) = rx.recv().await {
        if !show {
            continue;
        }
        match ev {
            TransferEvent::Started {
                total_bytes,
                source_name,
                ..
            } => {
                let bar = ProgressBar::new(total_bytes);
                bar.set_style(
                    ProgressStyle::with_template(
                        "{spinner:.amber} {prefix} [{bar:32.yellow/black}] {bytes}/{total_bytes} ({bytes_per_sec}, ETA {eta}) {msg}",
                    )
                    .unwrap_or_else(|_| ProgressStyle::default_bar())
                    .progress_chars("━╸─"),
                );
                bar.set_prefix(source_name);
                pb = Some(bar);
            }
            TransferEvent::PartCompleted {
                bytes_done,
                parts_done,
                total_parts,
                ..
            } => {
                if let Some(bar) = &pb {
                    bar.set_position(bytes_done);
                    bar.set_message(format!("✓ {parts_done}/{total_parts} chunks"));
                }
            }
            TransferEvent::PartRetrying {
                part_number,
                attempt,
                ..
            } => {
                if let Some(bar) = &pb {
                    bar.set_message(format!("retrying chunk #{part_number} (try {attempt})"));
                }
            }
            TransferEvent::Completed { .. } => {
                if let Some(bar) = pb.take() {
                    bar.finish_with_message("BLAKE3 verified");
                }
            }
            TransferEvent::Cancelled { .. } => {
                if let Some(bar) = pb.take() {
                    bar.abandon_with_message("cancelled");
                }
            }
            TransferEvent::LaneState { .. } => {}
        }
    }
}
