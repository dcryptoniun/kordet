//! **Kordet Desktop App (`mayank.kordet`)**
//!
//! Native GPU-accelerated UI built with **GPUI** and **`gpui-kit`**:
//! - Dropzone Home (OS drag-and-drop canvas, Expiry, Encryption, Presigned Link, Bandwidth Cap)
//! - Active Transfer Deck (animated 8-lane "Braid" View, Pause/Resume/Cancel, Copy Share Link)
//! - Receive / Download View (supports credential-free presigned links & profile downloads)
//! - History & Bucket Manager (expiry countdown, R2 cost estimate, Resume, Delete Now)
//! - In-App Setup Wizard (Cloudflare R2 token helper + manual S3-compatible profile saving)
//! - Theme Switcher (`Obsidian`, `Paper`, `Nordic Slate`, `Tokyo Night`, `High-Contrast` + JSON)

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod theme_bridge;

use gpui_kit::assets::AllAssets;
use gpui_kit::component::TitleBar;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use jiff::Timestamp;
use kordet_core::{
    CancelToken, DownloadOptions, S3Client, SendOptions, ShareLink, StateStore, StorageConfig,
    TransferEngine, TransferEvent, TransferRecord, TransferStatus, download_from_presigned_link,
    estimate_r2_cost_usd, format_bytes, format_duration,
};
use kordet_r2_setup::{
    CLOUDFLARE_TOKEN_SETUP_URL, KordetConfig, ProviderKind, SmartCredentialStore, StorageProfile,
};
use kordet_theme::{KordetTheme, default_themes_dir, load_all_themes};
use std::borrow::Cow;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use theme_bridge::ResolvedPalette;
use tokio::sync::mpsc;

pub const APP_ID: &str = "mayank.kordet";
const LANE_COUNT: usize = 8;
const KORDET_ICON_SVG: &[u8] = include_bytes!("../../../assets/icons/kordet.svg");
const KORDET_ICON_PNG: &[u8] = include_bytes!("../../../assets/icons/kordet.png");

/// Combines `gpui_kit::assets::AllAssets` with Kordet's bundled brand icons.
struct KordetAssets;

impl AssetSource for KordetAssets {
    fn load(&self, path: &str) -> Result<Option<Cow<'static, [u8]>>> {
        if path == "icons/kordet.svg" {
            return Ok(Some(Cow::Borrowed(KORDET_ICON_SVG)));
        }
        if path == "icons/kordet.png" {
            return Ok(Some(Cow::Borrowed(KORDET_ICON_PNG)));
        }
        AllAssets.load(path)
    }

    fn list(&self, path: &str) -> Result<Vec<SharedString>> {
        let mut items = AllAssets.list(path).unwrap_or_default();
        for custom in ["icons/kordet.svg", "icons/kordet.png"] {
            if custom.starts_with(path) {
                items.push(custom.into());
            }
        }
        Ok(items)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NavTab {
    Dropzone,
    ActiveDeck,
    Receive,
    History,
    Setup,
    Themes,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ExpiryChoice {
    H24,
    D3,
    D7,
}

impl ExpiryChoice {
    fn label(&self) -> &'static str {
        match self {
            Self::H24 => "24h",
            Self::D3 => "3d",
            Self::D7 => "7d",
        }
    }
    fn secs(&self) -> u64 {
        match self {
            Self::H24 => 86_400,
            Self::D3 => 3 * 86_400,
            Self::D7 => 7 * 86_400,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RateCapChoice {
    Unlimited,
    Mb50,
    Mb25,
    Mb10,
}

impl RateCapChoice {
    fn label(&self) -> &'static str {
        match self {
            Self::Unlimited => "Unlimited",
            Self::Mb50 => "50 MB/s",
            Self::Mb25 => "25 MB/s",
            Self::Mb10 => "10 MB/s",
        }
    }
    fn bps(&self) -> Option<u64> {
        match self {
            Self::Unlimited => None,
            Self::Mb50 => Some(50_000_000),
            Self::Mb25 => Some(25_000_000),
            Self::Mb10 => Some(10_000_000),
        }
    }
}

#[derive(Debug, Clone, Default)]
struct LaneTelemetry {
    part_number: u32,
    active: bool,
    verified: bool,
}

#[derive(Debug, Clone, Default)]
struct ActiveTransferUi {
    transfer_id: Option<String>,
    source_path: Option<PathBuf>,
    source_name: String,
    direction_label: String,
    share_link: Option<String>,
    bytes_done: u64,
    total_bytes: u64,
    parts_done: u32,
    total_parts: u32,
    speed_bps: f64,
    eta_secs: Option<u64>,
    running: bool,
    paused: bool,
    completed: bool,
    error: Option<String>,
    lanes: [LaneTelemetry; LANE_COUNT],
}

#[derive(Clone, Default)]
struct SharedEngineState {
    active: Arc<Mutex<ActiveTransferUi>>,
    toast: Arc<Mutex<Option<String>>>,
}

#[derive(Debug, Clone, Default)]
struct SetupDraft {
    profile_name: String,
    endpoint: String,
    region: String,
    bucket: String,
    access_key_id: String,
    secret_access_key: String,
}

struct KordetApp {
    tab: NavTab,
    themes: Vec<KordetTheme>,
    active_theme_idx: usize,
    expiry: ExpiryChoice,
    encrypt: bool,
    presigned_link: bool,
    rate_cap: RateCapChoice,
    drop_hovered: bool,
    pulse_tick: u64,
    receive_link: String,
    receive_dest: PathBuf,
    setup_draft: SetupDraft,
    config: KordetConfig,
    history: Vec<TransferRecord>,
    active_ui: ActiveTransferUi,
    toast: Option<String>,
    cancel_token: Option<CancelToken>,
    shared: SharedEngineState,
    runtime: Arc<tokio::runtime::Runtime>,
}

impl KordetApp {
    fn new(_window: &mut Window, cx: &mut Context<Self>) -> Self {
        let themes = load_all_themes(&default_themes_dir());
        let config = KordetConfig::load(&KordetConfig::default_path()).unwrap_or_default();
        let active_theme_idx = themes
            .iter()
            .position(|t| t.id.eq_ignore_ascii_case(&config.theme))
            .unwrap_or(0);
        let history = StateStore::open(&StateStore::default_path())
            .and_then(|s| s.list_transfers())
            .unwrap_or_default();
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .expect("failed to build tokio runtime"),
        );
        let shared = SharedEngineState::default();

        // Sync background transfer telemetry & animate active Braid lanes at ~8 fps when streaming.
        let shared_poll = shared.clone();
        cx.spawn(async move |this, cx| {
            loop {
                cx.background_executor()
                    .timer(Duration::from_millis(120))
                    .await;
                let ok = this.update(cx, |app, cx| {
                    let snapshot = shared_poll.active.lock().unwrap().clone();
                    let toast = shared_poll.toast.lock().unwrap().clone();
                    let changed = snapshot.bytes_done != app.active_ui.bytes_done
                        || snapshot.running != app.active_ui.running
                        || snapshot.paused != app.active_ui.paused
                        || snapshot.completed != app.active_ui.completed
                        || snapshot.error != app.active_ui.error
                        || toast != app.toast;
                    if snapshot.running {
                        app.pulse_tick = app.pulse_tick.wrapping_add(1);
                    }
                    if changed || snapshot.running {
                        app.active_ui = snapshot;
                        app.toast = toast;
                        if app.active_ui.completed {
                            app.reload_history();
                        }
                        cx.notify();
                    }
                });
                if ok.is_err() {
                    break;
                }
            }
        })
        .detach();

        let receive_dest = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

        Self {
            tab: NavTab::Dropzone,
            themes,
            active_theme_idx,
            expiry: ExpiryChoice::D7,
            encrypt: config.default_encrypt,
            presigned_link: true,
            rate_cap: RateCapChoice::Unlimited,
            drop_hovered: false,
            pulse_tick: 0,
            receive_link: String::new(),
            receive_dest,
            setup_draft: SetupDraft {
                profile_name: "default".into(),
                region: "auto".into(),
                ..Default::default()
            },
            config,
            history,
            active_ui: ActiveTransferUi::default(),
            toast: None,
            cancel_token: None,
            shared,
            runtime,
        }
    }

    fn palette(&self) -> ResolvedPalette {
        ResolvedPalette::from_theme(&self.themes[self.active_theme_idx])
    }

    fn active_theme(&self) -> &KordetTheme {
        &self.themes[self.active_theme_idx]
    }

    fn reload_history(&mut self) {
        if let Ok(store) = StateStore::open(&StateStore::default_path())
            && let Ok(list) = store.list_transfers()
        {
            self.history = list;
        }
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        let s = msg.into();
        *self.shared.toast.lock().unwrap() = Some(s.clone());
        self.toast = Some(s);
    }

    fn start_upload(&mut self, path: PathBuf, resume_id: Option<String>, cx: &mut Context<Self>) {
        let creds = SmartCredentialStore::default();
        let storage = match self.config.resolve_storage_config(None, &creds) {
            Ok(s) => s,
            Err(err) => {
                self.set_toast(format!("Setup required: {err}"));
                self.tab = NavTab::Setup;
                cx.notify();
                return;
            }
        };
        let s3 = match S3Client::new(storage) {
            Ok(c) => c,
            Err(err) => {
                self.set_toast(format!("Invalid storage config: {err}"));
                cx.notify();
                return;
            }
        };
        let store = match StateStore::open(&StateStore::default_path()) {
            Ok(st) => st,
            Err(err) => {
                self.set_toast(format!("State DB error: {err}"));
                cx.notify();
                return;
            }
        };

        let engine = TransferEngine::new(s3, store);
        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        self.tab = NavTab::ActiveDeck;

        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| "transfer".into());

        let shared = self.shared.clone();
        {
            let mut st = shared.active.lock().unwrap();
            *st = ActiveTransferUi {
                transfer_id: resume_id.clone(),
                source_path: Some(path.clone()),
                source_name: name.clone(),
                direction_label: if resume_id.is_some() {
                    "RESUMING UPLOAD".into()
                } else {
                    "UPLOADING".into()
                },
                running: true,
                ..Default::default()
            };
        }

        let opts = SendOptions {
            transfer_id: resume_id,
            expiry_secs: self.expiry.secs(),
            encrypt: self.encrypt,
            concurrency: LANE_COUNT,
            max_rate_bps: self.rate_cap.bps(),
            embed_presigned_download: self.presigned_link,
            ..Default::default()
        };

        self.runtime.spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            let shared_ev = shared.clone();
            let consumer = tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    apply_transfer_event(&shared_ev, ev);
                }
            });
            match engine.send_path(&path, opts, Some(ev_tx), cancel).await {
                Ok(res) => {
                    let mut st = shared.active.lock().unwrap();
                    st.running = false;
                    st.paused = false;
                    st.completed = true;
                    st.share_link = Some(res.share_link);
                    let msg = format!("Upload complete & BLAKE3 verified: {}", res.source_name);
                    *shared.toast.lock().unwrap() = Some(msg.clone());
                    send_os_notification("Kordet Upload Complete", &msg);
                }
                Err(kordet_core::KordetError::Paused) => {
                    let mut st = shared.active.lock().unwrap();
                    st.running = false;
                    st.paused = true;
                    *shared.toast.lock().unwrap() =
                        Some("Upload paused — checkpoint saved in SQLite WAL.".into());
                }
                Err(err) => {
                    let mut st = shared.active.lock().unwrap();
                    st.running = false;
                    st.error = Some(err.to_string());
                    let msg = format!("Upload stopped: {err}");
                    *shared.toast.lock().unwrap() = Some(msg.clone());
                    send_os_notification("Kordet Transfer Stopped", &msg);
                }
            }
            let _ = consumer.await;
        });
        cx.notify();
    }

    fn start_download(&mut self, raw_link: String, cx: &mut Context<Self>) {
        let link = match ShareLink::parse(&raw_link) {
            Ok(l) => l,
            Err(err) => {
                self.set_toast(format!("Invalid link: {err}"));
                cx.notify();
                return;
            }
        };

        let store = match StateStore::open(&StateStore::default_path()) {
            Ok(st) => st,
            Err(err) => {
                self.set_toast(format!("State DB error: {err}"));
                cx.notify();
                return;
            }
        };

        let use_anonymous = link.has_presigned_download();
        let engine_opt = if use_anonymous {
            None
        } else {
            let creds = SmartCredentialStore::default();
            let storage = match self.config.resolve_storage_config(None, &creds) {
                Ok(s) => s,
                Err(err) => {
                    self.set_toast(format!("Setup required for non-presigned links: {err}"));
                    self.tab = NavTab::Setup;
                    cx.notify();
                    return;
                }
            };
            match S3Client::new(storage) {
                Ok(c) => Some(TransferEngine::new(c, store.clone())),
                Err(err) => {
                    self.set_toast(format!("Storage error: {err}"));
                    cx.notify();
                    return;
                }
            }
        };

        let cancel = CancelToken::new();
        self.cancel_token = Some(cancel.clone());
        self.tab = NavTab::ActiveDeck;
        let dest = self.receive_dest.clone();
        let shared = self.shared.clone();
        {
            let mut st = shared.active.lock().unwrap();
            *st = ActiveTransferUi {
                transfer_id: Some(link.transfer_id.clone()),
                source_name: link.transfer_id.clone(),
                direction_label: if use_anonymous {
                    "DOWNLOADING (PRESIGNED)".into()
                } else {
                    "DOWNLOADING".into()
                },
                running: true,
                ..Default::default()
            };
        }
        let opts = DownloadOptions {
            concurrency: LANE_COUNT,
            max_rate_bps: self.rate_cap.bps(),
            ..Default::default()
        };
        self.runtime.spawn(async move {
            let (ev_tx, mut ev_rx) = mpsc::unbounded_channel();
            let shared_ev = shared.clone();
            let consumer = tokio::spawn(async move {
                while let Some(ev) = ev_rx.recv().await {
                    apply_transfer_event(&shared_ev, ev);
                }
            });
            let dl_res = if let Some(engine) = engine_opt {
                engine
                    .download_transfer(&link, &dest, opts, Some(ev_tx), cancel)
                    .await
            } else {
                download_from_presigned_link(&link, &dest, &store, opts, Some(ev_tx), cancel).await
            };
            match dl_res {
                Ok(res) => {
                    let mut st = shared.active.lock().unwrap();
                    st.running = false;
                    st.completed = true;
                    let msg = format!("Verified & saved to {}", res.output_path.display());
                    *shared.toast.lock().unwrap() = Some(msg.clone());
                    send_os_notification("Kordet Download Verified", &msg);
                }
                Err(err) => {
                    let mut st = shared.active.lock().unwrap();
                    st.running = false;
                    st.error = Some(err.to_string());
                    let msg = format!("Download failed: {err}");
                    *shared.toast.lock().unwrap() = Some(msg.clone());
                    send_os_notification("Kordet Download Failed", &msg);
                }
            }
            let _ = consumer.await;
        });
        cx.notify();
    }

    fn save_setup_profile(&mut self, cx: &mut Context<Self>) {
        let d = &self.setup_draft;
        if d.endpoint.trim().is_empty()
            || d.bucket.trim().is_empty()
            || d.access_key_id.trim().is_empty()
            || d.secret_access_key.trim().is_empty()
        {
            self.set_toast("Paste endpoint, bucket, access key ID, and secret key first.");
            cx.notify();
            return;
        }
        let check = StorageConfig {
            endpoint: d.endpoint.trim().to_string(),
            region: if d.region.trim().is_empty() {
                "auto".into()
            } else {
                d.region.trim().to_string()
            },
            bucket: d.bucket.trim().to_string(),
            access_key_id: d.access_key_id.trim().to_string(),
            secret_access_key: d.secret_access_key.trim().to_string(),
            force_path_style: true,
            portal_base_url: None,
        };
        if let Err(err) = check.validate() {
            self.set_toast(format!("Invalid endpoint: {err}"));
            cx.notify();
            return;
        }
        let provider = if check.endpoint.contains("r2.cloudflarestorage.com") {
            ProviderKind::CloudflareR2
        } else if check.endpoint.contains("backblazeb2.com") {
            ProviderKind::BackblazeB2
        } else if check.endpoint.contains("wasabisys.com") {
            ProviderKind::Wasabi
        } else if check.endpoint.contains("amazonaws.com") {
            ProviderKind::AwsS3
        } else {
            ProviderKind::CustomS3
        };
        let profile = StorageProfile {
            name: if d.profile_name.trim().is_empty() {
                "default".into()
            } else {
                d.profile_name.trim().to_string()
            },
            provider,
            endpoint: check.endpoint,
            region: check.region,
            bucket: check.bucket,
            access_key_id: check.access_key_id,
            force_path_style: true,
            default_expiry_days: 7,
            abort_incomplete_hours: 48,
            portal_base_url: None,
            account_id: None,
        };
        let creds = SmartCredentialStore::default();
        if let Err(err) = self
            .config
            .add_profile(profile, &check.secret_access_key, &creds, true)
        {
            self.set_toast(format!("Failed storing secret: {err}"));
            cx.notify();
            return;
        }
        if let Err(err) = self.config.save(&KordetConfig::default_path()) {
            self.set_toast(format!("Failed saving config: {err}"));
            cx.notify();
            return;
        }
        self.setup_draft.secret_access_key.clear();
        self.set_toast("Storage profile saved securely to OS Keychain!");
        self.tab = NavTab::Dropzone;
        cx.notify();
    }

    fn purge_transfer(&mut self, transfer_id: String, cx: &mut Context<Self>) {
        let creds = SmartCredentialStore::default();
        let Ok(storage) = self.config.resolve_storage_config(None, &creds) else {
            self.set_toast("Configure a storage profile before purging.");
            cx.notify();
            return;
        };
        let Ok(s3) = S3Client::new(storage) else {
            return;
        };
        let Ok(store) = StateStore::open(&StateStore::default_path()) else {
            return;
        };
        let engine = TransferEngine::new(s3, store);
        let shared = self.shared.clone();
        self.runtime.spawn(async move {
            match engine.purge_transfer(&transfer_id).await {
                Ok(()) => {
                    *shared.toast.lock().unwrap() =
                        Some(format!("Purged {transfer_id} from bucket."));
                }
                Err(err) => {
                    *shared.toast.lock().unwrap() = Some(format!("Purge failed: {err}"));
                }
            }
        });
        self.reload_history();
        cx.notify();
    }

    fn render_sidebar(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let items = [
            (NavTab::Dropzone, "Dropzone"),
            (NavTab::ActiveDeck, "Braid View"),
            (NavTab::Receive, "Receive"),
            (NavTab::History, "History"),
            (NavTab::Setup, "R2 Setup"),
            (NavTab::Themes, "Themes"),
        ];
        let bucket_label = self
            .config
            .active()
            .map(|pr| pr.bucket.clone())
            .unwrap_or_else(|| "No Bucket Setup".into());

        div()
            .w(px(220.0))
            .h_full()
            .bg(p.surface)
            .border_r_1()
            .border_color(p.border)
            .p_4()
            .flex()
            .flex_col()
            .justify_between()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_2()
                    .child(
                        div()
                            .pb_4()
                            .flex()
                            .items_center()
                            .gap_2p5()
                            .child(img("icons/kordet.png").w(px(32.0)).h(px(32.0)).rounded_lg())
                            .child(
                                div()
                                    .flex()
                                    .flex_col()
                                    .child(
                                        div()
                                            .text_lg()
                                            .font_weight(FontWeight::BOLD)
                                            .text_color(p.text_primary)
                                            .child("Kordet"),
                                    )
                                    .child(
                                        div()
                                            .text_xs()
                                            .text_color(p.accent)
                                            .child("BYO-R2 · 2 TB+"),
                                    ),
                            ),
                    )
                    .children(items.into_iter().map(|(tab, label)| {
                        let active = self.tab == tab;
                        div()
                            .id(label)
                            .px_3()
                            .py_2()
                            .rounded_md()
                            .cursor_pointer()
                            .bg(if active {
                                p.accent_soft
                            } else {
                                rgba(0x00000000).into()
                            })
                            .text_color(if active { p.accent } else { p.text_secondary })
                            .font_weight(if active {
                                FontWeight::SEMIBOLD
                            } else {
                                FontWeight::NORMAL
                            })
                            .text_sm()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.tab = tab;
                                if tab == NavTab::History {
                                    this.reload_history();
                                }
                                cx.notify();
                            }))
                            .child(label)
                    })),
            )
            .child(
                div()
                    .id("sidebar-bucket-card")
                    .p_3()
                    .rounded_lg()
                    .cursor_pointer()
                    .bg(p.surface_elevated)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap_1()
                    .on_click(cx.listener(|this, _, _, cx| {
                        this.tab = NavTab::Setup;
                        cx.notify();
                    }))
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child("ACTIVE BUCKET"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .font_weight(FontWeight::MEDIUM)
                            .text_color(p.text_primary)
                            .child(bucket_label),
                    ),
            )
    }

    fn render_dropzone(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let hovered = self.drop_hovered;
        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_6()
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap_1()
                    .child(
                        div()
                            .text_2xl()
                            .font_weight(FontWeight::BOLD)
                            .text_color(p.text_primary)
                            .child("Drop files or folders to transmit"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(p.text_muted)
                            .child("Direct parallel streaming to your Cloudflare R2 / S3 bucket with XChaCha20-Poly1305 zero-knowledge E2EE."),
                    ),
            )
            .child(
                div()
                    .id("dropzone-canvas")
                    .flex_1()
                    .min_h(px(280.0))
                    .rounded_xl()
                    .border_2()
                    .border_color(if hovered { p.accent } else { p.border })
                    .bg(if hovered { p.accent_soft } else { p.surface })
                    .flex()
                    .flex_col()
                    .items_center()
                    .justify_center()
                    .gap_4()
                    .on_hover(cx.listener(|this, hovering, _, cx| {
                        this.drop_hovered = *hovering;
                        cx.notify();
                    }))
                    .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                        this.drop_hovered = false;
                        if let Some(first) = paths.paths().first() {
                            this.start_upload(first.clone(), None, cx);
                        }
                    }))
                    .child(
                        div()
                            .text_xl()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Drag & Drop 2 TB+ Files or Folders Here"),
                    )
                    .child(
                        div()
                            .text_sm()
                            .text_color(p.text_muted)
                            .child("Folders with 200,000+ small files stream on-the-fly as virtual .tar with zero temp disk usage."),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .id("pick-file")
                                    .px_5()
                                    .py_2p5()
                                    .rounded_lg()
                                    .bg(p.accent)
                                    .text_color(rgb(0x0E1014))
                                    .font_weight(FontWeight::BOLD)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(path) = rfd::FileDialog::new().pick_file() {
                                            this.start_upload(path, None, cx);
                                        }
                                    }))
                                    .child("Choose File"),
                            )
                            .child(
                                div()
                                    .id("pick-folder")
                                    .px_5()
                                    .py_2p5()
                                    .rounded_lg()
                                    .bg(p.surface_elevated)
                                    .border_1()
                                    .border_color(p.border)
                                    .text_color(p.text_primary)
                                    .font_weight(FontWeight::MEDIUM)
                                    .text_sm()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(path) = rfd::FileDialog::new().pick_folder() {
                                            this.start_upload(path, None, cx);
                                        }
                                    }))
                                    .child("Choose Folder"),
                            ),
                    ),
            )
            .child(
                div()
                    .p_4()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .gap_5()
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(p.text_muted).child("EXPIRY"))
                            .children(
                                [ExpiryChoice::H24, ExpiryChoice::D3, ExpiryChoice::D7]
                                    .into_iter()
                                    .map(|opt| {
                                        let selected = self.expiry == opt;
                                        div()
                                            .id(opt.label())
                                            .px_3()
                                            .py_1()
                                            .rounded_md()
                                            .cursor_pointer()
                                            .bg(if selected {
                                                p.accent
                                            } else {
                                                p.surface_elevated
                                            })
                                            .text_color(if selected {
                                                rgb(0x0E1014).into()
                                            } else {
                                                p.text_secondary
                                            })
                                            .text_xs()
                                            .font_weight(FontWeight::SEMIBOLD)
                                            .on_click(cx.listener(move |this, _, _, cx| {
                                                this.expiry = opt;
                                                cx.notify();
                                            }))
                                            .child(opt.label())
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(p.text_muted).child("E2EE"))
                            .child(
                                div()
                                    .id("toggle-e2ee")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(if self.encrypt {
                                        p.success
                                    } else {
                                        p.surface_elevated
                                    })
                                    .text_color(if self.encrypt {
                                        rgb(0x0E1014).into()
                                    } else {
                                        p.text_secondary
                                    })
                                    .text_xs()
                                    .font_weight(FontWeight::BOLD)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.encrypt = !this.encrypt;
                                        cx.notify();
                                    }))
                                    .child(if self.encrypt { "ON (XChaCha20)" } else { "OFF" }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(p.text_muted).child("RECIPIENT"))
                            .child(
                                div()
                                    .id("toggle-presigned")
                                    .px_3()
                                    .py_1()
                                    .rounded_md()
                                    .cursor_pointer()
                                    .bg(if self.presigned_link {
                                        p.accent
                                    } else {
                                        p.surface_elevated
                                    })
                                    .text_color(if self.presigned_link {
                                        rgb(0x0E1014).into()
                                    } else {
                                        p.text_secondary
                                    })
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        this.presigned_link = !this.presigned_link;
                                        cx.notify();
                                    }))
                                    .child(if self.presigned_link {
                                        "Zero-Cred Link"
                                    } else {
                                        "Portal Only"
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_2()
                            .child(div().text_xs().text_color(p.text_muted).child("CAP"))
                            .children(
                                [
                                    RateCapChoice::Unlimited,
                                    RateCapChoice::Mb50,
                                    RateCapChoice::Mb25,
                                    RateCapChoice::Mb10,
                                ]
                                .into_iter()
                                .map(|cap| {
                                    let selected = self.rate_cap == cap;
                                    div()
                                        .id(cap.label())
                                        .px_3()
                                        .py_1()
                                        .rounded_md()
                                        .cursor_pointer()
                                        .bg(if selected {
                                            p.accent
                                        } else {
                                            p.surface_elevated
                                        })
                                        .text_color(if selected {
                                            rgb(0x0E1014).into()
                                        } else {
                                            p.text_secondary
                                        })
                                        .text_xs()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.rate_cap = cap;
                                            cx.notify();
                                        }))
                                        .child(cap.label())
                                }),
                            ),
                    ),
            )
    }

    fn render_braid_deck(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let ui = &self.active_ui;
        let pct = if ui.total_bytes > 0 {
            ((ui.bytes_done as f64 / ui.total_bytes as f64) * 100.0).clamp(0.0, 100.0)
        } else {
            0.0
        };
        let speed_mbs = ui.speed_bps / 1_000_000.0;
        let speed_gbps = (ui.speed_bps * 8.0) / 1_000_000_000.0;
        let eta_label = ui
            .eta_secs
            .map(format_duration)
            .unwrap_or_else(|| "—".into());

        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_6()
            .child(
                div()
                    .flex()
                    .justify_between()
                    .items_center()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(if ui.paused { p.warning } else { p.accent })
                                    .font_weight(FontWeight::BOLD)
                                    .child(if ui.paused {
                                        "PAUSED · CHECKPOINTED".to_string()
                                    } else if ui.direction_label.is_empty() {
                                        "IDLE · NO ACTIVE STREAM".to_string()
                                    } else {
                                        ui.direction_label.clone()
                                    }),
                            )
                            .child(
                                div()
                                    .text_2xl()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(p.text_primary)
                                    .child(if ui.source_name.is_empty() {
                                        "Start a transfer from Dropzone or Receive".into()
                                    } else {
                                        ui.source_name.clone()
                                    }),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .when_some(ui.share_link.clone(), |d, link| {
                                d.child(
                                    div()
                                        .id("copy-share-link")
                                        .px_4()
                                        .py_2()
                                        .rounded_lg()
                                        .bg(p.accent)
                                        .text_color(rgb(0x0E1014))
                                        .text_xs()
                                        .font_weight(FontWeight::BOLD)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                link.clone(),
                                            ));
                                            this.set_toast("Share link copied to clipboard!");
                                            cx.notify();
                                        }))
                                        .child("Copy Share Link"),
                                )
                            })
                            .when(ui.paused, |d| {
                                let resume_path = ui.source_path.clone();
                                let resume_id = ui.transfer_id.clone();
                                d.child(
                                    div()
                                        .id("resume-transfer")
                                        .px_4()
                                        .py_2()
                                        .rounded_lg()
                                        .bg(p.success)
                                        .text_color(rgb(0x0E1014))
                                        .text_xs()
                                        .font_weight(FontWeight::BOLD)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            if let Some(sp) = resume_path.clone() {
                                                this.start_upload(sp, resume_id.clone(), cx);
                                            }
                                        }))
                                        .child("Resume"),
                                )
                            })
                            .when(ui.running, |d| {
                                d.child(
                                    div()
                                        .id("pause-transfer")
                                        .px_4()
                                        .py_2()
                                        .rounded_lg()
                                        .bg(p.surface_elevated)
                                        .border_1()
                                        .border_color(p.border)
                                        .text_color(p.text_primary)
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(tok) = &this.cancel_token {
                                                tok.pause();
                                            }
                                            this.set_toast("Pausing after in-flight chunks...");
                                            cx.notify();
                                        }))
                                        .child("Pause"),
                                )
                                .child(
                                    div()
                                        .id("cancel-transfer")
                                        .px_4()
                                        .py_2()
                                        .rounded_lg()
                                        .bg(p.danger)
                                        .text_color(rgb(0xFFFFFF))
                                        .text_xs()
                                        .cursor_pointer()
                                        .on_click(cx.listener(|this, _, _, cx| {
                                            if let Some(tok) = &this.cancel_token {
                                                tok.cancel();
                                            }
                                            this.set_toast("Cancelling transfer...");
                                            cx.notify();
                                        }))
                                        .child("Cancel"),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .flex()
                    .gap_4()
                    .child(stat_card(
                        p,
                        "THROUGHPUT",
                        format!("{speed_mbs:.1} MB/s · {speed_gbps:.2} Gbps"),
                    ))
                    .child(stat_card(
                        p,
                        "PROGRESS",
                        format!(
                            "{pct:.1}% ({} / {})",
                            format_bytes(ui.bytes_done),
                            format_bytes(ui.total_bytes)
                        ),
                    ))
                    .child(stat_card(
                        p,
                        "VERIFIED CHUNKS",
                        format!("{} / {}", ui.parts_done, ui.total_parts),
                    ))
                    .child(stat_card(p, "ETA", eta_label)),
            )
            .child(
                div()
                    .p_6()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div().text_xs().text_color(p.text_muted).child(
                            "BRAIDED PARALLEL LANES (8 CONCURRENT WORKERS · BLAKE3 VERIFIED)",
                        ),
                    )
                    .children(ui.lanes.iter().enumerate().map(|(idx, lane)| {
                        let color = p.lane_color(idx);
                        let phase = ((self.pulse_tick as f32 * 0.45) + idx as f32 * 0.8).sin();
                        let active_width = (0.58 + 0.34 * ((phase + 1.0) * 0.5)).clamp(0.2, 0.96);
                        let status = if lane.active {
                            format!("Streaming chunk #{}", lane.part_number)
                        } else if lane.verified {
                            format!("Verified chunk #{}", lane.part_number)
                        } else {
                            "Standby".into()
                        };
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(
                                div()
                                    .w(px(56.0))
                                    .text_xs()
                                    .text_color(p.text_muted)
                                    .child(format!("Lane {}", idx + 1)),
                            )
                            .child(
                                div()
                                    .flex_1()
                                    .h(px(14.0))
                                    .rounded_full()
                                    .bg(p.surface_elevated)
                                    .overflow_hidden()
                                    .child(
                                        div()
                                            .h_full()
                                            .w(relative(if lane.active {
                                                active_width
                                            } else if lane.verified {
                                                1.0
                                            } else {
                                                0.06
                                            }))
                                            .rounded_full()
                                            .bg(if lane.verified { p.success } else { color }),
                                    ),
                            )
                            .child(
                                div()
                                    .w(px(150.0))
                                    .text_xs()
                                    .text_color(p.text_secondary)
                                    .child(status),
                            )
                    })),
            )
    }

    fn render_receive(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_6()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(p.text_primary)
                    .child("Receive Transfer"),
            )
            .child(
                div()
                    .p_6()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap_4()
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child("SHARE LINK (SUPPORTS ZERO-CRED PRESIGNED LINKS & KORDET://)"),
                    )
                    .child(
                        div()
                            .p_3()
                            .rounded_lg()
                            .bg(p.surface_elevated)
                            .border_1()
                            .border_color(p.border)
                            .text_xs()
                            .text_color(p.text_primary)
                            .child(if self.receive_link.is_empty() {
                                "Click 'Paste Link from Clipboard' below".into()
                            } else {
                                self.receive_link.clone()
                            }),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child(format!("Destination: {}", self.receive_dest.display())),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_3()
                            .child(
                                div()
                                    .id("paste-link")
                                    .px_4()
                                    .py_2()
                                    .rounded_lg()
                                    .bg(p.surface_elevated)
                                    .border_1()
                                    .border_color(p.border)
                                    .text_color(p.text_primary)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(clip) =
                                            cx.read_from_clipboard().and_then(|c| c.text())
                                        {
                                            this.receive_link = clip.trim().to_string();
                                            this.set_toast("Link pasted from clipboard.");
                                        }
                                        cx.notify();
                                    }))
                                    .child("Paste Link from Clipboard"),
                            )
                            .child(
                                div()
                                    .id("pick-dest")
                                    .px_4()
                                    .py_2()
                                    .rounded_lg()
                                    .bg(p.surface_elevated)
                                    .border_1()
                                    .border_color(p.border)
                                    .text_color(p.text_primary)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        if let Some(dir) = rfd::FileDialog::new().pick_folder() {
                                            this.receive_dest = dir;
                                        }
                                        cx.notify();
                                    }))
                                    .child("Choose Destination"),
                            )
                            .child(
                                div()
                                    .id("start-download")
                                    .px_5()
                                    .py_2()
                                    .rounded_lg()
                                    .bg(p.accent)
                                    .text_color(rgb(0x0E1014))
                                    .font_weight(FontWeight::BOLD)
                                    .text_xs()
                                    .cursor_pointer()
                                    .on_click(cx.listener(|this, _, _, cx| {
                                        let link = this.receive_link.clone();
                                        this.start_download(link, cx);
                                    }))
                                    .child("Download & Verify"),
                            ),
                    ),
            )
    }

    fn render_setup(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        let d = &self.setup_draft;
        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_5()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(p.text_primary)
                    .child("60-Second R2 / S3 Setup"),
            )
            .child(
                div()
                    .p_5()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Option 1 — Automated Cloudflare R2 Wizard (CLI)"),
                    )
                    .child(
                        div()
                            .text_xs()
                            .text_color(p.text_muted)
                            .child("Run `kordet init` to automatically create a bucket, apply CORS, and configure 7d expiry + 48h abort lifecycle rules."),
                    )
                    .child(
                        div()
                            .id("setup-copy-cf-url")
                            .px_4()
                            .py_2()
                            .w(px(270.0))
                            .rounded_lg()
                            .bg(p.surface_elevated)
                            .border_1()
                            .border_color(p.border)
                            .text_xs()
                            .text_color(p.accent)
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(
                                    CLOUDFLARE_TOKEN_SETUP_URL.to_string(),
                                ));
                                this.set_toast("Copied Cloudflare API Token URL!");
                                cx.notify();
                            }))
                            .child("Copy Cloudflare Token Setup URL"),
                    ),
            )
            .child(
                div()
                    .p_5()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .flex_col()
                    .gap_3()
                    .child(
                        div()
                            .text_sm()
                            .font_weight(FontWeight::SEMIBOLD)
                            .text_color(p.text_primary)
                            .child("Option 2 — Direct Profile Paste (R2, B2, S3, MinIO, Wasabi)"),
                    )
                    .child(setup_paste_row(p, "paste-endpoint", "S3 Endpoint", &d.endpoint, cx, |this, v| {
                        this.setup_draft.endpoint = v;
                    }))
                    .child(setup_paste_row(p, "paste-bucket", "Bucket Name", &d.bucket, cx, |this, v| {
                        this.setup_draft.bucket = v;
                    }))
                    .child(setup_paste_row(p, "paste-ak", "Access Key ID", &d.access_key_id, cx, |this, v| {
                        this.setup_draft.access_key_id = v;
                    }))
                    .child(setup_paste_row(
                        p,
                        "paste-sk",
                        "Secret Key",
                        if d.secret_access_key.is_empty() {
                            ""
                        } else {
                            "••••••••••••••••"
                        },
                        cx,
                        |this, v| {
                            this.setup_draft.secret_access_key = v;
                        },
                    ))
                    .child(
                        div()
                            .id("save-setup-profile")
                            .mt_2()
                            .w(px(230.0))
                            .px_4()
                            .py_2()
                            .rounded_lg()
                            .bg(p.accent)
                            .text_color(rgb(0x0E1014))
                            .font_weight(FontWeight::BOLD)
                            .text_xs()
                            .cursor_pointer()
                            .on_click(cx.listener(|this, _, _, cx| {
                                this.save_setup_profile(cx);
                            }))
                            .child("Save Profile to OS Keychain"),
                    ),
            )
    }

    fn render_history(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(p.text_primary)
                    .child("History & Bucket Manager"),
            )
            .when(self.history.is_empty(), |d| {
                d.child(
                    div()
                        .p_6()
                        .rounded_xl()
                        .bg(p.surface)
                        .border_1()
                        .border_color(p.border)
                        .text_sm()
                        .text_color(p.text_muted)
                        .child("No transfers recorded yet. Send or receive a file to track expiry and estimated R2 storage costs."),
                )
            })
            .children(self.history.iter().map(|rec| {
                let dur = rec
                    .expires_at
                    .duration_since(rec.created_at)
                    .as_secs()
                    .max(0) as u64;
                let cost = estimate_r2_cost_usd(rec.total_ciphertext_bytes, dur);
                let rem_secs = rec
                    .expires_at
                    .duration_since(Timestamp::now())
                    .as_secs()
                    .max(0) as u64;
                let id_for_purge = rec.transfer_id.clone();
                let id_for_resume = rec.transfer_id.clone();
                let src_for_resume = PathBuf::from(&rec.source_path);
                let can_resume = matches!(
                    rec.status,
                    TransferStatus::Paused | TransferStatus::Failed | TransferStatus::InProgress
                ) && src_for_resume.exists();
                let link_opt = rec.share_link.clone();

                div()
                    .p_4()
                    .rounded_xl()
                    .bg(p.surface)
                    .border_1()
                    .border_color(p.border)
                    .flex()
                    .items_center()
                    .justify_between()
                    .gap_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_1()
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(p.text_primary)
                                    .child(format!("{} · {}", rec.source_name, rec.status.as_str())),
                            )
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(p.text_muted)
                                    .child(format!(
                                        "{} · expires in {} · est. R2 cost ${:.4}",
                                        format_bytes(rec.total_plaintext_bytes),
                                        format_duration(rem_secs),
                                        cost
                                    )),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .gap_2()
                            .when(can_resume, |d| {
                                d.child(
                                    div()
                                        .id(SharedString::from(format!("resume-{}", rec.transfer_id)))
                                        .px_3()
                                        .py_1p5()
                                        .rounded_md()
                                        .bg(p.warning)
                                        .text_xs()
                                        .font_weight(FontWeight::BOLD)
                                        .text_color(rgb(0x0E1014))
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            this.start_upload(
                                                src_for_resume.clone(),
                                                Some(id_for_resume.clone()),
                                                cx,
                                            );
                                        }))
                                        .child("Resume"),
                                )
                            })
                            .when_some(link_opt, |d, link| {
                                d.child(
                                    div()
                                        .id(SharedString::from(format!("copy-{}", rec.transfer_id)))
                                        .px_3()
                                        .py_1p5()
                                        .rounded_md()
                                        .bg(p.surface_elevated)
                                        .text_xs()
                                        .text_color(p.text_primary)
                                        .cursor_pointer()
                                        .on_click(cx.listener(move |this, _, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                link.clone(),
                                            ));
                                            this.set_toast("Copied share link!");
                                            cx.notify();
                                        }))
                                        .child("Copy Link"),
                                )
                            })
                            .child(
                                div()
                                    .id(SharedString::from(format!("purge-{}", rec.transfer_id)))
                                    .px_3()
                                    .py_1p5()
                                    .rounded_md()
                                    .bg(p.danger)
                                    .text_xs()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .text_color(rgb(0xFFFFFF))
                                    .cursor_pointer()
                                    .on_click(cx.listener(move |this, _, _, cx| {
                                        this.purge_transfer(id_for_purge.clone(), cx);
                                    }))
                                    .child("Delete Now"),
                            ),
                    )
            }))
    }

    fn render_themes(&self, p: &ResolvedPalette, cx: &mut Context<Self>) -> impl IntoElement {
        div()
            .flex_1()
            .p_8()
            .flex()
            .flex_col()
            .gap_6()
            .child(
                div()
                    .text_2xl()
                    .font_weight(FontWeight::BOLD)
                    .text_color(p.text_primary)
                    .child("Themes"),
            )
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_4()
                    .children(self.themes.iter().enumerate().map(|(idx, theme)| {
                        let tp = ResolvedPalette::from_theme(theme);
                        let selected = idx == self.active_theme_idx;
                        div()
                            .id(SharedString::from(format!("theme-{}", theme.id)))
                            .w(px(210.0))
                            .p_4()
                            .rounded_xl()
                            .cursor_pointer()
                            .bg(tp.surface)
                            .border_2()
                            .border_color(if selected { tp.accent } else { tp.border })
                            .flex()
                            .flex_col()
                            .gap_2()
                            .on_click(cx.listener(move |this, _, _, cx| {
                                this.active_theme_idx = idx;
                                this.config.theme = this.themes[idx].id.clone();
                                let _ = this.config.save(&KordetConfig::default_path());
                                this.set_toast(format!("Switched to {}", this.active_theme().name));
                                cx.notify();
                            }))
                            .child(
                                div()
                                    .text_sm()
                                    .font_weight(FontWeight::BOLD)
                                    .text_color(tp.text_primary)
                                    .child(theme.name.clone()),
                            )
                            .child(div().h(px(8.0)).rounded_full().bg(tp.accent))
                    })),
            )
    }
}

impl Render for KordetApp {
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let p = self.palette();
        let body = match self.tab {
            NavTab::Dropzone => self.render_dropzone(&p, cx).into_any_element(),
            NavTab::ActiveDeck => self.render_braid_deck(&p, cx).into_any_element(),
            NavTab::Receive => self.render_receive(&p, cx).into_any_element(),
            NavTab::History => self.render_history(&p, cx).into_any_element(),
            NavTab::Setup => self.render_setup(&p, cx).into_any_element(),
            NavTab::Themes => self.render_themes(&p, cx).into_any_element(),
        };

        div()
            .size_full()
            .bg(p.bg)
            .text_color(p.text_primary)
            .flex()
            .flex_col()
            .child(TitleBar::new().child("Kordet"))
            .child(
                div()
                    .flex_1()
                    .flex()
                    .overflow_hidden()
                    .child(self.render_sidebar(&p, cx))
                    .child(body),
            )
            .when_some(self.toast.clone(), |d, msg| {
                d.child(
                    div()
                        .absolute()
                        .bottom_4()
                        .right_4()
                        .px_4()
                        .py_2()
                        .rounded_full()
                        .bg(p.surface_elevated)
                        .border_1()
                        .border_color(p.accent)
                        .text_xs()
                        .text_color(p.text_primary)
                        .child(msg),
                )
            })
    }
}

fn setup_paste_row<F>(
    p: &ResolvedPalette,
    id: &'static str,
    label: &'static str,
    current_value: &str,
    cx: &mut Context<KordetApp>,
    setter: F,
) -> impl IntoElement
where
    F: Fn(&mut KordetApp, String) + 'static,
{
    let display = if current_value.is_empty() {
        "(not set)".to_string()
    } else {
        current_value.to_string()
    };
    div()
        .flex()
        .items_center()
        .gap_3()
        .child(
            div()
                .w(px(120.0))
                .text_xs()
                .text_color(p.text_muted)
                .child(label),
        )
        .child(
            div()
                .flex_1()
                .px_3()
                .py_1p5()
                .rounded_md()
                .bg(p.surface_elevated)
                .border_1()
                .border_color(p.border)
                .text_xs()
                .text_color(p.text_primary)
                .child(display),
        )
        .child(
            div()
                .id(id)
                .px_3()
                .py_1p5()
                .rounded_md()
                .bg(p.surface_elevated)
                .border_1()
                .border_color(p.border)
                .text_xs()
                .text_color(p.accent)
                .cursor_pointer()
                .on_click(cx.listener(move |this, _, _, cx| {
                    if let Some(clip) = cx.read_from_clipboard().and_then(|c| c.text()) {
                        setter(this, clip.trim().to_string());
                        this.set_toast(format!("Pasted {label}."));
                    }
                    cx.notify();
                }))
                .child("Paste"),
        )
}

fn stat_card(p: &ResolvedPalette, label: &'static str, value: String) -> impl IntoElement {
    div()
        .flex_1()
        .p_4()
        .rounded_xl()
        .bg(p.surface)
        .border_1()
        .border_color(p.border)
        .flex()
        .flex_col()
        .gap_1()
        .child(div().text_xs().text_color(p.text_muted).child(label))
        .child(
            div()
                .text_sm()
                .font_weight(FontWeight::BOLD)
                .text_color(p.text_primary)
                .child(value),
        )
}

fn apply_transfer_event(shared: &SharedEngineState, ev: TransferEvent) {
    let mut st = shared.active.lock().unwrap();
    match ev {
        TransferEvent::Started {
            transfer_id,
            source_name,
            total_bytes,
            total_parts,
            share_link,
            ..
        } => {
            st.transfer_id = Some(transfer_id);
            st.source_name = source_name;
            st.total_bytes = total_bytes;
            st.total_parts = total_parts;
            st.share_link = share_link;
            st.running = true;
            st.paused = false;
        }
        TransferEvent::LaneState {
            lane,
            part_number,
            active,
            verified,
        } => {
            if let Some(slot) = st.lanes.get_mut(lane % LANE_COUNT) {
                slot.part_number = part_number;
                slot.active = active;
                slot.verified = verified;
            }
        }
        TransferEvent::PartCompleted {
            bytes_done,
            total_bytes,
            parts_done,
            total_parts,
            speed_bps,
            eta_secs,
            ..
        } => {
            st.bytes_done = bytes_done;
            st.total_bytes = total_bytes;
            st.parts_done = parts_done;
            st.total_parts = total_parts;
            st.speed_bps = speed_bps;
            st.eta_secs = eta_secs;
        }
        TransferEvent::Completed { .. } => {
            st.running = false;
            st.completed = true;
        }
        TransferEvent::Cancelled { .. } => {
            st.running = false;
        }
        TransferEvent::PartRetrying { .. } => {}
    }
}

fn send_os_notification(summary: &str, body: &str) {
    let _ = notify_rust::Notification::new()
        .summary(summary)
        .body(body)
        .appname("Kordet")
        .show();
}

fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("warn")),
        )
        .init();

    gpui_kit::application().with_assets(KordetAssets).run(|cx| {
        gpui_kit::init(cx);

        let bounds = Bounds::centered(None, size(px(1160.0), px(760.0)), cx);
        let options = WindowOptions {
            window_bounds: Some(WindowBounds::Windowed(bounds)),
            window_min_size: Some(size(px(900.0), px(620.0))),
            titlebar: Some(TitleBar::title_bar_options()),
            window_background: WindowBackgroundAppearance::Blurred,
            app_id: Some(APP_ID.to_string()),
            ..Default::default()
        };

        gpui_kit::open_window(options, cx, |window, cx| {
            cx.new(|cx| KordetApp::new(window, cx))
        })
        .detach_and_log_err(cx);
    });
}
