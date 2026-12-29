# Kordet

> Effortless, resumable, zero-knowledge encrypted **2 TB+ file transfers** over Bring-Your-Own Cloudflare R2 or any S3-compatible storage. Pure Rust + GPUI.

[![CI](https://github.com/dcryptoniun/kordet/actions/workflows/ci.yml/badge.svg)](https://github.com/dcryptoniun/kordet/actions/workflows/ci.yml)
[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue.svg)](LICENSE)

Kordet separates the **Control Plane** (sessions, auth, presigned URLs, expiry) from the **Data Plane** (direct parallel streaming between client disks and your own Cloudflare R2 / S3-compatible bucket).

> **Scope note:** This repository currently implements **Phase 1 (Kordet Community — AGPLv3)** and **Phase 2 (Kordet Enterprise — self-hosted `/ee/` modules under Commercial License)**. There is no hosted SaaS service (Phase 3) in this repo yet.

## Why Kordet?

| Capability | Kordet + Cloudflare R2 | Typical Managed Transfer (e.g. MASV) |
|---|---|---|
| **2 TB transfer cost** | ~$0.015 / GB-month storage, **$0 egress** (~$7 for 7 days) | ~$500 per 2 TB transfer |
| **Max part limit handling** | Dynamic chunk sizing (32 / 128 / 256 / 512 MiB) within 10,000-part limit | Opaque |
| **200k small files** | Zero-temp-disk virtual `.tar` streaming straight into chunker | Slow per-file uploads or manual zipping |
| **Zero-knowledge E2EE** | `XChaCha20-Poly1305` per-chunk AEAD, key strictly in URL `#fragment` | Varies |
| **Crash/Wi-Fi recovery** | Local SQLite WAL checkpointing (`part_number`, `ETag`, `blake3_hash`) | Partial |
| **Desktop footprint** | Native Rust + GPUI (`gpui-kit`) | Heavy web/Electron wrapper |

## Repository Layout

```text
kordet/
├── .github/workflows/      # ci.yml, release.yml, docs.yml
├── crates/
│   ├── kordet-core/        # Transfer engine: chunker, tar streamer, E2EE, BLAKE3, SQLite, S3/R2
│   ├── kordet-r2-setup/    # 1-click Cloudflare R2 setup wizard & keychain credential store
│   ├── kordet-theme/       # Obsidian, Paper, Nordic Slate, Tokyo Night, High-Contrast + JSON loader
│   ├── kordet-cli/         # Native CLI binary (`kordet`)
│   ├── kordet-gui/         # GPUI + gpui-kit desktop app (`mayank.kordet`)
│   └── kordet-portal/      # Self-hostable receiver handoff generator & Cloudflare Worker template
├── ee/                     # Phase 2 Enterprise modules (Commercial License; isolated from OSS build)
│   └── LICENSE
├── docs/                   # User guide, security whitepaper, self-hosting, licensing, enterprise
├── scripts/                # Packaging scripts (.dmg, .msi, .AppImage, Homebrew)
├── Cargo.toml
├── deny.toml               # cargo-deny license & advisory enforcement
├── LICENSE                 # AGPL-3.0-only
└── CLA.md                  # Contributor License Agreement
```

## Quick Start (CLI)

```bash
# Build from source
cargo build --release -p kordet-cli

# 60-second Cloudflare R2 setup wizard (or --manual for B2 / S3 / MinIO / Wasabi)
kordet init

# Send a 2 TB folder with 7-day auto-expiry and zero-knowledge E2EE
kordet send ./2tb_raw_footage --expire 7d

# Bandwidth-capped background upload
kordet send ./project --max-rate 50MB

# Parallel resumable download with BLAKE3 verification
kordet get "https://dl.kordet.app/t/abc#k=..." -o ./received

# Inspect transfers, expiry, and estimated R2 storage cost
kordet list
kordet status

# Immediately purge objects from your bucket
kordet purge <transfer-id>
```

## Licensing

- **Community Edition (`crates/`):** [AGPL-3.0-only](LICENSE)
- **Contributions:** Governed by [CLA.md](CLA.md)
- **Enterprise Modules (`ee/`):** Commercial license — see [`ee/LICENSE`](ee/LICENSE). The Community workspace compiles with **zero** references to `/ee/`.
- **Dependency Hygiene:** Enforced via [`deny.toml`](deny.toml) (no third-party GPL/AGPL crates allowed).
