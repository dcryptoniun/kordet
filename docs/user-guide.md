# Kordet User Guide

This guide covers setting up Bring-Your-Own Cloudflare R2 (or any S3-compatible provider), sending 2 TB+ transfers, downloading with integrity verification, and managing bucket costs.

## 1. 60-Second Cloudflare R2 Setup (`kordet init`)

```bash
kordet init
```

Kordet walks you through:

1. Opening Cloudflare's pre-scoped API token creation link (`Account.Cloudflare R2 Storage:Edit`).
2. Pasting your token into Kordet (stored securely in your OS Keychain—macOS Keychain, Windows Credential Manager, or Linux Secret Service).
3. Automatically creating a dedicated Standard-storage bucket (`kordet-transfers-<shortid>`).
4. Applying CORS rules required for browser/app ranged downloads (`GET`, `HEAD`, `PUT`, `DELETE`, `Range`, exposing `ETag`, `Content-Length`, `Content-Range`, `Accept-Ranges`).
5. Configuring R2 Lifecycle Rules:
   - Auto-delete completed transfer objects after **7 days** (configurable via `--expire-days`).
   - Auto-abort incomplete multipart uploads after **48 hours** (configurable via `--abort-hours`).

> **Why no `r2.dev`?** Kordet strictly enforces direct S3 API endpoints (`https://<account>.r2.cloudflarestorage.com`) or custom domains because `r2.dev` public URLs are throttled.

## 2. Using Other S3-Compatible Storage (B2, AWS S3, MinIO, Wasabi)

```bash
kordet init --manual \
  --provider b2 \
  --endpoint https://s3.us-west-004.backblazeb2.com \
  --region us-west-004 \
  --bucket my-kordet-transfers \
  --access-key-id <KEY_ID>
```

You will be prompted securely for the Secret Access Key (or pass via `KORDET_SECRET_KEY`).

Verify bucket connectivity at any time:

```bash
kordet config --check
```

## 3. CLI Reference

| Command | Description |
|---|---|
| `kordet init` | 60-second Cloudflare R2 wizard (or `--manual` for S3-compatible storage) |
| `kordet send <path> --expire 7d` | Upload file or folder (virtual `.tar` stream) and print encrypted share link |
| `kordet send <path> --max-rate 50MB` | Background upload with token-bucket bandwidth cap |
| `kordet send <path> --no-encrypt` | Disable XChaCha20-Poly1305 encryption (not recommended) |
| `kordet get "<link>" -o ./out` | Parallel HTTP `Range` download with BLAKE3 verification & safe extraction |
| `kordet resume <transfer-id>` | Resume an interrupted/paused upload from local SQLite WAL checkpoints |
| `kordet status` | View active, paused, or failed transfers with chunk completion counts |
| `kordet list` | Full transfer history with estimated R2 storage cost |
| `kordet purge <transfer-id>` | Immediately delete remote payload, manifest, and abort active multiparts |
| `kordet themes` | List built-in and custom JSON themes from `~/.config/kordet/themes/` |

Pass `--json` to any command for scriptable machine-readable output.

## 4. Crash & Wi-Fi Recovery

Every completed chunk `(part_number, ETag, blake3_hash)` is committed atomically to `~/.kordet/state.db` (SQLite WAL, `synchronous = FULL`). After a power outage, sleep, or dropped connection, run:

```bash
kordet resume <transfer-id>
```

Already-verified parts are skipped automatically.
