# Self-Hosting `kordet-portal` (No Hosted SaaS Required)

Kordet Phase 1 and Phase 2 operate 100% on your own infrastructure. The `kordet-portal` crate provides a minimal, zero-knowledge receiver handoff page and a Cloudflare Worker template you can deploy on your own domain.

> **Note:** No hosted Kordet Cloud service (Phase 3) is deployed or required.

## Option A: Static Receiver Page

Use `kordet_portal::render_receiver_html(transfer_id, portal_base_url)` to generate a self-contained HTML page with:

- `Referrer-Policy: no-referrer`
- Client-side `window.location.hash` extraction (never transmits `#k=`)
- One-click **Open in Kordet Desktop** (`kordet://t/<id>#k=...`)
- Copyable `kordet get` and `curl` fallback commands

## Option B: Self-Hosted Cloudflare Worker

1. Export the worker script from `kordet_portal::cloudflare_worker_template()` into `worker.js`.
2. Create a `wrangler.toml` binding your own R2 bucket as `KORDET_BUCKET`:

```toml
name = "kordet-portal"
main = "worker.js"
compatibility_date = "2026-01-01"

[[r2_buckets]]
binding = "KORDET_BUCKET"
bucket_name = "kordet-transfers-yourid"
```

3. Deploy to your own Cloudflare account:

```bash
npx wrangler deploy
```

4. Point your Kordet CLI/GUI profile at your custom domain:

```bash
kordet send ./footage --portal-url https://dl.yourdomain.com
```
