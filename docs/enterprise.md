# Kordet Enterprise (Phase 2 — Self-Hosted)

All Phase 2 enterprise capabilities live exclusively inside [`ee/`](../ee/) as an **independent Cargo workspace** governed by [`ee/LICENSE`](../ee/LICENSE) (Commercial License).

> **Zero hosted SaaS:** Phase 2 is strictly self-hosted / BYO-S3. Phase 3 (Kordet Cloud hosted SaaS) is intentionally deferred.

## Modules (`ee/kordet-ee-core`)

1. **Offline Ed25519 Commercial Licensing (`license.rs`)**
   - Token format: `KRD-EE.<base64url_json_payload>.<base64url_ed25519_sig>`
   - Offline cryptographic verification with configurable grace period, seat quotas, and feature flags.
2. **Self-Hosted SSO / OIDC (`sso.rs`)**
   - PKCE S256 verifier/challenge generator and authorization URL builder (Okta, Entra ID, Keycloak, Authentik, Google Workspace).
   - ID token claim validation (`iss`, `aud`, `exp`) and group-to-role mapping (`Admin`, `Sender`, `Viewer`).
3. **Tamper-Evident Audit Logging (`audit.rs`)**
   - Append-only JSONL records chained with `BLAKE3` hashes (`seq`, `timestamp`, `actor`, `action`, `resource`, `prev_hash`, `entry_hash`).
   - Detects modified, deleted, or reordered records via `verify_audit_chain`.
4. **Organization Policies & Quotas (`policy.rs`)**
   - Enforces required encryption, max expiry days, bandwidth/transfer caps, and allowed S3 endpoints & buckets.
5. **White-Label Branding (`policy.rs`)**
   - Custom org name, product title, portal domain, accent hex, logo path, and support email.

## Admin CLI (`ee/kordet-ee-admin`)

```bash
cargo run --manifest-path ee/Cargo.toml -p kordet-ee-admin -- license inspect <TOKEN>
cargo run --manifest-path ee/Cargo.toml -p kordet-ee-admin -- license verify <TOKEN> --pubkey-hex <HEX>
cargo run --manifest-path ee/Cargo.toml -p kordet-ee-admin -- audit verify ./audit.jsonl
cargo run --manifest-path ee/Cargo.toml -p kordet-ee-admin -- policy check ./policy.toml --encrypted --expiry-days 7 --endpoint https://acct.r2.cloudflarestorage.com --bucket studio-prod
```
