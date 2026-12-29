# GitHub Governance Setup: CLA Assistant & Branch Protection

Complete these one-time repository settings in GitHub UI:

1. **Install CLA Assistant**
   - Install the [CLA Assistant](https://github.com/apps/cla-assistant) GitHub App on `dcryptoniun/kordet`.
   - Point it at `CLA.md` on the `main` branch.
   - Require every external contributor to sign the CLA before merging PRs.

2. **Configure Branch Protection on `main`**
   - Navigate to **Settings → Branches → Add branch ruleset** for `main`:
     - Require a pull request before merging.
     - Require status checks to pass before merging:
       - `Format`
       - `OSS / EE Boundary Check`
       - `License & Advisory Audit (cargo-deny)`
       - `Clippy & Test (ubuntu-latest)`
       - `Clippy & Test (macos-latest)`
       - `Clippy & Test (windows-latest)`
       - `Verify Documentation Structure`
       - `license/cla` (from CLA Assistant)

3. **Enable Release Secrets (when cutting `v*` tags)**
   - macOS code signing & notarization (`APPLE_CERTIFICATE`, `APPLE_CERTIFICATE_PASSWORD`, `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID`).
   - Windows Authenticode signing (`WINDOWS_CERT_PFX`, `WINDOWS_CERT_PASSWORD`).
   - `CARGO_REGISTRY_TOKEN` for publishing `kordet-cli` to crates.io.
