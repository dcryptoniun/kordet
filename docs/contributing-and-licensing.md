# Contributing & Licensing Guide

Kordet uses an **open-core** licensing model designed to stay 100% OSI-approved open source while preserving sustainable commercial licensing for enterprise deployments.

## 1. License Structure

- **Community Edition (`crates/`):** Licensed under **`AGPL-3.0-only`** (see [LICENSE](../LICENSE)).
- **Enterprise Edition (`ee/`):** Licensed under a proprietary **Commercial License** (see [`ee/LICENSE`](../ee/LICENSE)).
- **Hard Directory Boundary:** The Community Cargo workspace (`Cargo.toml` and `crates/`) compiles with **zero** references to `/ee/`. CI enforces this automatically via the `oss-boundary` job.

## 2. Contributor License Agreement (CLA)

All pull requests require accepting [CLA.md](../CLA.md) via **CLA Assistant**. The CLA grants `mayank` (`dcryptoniun`) a copyright and patent license including relicensing rights so contributions can ship under both AGPLv3 and Kordet Enterprise commercial licenses.

## 3. Strict Dependency Hygiene (`cargo-deny`)

**Never add a third-party GPL, AGPL, or LGPL crate.** The CLA only covers your code and contributors' code—linking a third-party copyleft crate breaks dual/commercial licensing rights.

Allowed licenses enforced in [`deny.toml`](../deny.toml):
`0BSD`, `MIT`, `MIT-0`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-2-Clause`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `CDLA-Permissive-2.0`, `ISC`, `MPL-2.0`, `Zlib`, `Unicode-3.0`, `Unicode-DFS-2016`, `Unlicense`.

## 4. Local Checks Before Opening a PR

```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check licenses advisories bans sources
```
