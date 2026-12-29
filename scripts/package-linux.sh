#!/usr/bin/env bash
set -euo pipefail

# Packages Kordet CLI and Desktop GUI binaries for Linux (x86_64).
VERSION="${1:-0.1.0}"
OUT_DIR="dist/kordet-${VERSION}-linux-x86_64"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR"

cargo build --release -p kordet-cli -p kordet-gui

cp target/release/kordet "$OUT_DIR/"
cp target/release/kordet-gui "$OUT_DIR/"
cp -r assets/icons "$OUT_DIR/icons"
cp LICENSE README.md "$OUT_DIR/"

tar -czf "dist/kordet-${VERSION}-linux-x86_64.tar.gz" -C dist "kordet-${VERSION}-linux-x86_64"
echo "Packaged: dist/kordet-${VERSION}-linux-x86_64.tar.gz"
