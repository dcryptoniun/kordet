#!/usr/bin/env bash
set -euo pipefail

# Builds a universal macOS binary tarball & app bundle layout for mayank.kordet.
VERSION="${1:-0.1.0}"
BUNDLE_ID="mayank.kordet"
OUT_DIR="dist/Kordet.app"

rustup target add aarch64-apple-darwin x86_64-apple-darwin || true
cargo build --release -p kordet-cli --target aarch64-apple-darwin
cargo build --release -p kordet-cli --target x86_64-apple-darwin

mkdir -p dist
lipo -create \
  target/aarch64-apple-darwin/release/kordet \
  target/x86_64-apple-darwin/release/kordet \
  -output dist/kordet-universal

mkdir -p "${OUT_DIR}/Contents/MacOS" "${OUT_DIR}/Contents/Resources"
cat > "${OUT_DIR}/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIdentifier</key><string>${BUNDLE_ID}</string>
  <key>CFBundleName</key><string>Kordet</string>
  <key>CFBundleShortVersionString</key><string>${VERSION}</string>
  <key>CFBundleExecutable</key><string>kordet-gui</string>
  <key>CFBundleURLTypes</key>
  <array>
    <dict>
      <key>CFBundleURLName</key><string>Kordet Transfer Link</string>
      <key>CFBundleURLSchemes</key><array><string>kordet</string></array>
    </dict>
  </array>
</dict>
</plist>
PLIST

echo "Prepared macOS universal CLI and app bundle skeleton in ${OUT_DIR}."
echo "Build kordet-gui, sign with codesign, and package via create-dmg / hdiutil."
