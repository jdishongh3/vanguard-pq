#!/usr/bin/env bash
# User-space Linux Installer for Vanguard-PQ (no sudo required!)
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

echo "==> [1/3] Building zero-dependency Rust engine (libvanguard_pq.so)..."
(cd "${ROOT_DIR}/native/vanguard-pq-core" && cargo build --release)

echo "==> [2/3] Installing launcher & shared library into ~/.local..."
mkdir -p "${HOME}/.local/bin" "${HOME}/.local/lib" \
         "${HOME}/.local/share/applications" \
         "${HOME}/.local/share/icons/hicolor/scalable/apps"

cp "${ROOT_DIR}/native/vanguard-pq-core/target/release/libvanguard_pq.so" "${HOME}/.local/lib/"
chmod +x "${ROOT_DIR}/bin/vanguard-pq"
ln -sf "${ROOT_DIR}/bin/vanguard-pq" "${HOME}/.local/bin/vanguard-pq"

echo "==> [3/3] Registering Linux desktop launcher (vanguard-pq.desktop)..."
cp "${ROOT_DIR}/packaging/vanguard-pq.svg" "${HOME}/.local/share/icons/hicolor/scalable/apps/vanguard-pq.svg"
sed "s|Exec=vanguard-pq gui|Exec=${HOME}/.local/bin/vanguard-pq gui|" \
  "${ROOT_DIR}/packaging/vanguard-pq.desktop" > "${HOME}/.local/share/applications/vanguard-pq.desktop"

echo "Vanguard-PQ installed! Run: vanguard-pq gui  (or vanguard-pq audit | exercise | interop | bench)"
