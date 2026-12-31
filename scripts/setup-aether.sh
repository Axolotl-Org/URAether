#!/usr/bin/env bash
set -euo pipefail

OUT_DIR=""
TAG="latest"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --tag) TAG="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/bin}"
mkdir -p "$OUT_DIR"

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$OS" in
  darwin) OS="macos" ;;
esac
case "$ARCH" in
  x86_64|amd64) ARCH="x86_64" ;;
  arm64|aarch64) ARCH="arm64" ;;
esac

API_URL="https://api.github.com/repos/CluvexStudio/Aether/releases/latest"
if [[ "$TAG" != "latest" ]]; then
  API_URL="https://api.github.com/repos/CluvexStudio/Aether/releases/tags/$TAG"
fi

echo "[*] Fetching CluvexStudio/Aether release metadata ($OS/$ARCH)..."
ASSET_URL="$(curl -fsSL -H "User-Agent: URAether-setup" "$API_URL" \
  | grep -Eo "https://[^\"]*aether-${OS}-${ARCH}\.tar\.gz" | head -n 1)"

if [[ -z "$ASSET_URL" ]]; then
  echo "[-] No matching asset found for ${OS}-${ARCH}." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
ARCHIVE="$TMP_DIR/aether.tar.gz"
curl -fL "$ASSET_URL" -o "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$TMP_DIR"

FOUND="$(find "$TMP_DIR" -type f -name "aether" | head -n 1 || true)"
if [[ -z "$FOUND" ]]; then
  echo "[-] aether binary not found in archive." >&2
  exit 1
fi

cp "$FOUND" "$OUT_DIR/aether"
chmod +x "$OUT_DIR/aether"
echo "[+] Installed upstream aether: $OUT_DIR/aether"
