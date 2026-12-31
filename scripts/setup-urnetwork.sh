#!/usr/bin/env bash
set -euo pipefail

FROM_SOURCE=0
OUT_DIR=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --from-source) FROM_SOURCE=1; shift ;;
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/bin}"
mkdir -p "$OUT_DIR"

TARGET_BIN="$OUT_DIR/urnetwork-proxy-socks"

if [[ "$FROM_SOURCE" -eq 1 ]]; then
  echo "[*] Building urnetwork-proxy-socks from source (requires go and git)..."
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  for r in connect proxy glog quic-go userwireguard gvisor; do
    echo "[*] Cloning github.com/urnetwork/$r ..."
    git clone --depth 1 "https://github.com/urnetwork/$r.git" "$TMP_DIR/$r"
  done
  (cd "$TMP_DIR/proxy/socks" && go build -o "$TARGET_BIN" .)
  chmod +x "$TARGET_BIN"
  echo "[+] Built $TARGET_BIN"
  exit 0
fi

OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  arm64|aarch64) ARCH="arm64" ;;
esac

echo "[*] Fetching latest urnetwork/build release metadata..."
URL="$(curl -fsSL -H "User-Agent: URAether-setup" \
  https://api.github.com/repos/urnetwork/build/releases/latest \
  | grep -Eo 'https://[^"]*urnetwork-proxy-socks-[^"]*\.tar\.gz' | head -n 1)"

if [[ -z "$URL" ]]; then
  echo "[-] No urnetwork-proxy-socks release archive found. Re-run with --from-source." >&2
  exit 1
fi

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT
ARCHIVE="$TMP_DIR/urnetwork-proxy-socks.tar.gz"
echo "[*] Downloading $URL ..."
curl -fL "$URL" -o "$ARCHIVE"
tar -xzf "$ARCHIVE" -C "$TMP_DIR"

FOUND="$(find "$TMP_DIR" -type f -iname "*${OS}*${ARCH}*" | head -n 1 || true)"
if [[ -z "$FOUND" ]]; then
  echo "[-] No binary matching ${OS}/${ARCH} inside archive. Re-run with --from-source." >&2
  exit 1
fi

cp "$FOUND" "$TARGET_BIN"
chmod +x "$TARGET_BIN"
echo "[+] Installed $TARGET_BIN"
