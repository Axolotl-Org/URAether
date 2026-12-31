#!/usr/bin/env bash
set -euo pipefail

OUT_DIR=""
GEOIP_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geoip.dat"
GEOSITE_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/latest/download/geosite.dat"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --out-dir) OUT_DIR="$2"; shift 2 ;;
    --geoip-url) GEOIP_URL="$2"; shift 2 ;;
    --geosite-url) GEOSITE_URL="$2"; shift 2 ;;
    *) echo "Unknown arg: $1" >&2; exit 1 ;;
  esac
done

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
OUT_DIR="${OUT_DIR:-$REPO_ROOT/bin}"
mkdir -p "$OUT_DIR"

download_dat() {
  local url="$1"
  local name="$2"
  local dest="$OUT_DIR/$name"
  local tmp="$dest.tmp"
  echo "[*] Downloading $name from $url ..."
  curl -fL -A "URAether-setup" "$url" -o "$tmp"
  if [[ ! -s "$tmp" ]]; then
    rm -f "$tmp"
    echo "[-] Downloaded $name is empty" >&2
    exit 1
  fi
  mv -f "$tmp" "$dest"
  echo "[+] Installed $name: $dest"
}

download_dat "$GEOIP_URL" "geoip.dat"
download_dat "$GEOSITE_URL" "geosite.dat"
