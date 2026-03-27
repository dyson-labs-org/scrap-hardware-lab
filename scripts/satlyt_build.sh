#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/satlyt_env.sh"

BUILD_HOST=1
BUILD_BBB=1
TARGET_TRIPLE="$BBB_TARGET_TRIPLE"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --host-only) BUILD_BBB=0; shift ;;
    --bbb-only) BUILD_HOST=0; shift ;;
    --target) TARGET_TRIPLE="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

cd "$REPO_ROOT"

if [[ "$BUILD_HOST" -eq 1 ]]; then
  cargo build --release -p scrap-node --bin satlyt-node
  cargo build --release -p scrap-node --bin satlyt-bcf-bridge
  cargo build --release -p scrap-orchestrator --bin satlyt-controller --bin verify_relay_receipt
  echo "[satlyt-build] host binaries ready in target/release"
fi

if [[ "$BUILD_BBB" -eq 1 ]]; then
  rustup target add "$TARGET_TRIPLE" >/dev/null
  cargo build --release -p scrap-node --bin satlyt-node --target "$TARGET_TRIPLE"
  cargo build --release -p scrap-node --bin satlyt-bcf-bridge --target "$TARGET_TRIPLE"
  echo "[satlyt-build] BBB binary ready in target/$TARGET_TRIPLE/release"
fi
