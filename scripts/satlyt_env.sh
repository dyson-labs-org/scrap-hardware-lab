#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

SATLYT_ENV_FILE="${SATLYT_ENV_FILE:-$REPO_ROOT/demo/config/satlyt/lab.env}"
if [[ ! -f "$SATLYT_ENV_FILE" ]]; then
  SATLYT_ENV_FILE="$REPO_ROOT/demo/config/satlyt/lab.env.template"
fi

# shellcheck disable=SC1090
source "$SATLYT_ENV_FILE"

LAB_ROOT="${LAB_ROOT:-/opt/scrap-hardware-lab}"
SYSTEMD_UNIT_TEMPLATE="${SYSTEMD_UNIT_TEMPLATE:-satlyt-node@.service}"
BBB01_HOST="${BBB01_HOST:-192.168.50.31}"
BBB01_USER="${BBB01_USER:-debian}"
BBB02_HOST="${BBB02_HOST:-192.168.50.32}"
BBB02_USER="${BBB02_USER:-debian}"
BBB_TARGET_TRIPLE="${BBB_TARGET_TRIPLE:-armv7-unknown-linux-gnueabihf}"

SATLYT_CONFIG_ROOT="$REPO_ROOT/demo/config/satlyt"
SATLYT_RUNTIME_ROOT="$REPO_ROOT/demo/runtime/satlyt"

export REPO_ROOT
export LAB_ROOT
export SYSTEMD_UNIT_TEMPLATE
export BBB01_HOST
export BBB01_USER
export BBB02_HOST
export BBB02_USER
export BBB_TARGET_TRIPLE
export SATLYT_CONFIG_ROOT
export SATLYT_RUNTIME_ROOT
