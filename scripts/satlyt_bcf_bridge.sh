#!/usr/bin/env bash
set -euo pipefail

PEER=""

while [[ $# -gt 0 ]]; do
  case "$1" in
    --peer) PEER="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

REQUEST_JSON="$(cat)"

if [[ -z "${SATLYT_BCF_BRIDGE_CMD:-}" ]]; then
  echo "SATLYT_BCF_BRIDGE_CMD is not set. Configure a real BCF/SISL bridge command." >&2
  exit 20
fi

if ! command -v "$SATLYT_BCF_BRIDGE_CMD" >/dev/null 2>&1; then
  echo "SATLYT_BCF_BRIDGE_CMD '$SATLYT_BCF_BRIDGE_CMD' is not executable on this node." >&2
  exit 21
fi

bridge_args=()
if [[ -n "$PEER" ]]; then
  bridge_args+=(--peer "$PEER")
fi
if [[ -n "${SATLYT_ACK_TIMEOUT_MS:-}" ]]; then
  bridge_args+=(--timeout-ms "$SATLYT_ACK_TIMEOUT_MS")
fi
if [[ -n "${SATLYT_BCF_BRIDGE_EXTRA_ARGS:-}" ]]; then
  # shellcheck disable=SC2206
  extra_args=(${SATLYT_BCF_BRIDGE_EXTRA_ARGS})
  bridge_args+=("${extra_args[@]}")
fi

printf '%s' "$REQUEST_JSON" | "$SATLYT_BCF_BRIDGE_CMD" "${bridge_args[@]}"
