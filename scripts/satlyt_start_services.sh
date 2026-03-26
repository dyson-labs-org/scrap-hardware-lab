#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/satlyt_env.sh"

STAGE="stage_b"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage) STAGE="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$STAGE" in
  stage_b|stage_c) ;;
  *)
    echo "Unsupported stage '$STAGE' (expected stage_b or stage_c)" >&2
    exit 2
    ;;
esac

configure_bridge_env_if_needed() {
  local host="$1"
  local user="$2"
  if [[ "$STAGE" != "stage_c" ]]; then
    return 0
  fi

  if [[ -n "${SATLYT_BCF_BRIDGE_CMD:-}" ]]; then
    ssh "$user@$host" "printf 'SATLYT_BCF_BRIDGE_CMD=%s\n' '$SATLYT_BCF_BRIDGE_CMD' | sudo tee /etc/default/satlyt-node >/dev/null"
  else
    ssh "$user@$host" "sudo rm -f /etc/default/satlyt-node"
  fi
}

restart_service() {
  local host="$1"
  local user="$2"
  local unit_instance="$3"
  ssh "$user@$host" "sudo systemctl daemon-reload"
  ssh "$user@$host" "sudo systemctl enable --now satlyt-node@$unit_instance"
  ssh "$user@$host" "sudo systemctl restart satlyt-node@$unit_instance"
  ssh "$user@$host" "sudo systemctl --no-pager --full status satlyt-node@$unit_instance | head -n 20"
}

configure_bridge_env_if_needed "$BBB01_HOST" "$BBB01_USER"
restart_service "$BBB01_HOST" "$BBB01_USER" "node-01"
restart_service "$BBB02_HOST" "$BBB02_USER" "node-02"

echo "[satlyt-start] services restarted for $STAGE"
