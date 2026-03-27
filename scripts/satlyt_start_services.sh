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

configure_bridge_env() {
  local host="$1"
  local user="$2"
  if [[ "$STAGE" == "stage_c" ]]; then
    local bridge_cmd="${SATLYT_BCF_BRIDGE_CMD:-/usr/local/bin/satlyt-bcf-bridge}"
    local bridge_args="${SATLYT_BCF_BRIDGE_EXTRA_ARGS:---mode client --config /etc/scrap/satlyt/bcf-node-01.json}"
    ssh "$user@$host" "printf '%s\n%s\n' 'SATLYT_BCF_BRIDGE_CMD=$bridge_cmd' 'SATLYT_BCF_BRIDGE_EXTRA_ARGS=$bridge_args' | sudo tee /etc/default/satlyt-node >/dev/null"
    return 0
  fi

  ssh "$user@$host" "sudo rm -f /etc/default/satlyt-node"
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

restart_bcf_server_if_needed() {
  local host="$1"
  local user="$2"
  if [[ "$STAGE" != "stage_c" ]]; then
    ssh "$user@$host" "sudo systemctl disable --now satlyt-bcf-bridge@node-02 >/dev/null 2>&1 || true"
    return 0
  fi

  ssh "$user@$host" "sudo systemctl daemon-reload"
  ssh "$user@$host" "sudo systemctl enable --now satlyt-bcf-bridge@node-02"
  ssh "$user@$host" "sudo systemctl restart satlyt-bcf-bridge@node-02"
  ssh "$user@$host" "sudo systemctl --no-pager --full status satlyt-bcf-bridge@node-02 | head -n 20"
}

configure_bridge_env "$BBB01_HOST" "$BBB01_USER"
restart_service "$BBB01_HOST" "$BBB01_USER" "node-01"
restart_service "$BBB02_HOST" "$BBB02_USER" "node-02"
restart_bcf_server_if_needed "$BBB02_HOST" "$BBB02_USER"

echo "[satlyt-start] services restarted for $STAGE"
