#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/satlyt_env.sh"

STAGE="stage_b"
TARGET_TRIPLE="$BBB_TARGET_TRIPLE"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage) STAGE="$2"; shift 2 ;;
    --target) TARGET_TRIPLE="$2"; shift 2 ;;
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

NODE_BIN="$REPO_ROOT/target/$TARGET_TRIPLE/release/satlyt-node"
if [[ ! -f "$NODE_BIN" ]]; then
  echo "Missing binary: $NODE_BIN" >&2
  echo "Run scripts/satlyt_build.sh --bbb-only --target $TARGET_TRIPLE first." >&2
  exit 2
fi

BCF_BRIDGE_BIN="$REPO_ROOT/target/$TARGET_TRIPLE/release/satlyt-bcf-bridge"
BCF_NODE01_CONFIG="$SATLYT_CONFIG_ROOT/stage_c/bcf-node-01.json"
BCF_NODE02_CONFIG="$SATLYT_CONFIG_ROOT/stage_c/bcf-node-02.json"
BCF_UNIT_FILE="$REPO_ROOT/deploy/systemd/satlyt-bcf-bridge@.service"

UNIT_FILE="$REPO_ROOT/deploy/systemd/satlyt-node@.service"
if [[ ! -f "$UNIT_FILE" ]]; then
  echo "Missing systemd unit: $UNIT_FILE" >&2
  exit 2
fi

deploy_node() {
  local host="$1"
  local user="$2"
  local node_config="$3"
  local node_name="$4"

  local remote_tmp="/tmp/${node_name}.json"
  local remote_bin_tmp="/tmp/satlyt-node"
  local remote_unit_tmp="/tmp/satlyt-node@.service"

  echo "[satlyt-deploy] $node_name -> $user@$host"
  scp "$NODE_BIN" "$user@$host:$remote_bin_tmp"
  scp "$UNIT_FILE" "$user@$host:$remote_unit_tmp"
  scp "$node_config" "$user@$host:$remote_tmp"

  ssh "$user@$host" "sudo install -d /etc/scrap/satlyt /var/lib/scrap/satlyt/$node_name/receipts /var/lib/scrap/satlyt/$node_name/artifacts $LAB_ROOT/demo/config/satlyt/$STAGE"
  ssh "$user@$host" "sudo install -m 0755 $remote_bin_tmp /usr/local/bin/satlyt-node && rm -f $remote_bin_tmp"
  ssh "$user@$host" "sudo install -m 0644 $remote_unit_tmp /etc/systemd/system/satlyt-node@.service && rm -f $remote_unit_tmp"
  ssh "$user@$host" "sudo install -m 0644 $remote_tmp /etc/scrap/satlyt/$node_name.json && rm -f $remote_tmp"
  ssh "$user@$host" "sudo install -m 0644 /etc/scrap/satlyt/$node_name.json $LAB_ROOT/demo/config/satlyt/$STAGE/$node_name.json"
}

deploy_node "$BBB01_HOST" "$BBB01_USER" "$SATLYT_CONFIG_ROOT/$STAGE/node-01.json" "node-01"
deploy_node "$BBB02_HOST" "$BBB02_USER" "$SATLYT_CONFIG_ROOT/$STAGE/node-02.json" "node-02"

if [[ "$STAGE" == "stage_c" ]]; then
  if [[ ! -f "$BCF_BRIDGE_BIN" ]]; then
    echo "Missing bridge binary: $BCF_BRIDGE_BIN" >&2
    echo "Run scripts/satlyt_build.sh --bbb-only --target $TARGET_TRIPLE first." >&2
    exit 2
  fi
  if [[ ! -f "$BCF_NODE01_CONFIG" || ! -f "$BCF_NODE02_CONFIG" ]]; then
    echo "Missing Stage C bridge config (expected $BCF_NODE01_CONFIG and $BCF_NODE02_CONFIG)" >&2
    exit 2
  fi
  if [[ ! -f "$BCF_UNIT_FILE" ]]; then
    echo "Missing bridge systemd unit: $BCF_UNIT_FILE" >&2
    exit 2
  fi

  BRIDGE_SCRIPT="$REPO_ROOT/scripts/satlyt_bcf_bridge.sh"
  if [[ ! -f "$BRIDGE_SCRIPT" ]]; then
    echo "Missing bridge script: $BRIDGE_SCRIPT" >&2
    exit 2
  fi

  scp "$BRIDGE_SCRIPT" "$BBB01_USER@$BBB01_HOST:/tmp/satlyt_bcf_bridge.sh"
  ssh "$BBB01_USER@$BBB01_HOST" "sudo install -m 0755 /tmp/satlyt_bcf_bridge.sh /usr/local/bin/satlyt_bcf_bridge.sh && rm -f /tmp/satlyt_bcf_bridge.sh"

  scp "$BCF_BRIDGE_BIN" "$BBB01_USER@$BBB01_HOST:/tmp/satlyt-bcf-bridge"
  ssh "$BBB01_USER@$BBB01_HOST" "sudo install -m 0755 /tmp/satlyt-bcf-bridge /usr/local/bin/satlyt-bcf-bridge && rm -f /tmp/satlyt-bcf-bridge"
  scp "$BCF_NODE01_CONFIG" "$BBB01_USER@$BBB01_HOST:/tmp/bcf-node-01.json"
  ssh "$BBB01_USER@$BBB01_HOST" "sudo install -m 0644 /tmp/bcf-node-01.json /etc/scrap/satlyt/bcf-node-01.json && rm -f /tmp/bcf-node-01.json"
  ssh "$BBB01_USER@$BBB01_HOST" "sudo install -m 0644 /etc/scrap/satlyt/bcf-node-01.json $LAB_ROOT/demo/config/satlyt/$STAGE/bcf-node-01.json"

  scp "$BCF_BRIDGE_BIN" "$BBB02_USER@$BBB02_HOST:/tmp/satlyt-bcf-bridge"
  scp "$BCF_NODE02_CONFIG" "$BBB02_USER@$BBB02_HOST:/tmp/bcf-node-02.json"
  scp "$BCF_UNIT_FILE" "$BBB02_USER@$BBB02_HOST:/tmp/satlyt-bcf-bridge@.service"
  ssh "$BBB02_USER@$BBB02_HOST" "sudo install -m 0755 /tmp/satlyt-bcf-bridge /usr/local/bin/satlyt-bcf-bridge && rm -f /tmp/satlyt-bcf-bridge"
  ssh "$BBB02_USER@$BBB02_HOST" "sudo install -m 0644 /tmp/bcf-node-02.json /etc/scrap/satlyt/bcf-node-02.json && rm -f /tmp/bcf-node-02.json"
  ssh "$BBB02_USER@$BBB02_HOST" "sudo install -m 0644 /tmp/satlyt-bcf-bridge@.service /etc/systemd/system/satlyt-bcf-bridge@.service && rm -f /tmp/satlyt-bcf-bridge@.service"
  ssh "$BBB02_USER@$BBB02_HOST" "sudo install -m 0644 /etc/scrap/satlyt/bcf-node-02.json $LAB_ROOT/demo/config/satlyt/$STAGE/bcf-node-02.json"
fi

echo "[satlyt-deploy] complete for $STAGE"
