#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/satlyt_env.sh"

STAGE="stage_b"
LINES=400

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage) STAGE="$2"; shift 2 ;;
    --lines) LINES="$2"; shift 2 ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

STAMP="$(date +%Y%m%d_%H%M%S)"
OUT_DIR="$SATLYT_RUNTIME_ROOT/$STAGE/collected/$STAMP"
mkdir -p "$OUT_DIR"

collect_from_node() {
  local host="$1"
  local user="$2"
  local node_name="$3"
  local unit="satlyt-node@$node_name"
  local node_dir="$OUT_DIR/$node_name"
  mkdir -p "$node_dir"

  ssh "$user@$host" "sudo journalctl -u $unit --no-pager -n $LINES" > "$node_dir/journal.log" || true
  scp "$user@$host:/var/lib/scrap/satlyt/$node_name/receipts/*.cbor" "$node_dir/" 2>/dev/null || true
  scp "$user@$host:/var/lib/scrap/satlyt/$node_name/receipts/*.json" "$node_dir/" 2>/dev/null || true
  scp "$user@$host:/var/lib/scrap/satlyt/$node_name/artifacts/*" "$node_dir/" 2>/dev/null || true

  if [[ "$STAGE" == "stage_c" && "$node_name" == "node-02" ]]; then
    ssh "$user@$host" "sudo journalctl -u satlyt-bcf-bridge@node-02 --no-pager -n $LINES" > "$node_dir/bcf_bridge_journal.log" || true
  fi
}

collect_from_node "$BBB01_HOST" "$BBB01_USER" "node-01"
collect_from_node "$BBB02_HOST" "$BBB02_USER" "node-02"

echo "[satlyt-collect] artifacts in $OUT_DIR"
