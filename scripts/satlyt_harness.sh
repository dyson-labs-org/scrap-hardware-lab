#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck disable=SC1091
source "$SCRIPT_DIR/satlyt_env.sh"

STAGE="stage_a"
CASE_MODE="positive"
PAYLOAD_TEXT="Payload X"
CONTROLLER_EXTRA_ARGS=()

while [[ $# -gt 0 ]]; do
  case "$1" in
    --stage) STAGE="$2"; shift 2 ;;
    --case) CASE_MODE="$2"; shift 2 ;;
    --payload) PAYLOAD_TEXT="$2"; shift 2 ;;
    --) shift; CONTROLLER_EXTRA_ARGS+=("$@"); break ;;
    *) echo "Unknown argument: $1" >&2; exit 2 ;;
  esac
done

case "$STAGE" in
  stage_a|stage_b|stage_c) ;;
  *) echo "Invalid stage '$STAGE' (expected stage_a|stage_b|stage_c)" >&2; exit 2 ;;
esac

case "$CASE_MODE" in
  positive|negative) ;;
  *) echo "Invalid case '$CASE_MODE' (expected positive|negative)" >&2; exit 2 ;;
esac

NODE_BIN="$REPO_ROOT/target/release/satlyt-node"
CTRL_BIN="$REPO_ROOT/target/release/satlyt-controller"
VERIFY_BIN="$REPO_ROOT/target/release/verify_relay_receipt"

if [[ ! -x "$NODE_BIN" || ! -x "$CTRL_BIN" || ! -x "$VERIFY_BIN" ]]; then
  "$SCRIPT_DIR/satlyt_build.sh" --host-only
fi

stage_dir="$SATLYT_RUNTIME_ROOT/$STAGE"
mkdir -p "$stage_dir/controller"
controller_log="$stage_dir/controller/controller_${CASE_MODE}.log"
receipt_out="$stage_dir/controller/receipts/${CASE_MODE}_latest.cbor"
mkdir -p "$(dirname "$receipt_out")"

controller_config="$SATLYT_CONFIG_ROOT/$STAGE/controller.json"
node01_config="$SATLYT_CONFIG_ROOT/$STAGE/node-01.json"
node02_config="$SATLYT_CONFIG_ROOT/$STAGE/node-02.json"

run_controller() {
  local args=(
    --config "$controller_config"
    --payload "$PAYLOAD_TEXT"
    --receipt-out "$receipt_out"
  )
  if [[ "$CASE_MODE" == "negative" && "$STAGE" != "stage_a" ]]; then
    args+=(--tamper-wire-payload)
  fi
  args+=("${CONTROLLER_EXTRA_ARGS[@]}")

  set +e
  "$CTRL_BIN" "${args[@]}" >"$controller_log" 2>&1
  controller_status=$?
  set -e
}

cleanup_stage_a() {
  if [[ -n "${node01_pid:-}" ]]; then
    kill "$node01_pid" >/dev/null 2>&1 || true
    wait "$node01_pid" >/dev/null 2>&1 || true
  fi
  if [[ -n "${node02_pid:-}" ]]; then
    kill "$node02_pid" >/dev/null 2>&1 || true
    wait "$node02_pid" >/dev/null 2>&1 || true
  fi
}

if [[ "$STAGE" == "stage_a" ]]; then
  stage_a_dir="$SATLYT_RUNTIME_ROOT/stage_a"
  mkdir -p "$stage_a_dir/node-01" "$stage_a_dir/node-02"
  node01_log="$stage_a_dir/node-01/node.log"
  node02_log="$stage_a_dir/node-02/node.log"

  "$NODE_BIN" --config "$node01_config" >"$node01_log" 2>&1 &
  node01_pid=$!
  node02_pid=""
  if [[ "$CASE_MODE" == "positive" ]]; then
    "$NODE_BIN" --config "$node02_config" >"$node02_log" 2>&1 &
    node02_pid=$!
  fi

  trap cleanup_stage_a EXIT

  sleep 1
  run_controller
  cleanup_stage_a
  trap - EXIT
else
  run_controller
fi

if [[ "$CASE_MODE" == "positive" ]]; then
  if [[ $controller_status -ne 0 ]]; then
    echo "[satlyt-harness] FAIL stage=$STAGE case=$CASE_MODE status=$controller_status" >&2
    echo "Controller log: $controller_log" >&2
    exit 1
  fi
  if [[ ! -f "$receipt_out" ]]; then
    echo "[satlyt-harness] FAIL stage=$STAGE case=$CASE_MODE missing receipt $receipt_out" >&2
    exit 1
  fi

  verify_args=(
    "$receipt_out"
    --expected-relayer NODE-01
    --expected-counterparty NODE-02
  )

  if command -v sha256sum >/dev/null 2>&1; then
    payload_digest_hex="$(printf "%s" "$PAYLOAD_TEXT" | sha256sum | awk '{print $1}')"
    verify_args+=(--expected-payload-digest-hex "$payload_digest_hex")
  fi

  "$VERIFY_BIN" "${verify_args[@]}"
  echo "[satlyt-harness] PASS stage=$STAGE case=$CASE_MODE receipt=$receipt_out"
  exit 0
fi

if [[ "$CASE_MODE" == "negative" ]]; then
  if [[ $controller_status -eq 0 ]]; then
    echo "[satlyt-harness] FAIL stage=$STAGE case=$CASE_MODE expected non-zero controller status" >&2
    exit 1
  fi
  if [[ -f "$receipt_out" ]]; then
    echo "[satlyt-harness] FAIL stage=$STAGE case=$CASE_MODE unexpected receipt output $receipt_out" >&2
    exit 1
  fi
  echo "[satlyt-harness] PASS stage=$STAGE case=$CASE_MODE controller_status=$controller_status"
  exit 0
fi
