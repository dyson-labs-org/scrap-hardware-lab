# Satlyt Test Case 01: Relay Path Hardware Validation

## Objective

Demonstrate that relay payload `X` can be:

1. securely requested by the controller
2. relayed by `NODE-01` to `NODE-02`
3. ACKed by `NODE-02`
4. finalized as a signed relay receipt by `NODE-01`
5. independently verified by the controller

The relay-path cryptography remains secp256k1 (`ES256K`) with domain separation
already implemented in `scrap-core-lite::relay`.

## Stage Readiness Audit (2026-03-26)

| Stage | Status | Summary |
|---|---|---|
| Stage A (host/local or Ethernet-backed) | Ready | `satlyt-node` + `satlyt-controller` run end-to-end and generate verifiable `.cbor` receipts. |
| Stage B (BBB-backed runtime path) | Ready to deploy | Build/deploy/service scripts and configs are in place for BBB-01/BBB-02. Requires lab hardware reachability. |
| Stage C (BCF-backed SISL path) | Partial (real integration hook implemented) | `bcf-sisl` transport mode uses an external bridge command (`/usr/local/bin/satlyt_bcf_bridge.sh`) and does not mock transport. A real BCF/SISL bridge binary is still required. |

## Node Roles and Configs

Role configs are under `demo/config/satlyt/`:

- `stage_a/controller.json`
- `stage_a/node-01.json`
- `stage_a/node-02.json`
- `stage_b/controller.json`
- `stage_b/node-01.json`
- `stage_b/node-02.json`
- `stage_c/controller.json`
- `stage_c/node-01.json`
- `stage_c/node-02.json`

Inventory role mapping:

- `inventory/satlyt_nodes.yaml`
- `inventory/routes.json` (`CONTROLLER`, `NODE-01`, `NODE-02` route entries)

## Build Targets

Host binaries:

```bash
./scripts/satlyt_build.sh --host-only
```

PowerShell:

```powershell
.\scripts\satlyt_build.ps1 -HostOnly
```

BBB target binary:

```bash
./scripts/satlyt_build.sh --bbb-only --target armv7-unknown-linux-gnueabihf
```

Direct cargo equivalents:

```bash
cargo build --release -p scrap-node --bin satlyt-node
cargo build --release -p scrap-orchestrator --bin satlyt-controller --bin verify_relay_receipt
cargo build --release -p scrap-node --bin satlyt-node --target armv7-unknown-linux-gnueabihf
```

## Stage A (Host/Local) Test Flow

Positive case:

```bash
./scripts/satlyt_harness.sh --stage stage_a --case positive
```

PowerShell:

```powershell
.\scripts\satlyt_harness.ps1 -Stage stage_a -Case positive
```

Negative case (missing ACK path):

```bash
./scripts/satlyt_harness.sh --stage stage_a --case negative
```

PowerShell:

```powershell
.\scripts\satlyt_harness.ps1 -Stage stage_a -Case negative
```

Expected Stage A receipt artifact:

- `demo/runtime/satlyt/stage_a/controller/receipts/positive_latest.cbor`
- paired metadata: `demo/runtime/satlyt/stage_a/controller/receipts/positive_latest.json`

Success checks:

- controller logs `relay_status=success`
- `ack_status=accepted`
- receipt file exists and validates

Failure checks:

- negative run returns non-zero
- no success receipt file is created for the negative run

## Stage B (BBB) Test Flow

Deploy node binaries/configs:

```bash
./scripts/satlyt_deploy.sh --stage stage_b --target armv7-unknown-linux-gnueabihf
```

Start services:

```bash
./scripts/satlyt_start_services.sh --stage stage_b
```

Run positive relay:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_b/controller.json \
  --payload "Payload X"
```

Run negative relay (intentionally malformed wire payload):

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_b/controller.json \
  --payload "Payload X" \
  --tamper-wire-payload
```

Collect logs and artifacts:

```bash
./scripts/satlyt_collect_artifacts.sh --stage stage_b
```

## Stage C (BCF/SISL) Test Flow

Deploy Stage C config:

```bash
./scripts/satlyt_deploy.sh --stage stage_c --target armv7-unknown-linux-gnueabihf
```

Configure real bridge command in `demo/config/satlyt/lab.env` (or remote
`/etc/default/satlyt-node`):

```bash
SATLYT_BCF_BRIDGE_CMD=/usr/local/bin/your_real_bcf_sisl_bridge
SATLYT_BCF_BRIDGE_EXTRA_ARGS="--device /dev/ttyACM0"
```

Start Stage C services:

```bash
./scripts/satlyt_start_services.sh --stage stage_c
```

Run controller:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_c/controller.json \
  --payload "Payload X"
```

Collect artifacts:

```bash
./scripts/satlyt_collect_artifacts.sh --stage stage_c
```

If no real bridge command is installed, Stage C should fail with explicit
transport diagnostics and must not emit a success receipt.

## Structured Diagnostics

`satlyt-node` and `satlyt-controller` emit JSON logs with:

- `request_id`
- `session_id`
- `src_node_id`
- `dst_node_id`
- `transport_mode`
- `relay_status`
- `ack_status`
- `receipt_path` / `receipt_digest_hex` when available

Failure classes are explicit:

- controller to node-01 issues
- node-01 to node-02 transport/SISL failures
- ACK validation failure/mismatch
- receipt generation/persistence failure

## Receipt Validation

Validator help:

```bash
./target/release/verify_relay_receipt --help
```

Validate a real receipt:

```bash
./target/release/verify_relay_receipt \
  demo/runtime/satlyt/stage_a/controller/receipts/positive_latest.cbor \
  --expected-relayer NODE-01 \
  --expected-counterparty NODE-02
```

Exit codes:

- `0`: signature + expected fields valid
- `1`: signature invalid
- `2`: input/read/decode error
- `3`: semantic expectation mismatch

## Known BCF/SISL Gaps

1. The repository now has a real `bcf-sisl` transport integration point, but no
   in-repo BCF bridge implementation yet.
2. `scripts/satlyt_bcf_bridge.sh` is a strict pass-through wrapper to an
   external bridge command; it intentionally fails if not configured.
3. Stage C therefore requires installation/integration of the real bridge
   executable on BBB-01 before claiming end-to-end BCF transport success.
