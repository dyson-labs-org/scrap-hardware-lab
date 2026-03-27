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

## Stage Readiness Audit (2026-03-27)

| Stage | Status | Summary |
|---|---|---|
| Stage A (host/local or Ethernet-backed) | Ready | `satlyt-node` + `satlyt-controller` run end-to-end and generate verifiable `.cbor` receipts. |
| Stage B (BBB-backed runtime path) | Ready to deploy | Build/deploy/service scripts and configs are in place for BBB-01/BBB-02. Requires lab hardware reachability. |
| Stage C (BCF-backed SISL path) | MVP implemented | `satlyt-bcf-bridge` now provides a real SISL handshake + encrypted framed bridge over the BCF serial link, with a node-02 server daemon and strict ACK-gated receipt behavior. |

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
- `stage_c/bcf-node-01.json`
- `stage_c/bcf-node-02.json`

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

Optional override in `demo/config/satlyt/lab.env` if you need non-default
bridge flags on node-01:

```bash
SATLYT_BCF_BRIDGE_CMD=/usr/local/bin/satlyt-bcf-bridge
SATLYT_BCF_BRIDGE_EXTRA_ARGS="--mode client --config /etc/scrap/satlyt/bcf-node-01.json"
```

By default, Stage C uses stable BCF serial paths in:

- `demo/config/satlyt/stage_c/bcf-node-01.json`
- `demo/config/satlyt/stage_c/bcf-node-02.json`

Start Stage C services:

```bash
./scripts/satlyt_start_services.sh --stage stage_c
```

This starts:

- `satlyt-node@node-01` (relay)
- `satlyt-node@node-02` (counterparty UDP endpoint)
- `satlyt-bcf-bridge@node-02` (BCF/SISL server daemon)

Run controller:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_c/controller.json \
  --payload "Payload X"
```

Negative case (wire tamper):

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_c/controller.json \
  --payload "Payload X" \
  --tamper-wire-payload
```

Collect artifacts:

```bash
./scripts/satlyt_collect_artifacts.sh --stage stage_c
```

Stage C success criteria:

- success receipt only emitted after BCF/SISL ACK path succeeds
- transport/auth/replay/frame failures return non-zero and no false success receipt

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

1. This MVP implements secure handshake, encrypted framing, CRC, and replay window
   for the bridge leg only; it does not implement full RF PHY ambitions from
   `spec/SISL.md` (DSSS/FHSS modulation, RS/conv FEC pipeline, full ARQ stack).
2. Hail/ACK and secure frame semantics align with SISL concepts, but they run over
   the existing BCF serial transport in the lab rather than a custom SDR pipeline.
3. Multi-frame transfer/windowed retransmission and long-lived session reuse are
   intentionally deferred; the current flow is one request/one response per session.
