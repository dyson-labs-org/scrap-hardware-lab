# Satlyt Hardware Deploy Runbook

This runbook is the operator sequence for the Satlyt relay-path lab flow.

## 1) Build

Host tools:

```bash
./scripts/satlyt_build.sh --host-only
```

PowerShell:

```powershell
.\scripts\satlyt_build.ps1 -HostOnly
```

BBB node binary:

```bash
./scripts/satlyt_build.sh --bbb-only --target armv7-unknown-linux-gnueabihf
```

## 2) Deploy Stage B or C

Stage B:

```bash
./scripts/satlyt_deploy.sh --stage stage_b --target armv7-unknown-linux-gnueabihf
```

Stage C:

```bash
./scripts/satlyt_deploy.sh --stage stage_c --target armv7-unknown-linux-gnueabihf
```

## 3) Start Services

Stage B:

```bash
./scripts/satlyt_start_services.sh --stage stage_b
```

Stage C:

```bash
./scripts/satlyt_start_services.sh --stage stage_c
```

## 4) Execute Relay Test

Positive:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_b/controller.json \
  --payload "Payload X"
```

Negative:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_b/controller.json \
  --payload "Payload X" \
  --tamper-wire-payload
```

## 5) Validate Receipt

```bash
./target/release/verify_relay_receipt \
  demo/runtime/satlyt/stage_b/controller/receipts/<session>-<request>.cbor \
  --expected-relayer NODE-01 \
  --expected-counterparty NODE-02
```

## 6) Collect Logs and Artifacts

```bash
./scripts/satlyt_collect_artifacts.sh --stage stage_b
```

Artifacts are saved under:

- `demo/runtime/satlyt/<stage>/collected/<timestamp>/node-01/`
- `demo/runtime/satlyt/<stage>/collected/<timestamp>/node-02/`

## Expected Log Shape

Structured log keys:

- `request_id`
- `session_id`
- `src_node_id`
- `dst_node_id`
- `transport_mode`
- `relay_status`
- `ack_status`
- `receipt_path`
- `receipt_digest_hex`

## Quick Triage

- `relay_status=request_invalid`: controller request/auth mismatch on node-01
- `relay_status=transport_failed`: node-01 to node-02 leg failure (UDP/SISL)
- `ack_status=invalid|rejected`: counterparty responded but ACK unusable
- `relay_status=receipt_failed`: ACK passed, receipt creation/persistence failed
- controller timeout waiting for node-01: controller to node-01 path issue
