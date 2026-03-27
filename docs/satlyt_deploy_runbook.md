# Satlyt Hardware Deploy Runbook

This runbook is the operator sequence for Satlyt relay-path staging with focus on
Stage C (BCF/SISL MVP).

## 1) Build

Host tools:

```bash
./scripts/satlyt_build.sh --host-only
```

PowerShell:

```powershell
.\scripts\satlyt_build.ps1 -HostOnly
```

BBB target binaries (`satlyt-node` + `satlyt-bcf-bridge`):

```bash
./scripts/satlyt_build.sh --bbb-only --target armv7-unknown-linux-gnueabihf
```

## 2) Deploy

Stage B:

```bash
./scripts/satlyt_deploy.sh --stage stage_b --target armv7-unknown-linux-gnueabihf
```

Stage C:

```bash
./scripts/satlyt_deploy.sh --stage stage_c --target armv7-unknown-linux-gnueabihf
```

Stage C deploy installs:

- `/usr/local/bin/satlyt-node` on BBB-01 + BBB-02
- `/usr/local/bin/satlyt-bcf-bridge` on BBB-01 + BBB-02
- `/usr/local/bin/satlyt_bcf_bridge.sh` on BBB-01
- `/etc/systemd/system/satlyt-bcf-bridge@.service` on BBB-02
- `/etc/scrap/satlyt/bcf-node-01.json` on BBB-01
- `/etc/scrap/satlyt/bcf-node-02.json` on BBB-02

## 3) Start Services

Stage B:

```bash
./scripts/satlyt_start_services.sh --stage stage_b
```

Stage C:

```bash
./scripts/satlyt_start_services.sh --stage stage_c
```

Stage C start actions:

- configures `/etc/default/satlyt-node` on BBB-01 with bridge command/args
- restarts `satlyt-node@node-01`
- restarts `satlyt-node@node-02`
- enables/restarts `satlyt-bcf-bridge@node-02`

## 4) Stage C Preflight Checks

On BBB-01:

```bash
ls -l /dev/serial/by-id/
sudo systemctl --no-pager --full status satlyt-node@node-01 | head -n 30
cat /etc/default/satlyt-node
cat /etc/scrap/satlyt/bcf-node-01.json
```

On BBB-02:

```bash
ls -l /dev/serial/by-id/
sudo systemctl --no-pager --full status satlyt-node@node-02 | head -n 30
sudo systemctl --no-pager --full status satlyt-bcf-bridge@node-02 | head -n 30
cat /etc/scrap/satlyt/bcf-node-02.json
```

## 5) Execute Relay Test

Stage C positive:

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_c/controller.json \
  --payload "Payload X"
```

Stage C negative (tampered wire payload):

```bash
./target/release/satlyt-controller \
  --config demo/config/satlyt/stage_c/controller.json \
  --payload "Payload X" \
  --tamper-wire-payload
```

Expected outcomes:

- positive: exit `0`, receipt emitted and verifiable
- negative: non-zero exit, no false success receipt

## 6) Validate Receipt

```bash
./target/release/verify_relay_receipt \
  demo/runtime/satlyt/stage_c/controller/receipts/<session>-<request>.cbor \
  --expected-relayer NODE-01 \
  --expected-counterparty NODE-02
```

## 7) Collect Logs and Artifacts

```bash
./scripts/satlyt_collect_artifacts.sh --stage stage_c
```

Artifacts are saved under:

- `demo/runtime/satlyt/stage_c/collected/<timestamp>/node-01/`
- `demo/runtime/satlyt/stage_c/collected/<timestamp>/node-02/`

Stage C collection also includes:

- `node-02/bcf_bridge_journal.log` (`satlyt-bcf-bridge@node-02`)

## 8) Quick Triage

- `relay_status=request_invalid`: controller request/auth mismatch on node-01
- `relay_status=transport_failed`: node-01 to node-02 BCF/SISL leg failure
- `ack_status=invalid|rejected`: counterparty responded but ACK unusable
- `relay_status=receipt_failed`: ACK passed, receipt creation/persistence failed
- controller timeout waiting for node-01: controller to node-01 path issue
- `session_failed` in `bcf_bridge_journal.log`: SISL handshake/frame/crypto/replay failure
