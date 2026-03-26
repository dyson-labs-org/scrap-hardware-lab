# SCRAP node systemd (Jetson + BBB)

This service runs the Rust node binary using a config file:
`/usr/local/bin/scrap-node --config /etc/scrap/node.json`

For demo stability, the unit runs as `root`. This avoids permission issues when
writing the replay cache in the lab environment.

## Install

```bash
sudo install -m 0755 scrap-node /usr/local/bin/scrap-node
sudo install -m 0644 deploy/systemd/scrap-node.service /etc/systemd/system/scrap-node.service
sudo install -d /etc/scrap
sudo install -m 0644 /path/to/node.json /etc/scrap/node.json

sudo systemctl daemon-reload
sudo systemctl enable --now scrap-node
sudo systemctl status scrap-node --no-pager
```

## Example config

`/etc/scrap/node.json`:
```json
{
  "node_id": "JETSON-A",
  "bind": "0.0.0.0",
  "port": 7227,
  "routes_path": "/opt/scrap-hardware-lab/inventory/routes.json",
  "replay_cache_path": "/opt/scrap-hardware-lab/demo/runtime/replay_cache.json",
  "revoked_path": "/opt/scrap-hardware-lab/demo/config/revoked.json",
  "commander_pubkey": "DEV-COMMANDER",
  "allow_mock_signatures": true
}
```

## Satlyt relay-path service

For Satlyt hardware staging, deploy the dedicated `satlyt-node` binary and the
templated unit:

- `/usr/local/bin/satlyt-node`
- `/etc/systemd/system/satlyt-node@.service`
- `/etc/scrap/satlyt/node-01.json`
- `/etc/scrap/satlyt/node-02.json`

Start each role instance:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now satlyt-node@node-01
sudo systemctl enable --now satlyt-node@node-02
```

Optional Stage C bridge environment can be placed in
`/etc/default/satlyt-node`, for example:

```bash
SATLYT_BCF_BRIDGE_CMD=/usr/local/bin/your-real-sisl-bridge
SATLYT_BCF_BRIDGE_EXTRA_ARGS="--device /dev/ttyACM0"
```
