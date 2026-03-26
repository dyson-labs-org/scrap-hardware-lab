use crate::{hex_decode, hex_encode};
use scrap_core_lite::relay::sha256;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::fs;
use std::io::Write;
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub const SATLYT_WIRE_VERSION: u8 = 1;
pub const DEFAULT_ACK_TIMEOUT_MS: u64 = 4_000;

#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum SatlytNodeRole {
    Relay,
    Counterparty,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatlytTransportConfig {
    pub mode: String,
    pub udp_bind_addr: Option<String>,
    pub udp_peer_addr: Option<String>,
    pub bridge_command: Option<String>,
    #[serde(default)]
    pub bridge_args: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatlytNodeConfig {
    pub node_id: String,
    pub role: SatlytNodeRole,
    pub listen_addr: String,
    pub controller_node_id: Option<String>,
    pub counterparty_node_id: Option<String>,
    pub relay_source_node_id: Option<String>,
    pub private_key_hex: String,
    pub authorized_requester_pubkey_hex: Option<String>,
    pub receipts_dir: Option<String>,
    pub artifacts_dir: Option<String>,
    pub ack_timeout_ms: Option<u64>,
    pub transport: SatlytTransportConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SatlytControllerConfig {
    pub controller_node_id: String,
    pub controller_bind_addr: String,
    pub node01_id: String,
    pub node02_id: String,
    pub node01_addr: String,
    pub controller_private_key_hex: String,
    pub request_timeout_ms: Option<u64>,
    pub receipt_dir: String,
    pub transport_mode: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerRelayCommandWire {
    pub version: u8,
    pub session_id: String,
    pub request_id: String,
    pub src_node_id: String,
    pub dst_node_id: String,
    pub transport_mode: String,
    pub payload_hex: String,
    pub payload_digest_hex: String,
    pub relay_request_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayTransportRequestWire {
    pub version: u8,
    pub session_id: String,
    pub request_id: String,
    pub src_node_id: String,
    pub dst_node_id: String,
    pub transport_mode: String,
    pub payload_hex: String,
    pub payload_digest_hex: String,
    pub relay_request_cbor_hex: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayTransportAckWire {
    pub version: u8,
    pub session_id: String,
    pub request_id: String,
    pub src_node_id: String,
    pub dst_node_id: String,
    pub transport_mode: String,
    pub ack_status: String,
    pub relay_ack_cbor_hex: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControllerRelayResultWire {
    pub version: u8,
    pub session_id: String,
    pub request_id: String,
    pub src_node_id: String,
    pub dst_node_id: String,
    pub transport_mode: String,
    pub relay_status: String,
    pub ack_status: String,
    pub relay_ack_cbor_hex: Option<String>,
    pub receipt_cbor_hex: Option<String>,
    pub receipt_path: Option<String>,
    pub receipt_digest_hex: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone)]
pub struct ReceiptArtifact {
    pub receipt_path: String,
    pub metadata_path: String,
    pub receipt_digest_hex: String,
}

pub fn load_satlyt_node_config(path: &str) -> Result<SatlytNodeConfig, String> {
    let raw = fs::read_to_string(path).map_err(|err| format!("node config read failed: {err}"))?;
    serde_json::from_str(&raw).map_err(|err| format!("node config parse failed: {err}"))
}

pub fn load_satlyt_controller_config(path: &str) -> Result<SatlytControllerConfig, String> {
    let raw =
        fs::read_to_string(path).map_err(|err| format!("controller config read failed: {err}"))?;
    serde_json::from_str(&raw).map_err(|err| format!("controller config parse failed: {err}"))
}

pub fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub fn now_millis() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis()
}

pub fn log_event(component: &str, event: &str, payload: serde_json::Value) {
    println!(
        "{}",
        json!({
            "ts": now_secs(),
            "component": component,
            "event": event,
            "details": payload
        })
    );
}

pub fn decode_hex_field(field_name: &str, value: &str) -> Result<Vec<u8>, String> {
    hex_decode(value).ok_or_else(|| format!("invalid hex for {field_name}"))
}

pub fn decode_fixed_hex(
    field_name: &str,
    value: &str,
    expected_len: usize,
) -> Result<Vec<u8>, String> {
    let bytes = decode_hex_field(field_name, value)?;
    if bytes.len() != expected_len {
        return Err(format!(
            "invalid length for {field_name}: expected {expected_len}, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

pub fn ensure_parent_dir(path: &Path) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent)
                .map_err(|err| format!("failed to create {:?}: {err}", parent))?;
        }
    }
    Ok(())
}

pub fn write_bytes(path: &Path, data: &[u8]) -> Result<(), String> {
    ensure_parent_dir(path)?;
    fs::write(path, data).map_err(|err| format!("failed to write {:?}: {err}", path))
}

pub fn save_receipt_artifacts(
    receipts_dir: &str,
    file_stem: &str,
    receipt_cbor: &[u8],
    metadata: &serde_json::Value,
) -> Result<ReceiptArtifact, String> {
    fs::create_dir_all(receipts_dir)
        .map_err(|err| format!("failed to create receipts dir: {err}"))?;
    let receipt_path = Path::new(receipts_dir).join(format!("{file_stem}.cbor"));
    let metadata_path = Path::new(receipts_dir).join(format!("{file_stem}.json"));

    write_bytes(&receipt_path, receipt_cbor)?;
    write_bytes(
        &metadata_path,
        serde_json::to_string_pretty(metadata)
            .map_err(|err| format!("failed to encode metadata: {err}"))?
            .as_bytes(),
    )?;

    let digest = sha256(receipt_cbor);
    Ok(ReceiptArtifact {
        receipt_path: receipt_path.to_string_lossy().to_string(),
        metadata_path: metadata_path.to_string_lossy().to_string(),
        receipt_digest_hex: hex_encode(&digest),
    })
}

pub fn transport_timeout_ms(timeout_ms: Option<u64>) -> u64 {
    timeout_ms.unwrap_or(DEFAULT_ACK_TIMEOUT_MS)
}

pub fn udp_round_trip(
    transport: &SatlytTransportConfig,
    request_payload: &[u8],
    timeout_ms: u64,
) -> Result<Vec<u8>, String> {
    let bind_addr = transport.udp_bind_addr.as_deref().unwrap_or("0.0.0.0:0");
    let peer_addr = transport
        .udp_peer_addr
        .as_deref()
        .ok_or_else(|| "udp transport missing udp_peer_addr".to_string())?;

    let socket = UdpSocket::bind(bind_addr)
        .map_err(|err| format!("udp bind failed ({bind_addr}): {err}"))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(timeout_ms)))
        .map_err(|err| format!("udp timeout setup failed: {err}"))?;
    socket
        .send_to(request_payload, peer_addr)
        .map_err(|err| format!("udp send failed ({peer_addr}): {err}"))?;

    let mut recv_buf = [0u8; 16384];
    let (len, _) = socket
        .recv_from(&mut recv_buf)
        .map_err(|err| format!("udp ack receive failed: {err}"))?;
    Ok(recv_buf[..len].to_vec())
}

pub fn bridge_round_trip(
    transport: &SatlytTransportConfig,
    relay_request: &RelayTransportRequestWire,
    timeout_ms: u64,
) -> Result<RelayTransportAckWire, String> {
    let command = transport
        .bridge_command
        .as_deref()
        .ok_or_else(|| "bcf-sisl transport missing bridge_command".to_string())?;

    let mut child = Command::new(command)
        .args(&transport.bridge_args)
        .env("SATLYT_ACK_TIMEOUT_MS", timeout_ms.to_string())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("failed to launch bridge command '{command}': {err}"))?;

    {
        let input = serde_json::to_vec(relay_request)
            .map_err(|err| format!("failed to encode bridge request: {err}"))?;
        let stdin = child
            .stdin
            .as_mut()
            .ok_or_else(|| "bridge stdin unavailable".to_string())?;
        stdin
            .write_all(&input)
            .map_err(|err| format!("failed to write to bridge stdin: {err}"))?;
    }

    let output = child
        .wait_with_output()
        .map_err(|err| format!("bridge execution failed: {err}"))?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "bridge exited with status {:?}: {}",
            output.status.code(),
            stderr.trim()
        ));
    }

    serde_json::from_slice(&output.stdout).map_err(|err| {
        format!(
            "bridge returned invalid ack JSON: {err}; stdout={}",
            String::from_utf8_lossy(&output.stdout)
        )
    })
}
