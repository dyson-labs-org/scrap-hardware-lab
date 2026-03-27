use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::{Aes256Gcm, Nonce, Tag};
use clap::{Parser, ValueEnum};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use scrap_linux_udp::hex_encode;
use scrap_linux_udp::satlyt::{log_event, RelayTransportAckWire, RelayTransportRequestWire};
use secp256k1::ecdh::SharedSecret;
use secp256k1::{PublicKey, Secp256k1, SecretKey};
use serde::{Deserialize, Serialize};
use serde_json::json;
use serialport::SerialPort;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{ErrorKind, Read};
use std::net::UdpSocket;
use std::time::{Duration, Instant};

const SISL_VERSION: u8 = 0x02;
const SISL_STATUS_READY: u8 = 0x01;

const FRAME_TYPE_DATA: u8 = 0x00;
const FRAME_FLAGS_NONE: u8 = 0x00;
const FRAME_DIRECTION_CALLER_TO_RESPONDER: u8 = 0x00;
const FRAME_DIRECTION_RESPONDER_TO_CALLER: u8 = 0x01;

const DEFAULT_SERIAL_BAUD: u32 = 115_200;
const DEFAULT_SERIAL_READ_TIMEOUT_MS: u64 = 200;
const DEFAULT_REQUEST_TIMEOUT_MS: u64 = 10_000;
const DEFAULT_SERVER_SESSION_TIMEOUT_MS: u64 = 12_000;
const MAX_WIRE_LINE_LEN: usize = 128 * 1024;

#[derive(Debug, Clone, ValueEnum)]
#[value(rename_all = "kebab-case")]
enum BridgeMode {
    Client,
    Server,
}

#[derive(Parser, Debug)]
#[command(
    name = "satlyt-bcf-bridge",
    about = "Stage C SISL-over-BCF transport bridge"
)]
struct Args {
    #[arg(long, value_enum)]
    mode: BridgeMode,

    #[arg(long)]
    config: String,

    #[arg(long)]
    peer: Option<String>,

    #[arg(long)]
    timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, Deserialize)]
struct BridgeConfig {
    node_id: String,
    serial_device: String,
    serial_baud: Option<u32>,
    local_private_key_hex: String,
    local_norad_id: u32,
    peer_norad_id: u32,
    peer_static_pubkey_hex: String,
    udp_forward_addr: Option<String>,
    udp_bind_addr: Option<String>,
    request_timeout_ms: Option<u64>,
    serial_read_timeout_ms: Option<u64>,
    server_session_timeout_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct ParsedBridgeConfig {
    node_id: String,
    serial_device: String,
    serial_baud: u32,
    serial_read_timeout_ms: u64,
    local_norad_id: u32,
    peer_norad_id: u32,
    local_private_key: SecretKey,
    peer_static_pubkey: PublicKey,
    udp_forward_addr: Option<String>,
    udp_bind_addr: String,
    request_timeout_ms: u64,
    server_session_timeout_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum WireMessage {
    Hail {
        version: u8,
        target_norad: u32,
        caller_eph_pubkey_hex: String,
        iv_hex: String,
        ciphertext_hex: String,
        tag_hex: String,
    },
    HailAck {
        version: u8,
        caller_norad: u32,
        responder_eph_pubkey_hex: String,
        iv_hex: String,
        ciphertext_hex: String,
        tag_hex: String,
    },
    SecureFrame {
        version: u8,
        frame_type: u8,
        flags: u8,
        payload_len: u16,
        sequence: u32,
        ciphertext_hex: String,
        tag_hex: String,
        crc32c: u32,
    },
}

#[derive(Debug, Clone)]
struct HailBody {
    source_norad: u32,
    center_freq: u16,
    bandwidth: u8,
    mode: u8,
    chip_rate: u8,
    nonce: [u8; 8],
    flags: u8,
}

impl HailBody {
    fn encode(&self) -> [u8; 17] {
        let mut out = [0u8; 17];
        encode_u24(self.source_norad, &mut out[0..3]);
        out[3..5].copy_from_slice(&self.center_freq.to_be_bytes());
        out[5] = self.bandwidth;
        out[6] = self.mode;
        out[7] = self.chip_rate;
        out[8..16].copy_from_slice(&self.nonce);
        out[16] = self.flags;
        out
    }

    fn decode(data: &[u8]) -> Result<Self, String> {
        if data.len() != 17 {
            return Err(format!(
                "invalid hail body length: expected 17, got {}",
                data.len()
            ));
        }
        let mut nonce = [0u8; 8];
        nonce.copy_from_slice(&data[8..16]);
        Ok(Self {
            source_norad: decode_u24(&data[0..3])?,
            center_freq: u16::from_be_bytes([data[3], data[4]]),
            bandwidth: data[5],
            mode: data[6],
            chip_rate: data[7],
            nonce,
            flags: data[16],
        })
    }
}

#[derive(Debug, Clone)]
struct HailAckBody {
    responder_norad: u32,
    status: u8,
    nonce_echo: [u8; 8],
}

impl HailAckBody {
    fn encode(&self) -> [u8; 12] {
        let mut out = [0u8; 12];
        encode_u24(self.responder_norad, &mut out[0..3]);
        out[3] = self.status;
        out[4..12].copy_from_slice(&self.nonce_echo);
        out
    }

    fn decode(data: &[u8]) -> Result<Self, String> {
        if data.len() != 12 {
            return Err(format!(
                "invalid hail ack body length: expected 12, got {}",
                data.len()
            ));
        }
        let mut nonce_echo = [0u8; 8];
        nonce_echo.copy_from_slice(&data[4..12]);
        Ok(Self {
            responder_norad: decode_u24(&data[0..3])?,
            status: data[3],
            nonce_echo,
        })
    }
}

#[derive(Debug, Clone, Copy)]
struct SessionKeys {
    ack_key: [u8; 32],
    caller_to_responder: [u8; 32],
    responder_to_caller: [u8; 32],
    session_id: [u8; 7],
}

#[derive(Debug, Clone, Copy)]
struct ActiveSession {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    session_id: [u8; 7],
}

#[derive(Debug, Clone, Copy)]
struct ReplayWindow {
    highest: Option<u32>,
    bits: u64,
}

impl ReplayWindow {
    fn new() -> Self {
        Self {
            highest: None,
            bits: 0,
        }
    }

    fn accept(&mut self, sequence: u32) -> bool {
        match self.highest {
            None => {
                self.highest = Some(sequence);
                self.bits = 1;
                true
            }
            Some(highest) if sequence > highest => {
                let shift = (sequence - highest) as usize;
                self.bits = if shift >= 64 {
                    1
                } else {
                    (self.bits << shift) | 1
                };
                self.highest = Some(sequence);
                true
            }
            Some(highest) => {
                let delta = (highest - sequence) as usize;
                if delta >= 64 {
                    return false;
                }
                let mask = 1u64 << delta;
                if self.bits & mask != 0 {
                    return false;
                }
                self.bits |= mask;
                true
            }
        }
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("satlyt-bcf-bridge failed: {err}");
        std::process::exit(1);
    }
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    let config = load_config(&args.config)?;
    match args.mode {
        BridgeMode::Client => run_client_mode(&config, &args),
        BridgeMode::Server => run_server_mode(&config, &args),
    }
}

fn load_config(path: &str) -> Result<ParsedBridgeConfig, String> {
    let raw =
        fs::read_to_string(path).map_err(|err| format!("config read failed ({path}): {err}"))?;
    let cfg: BridgeConfig =
        serde_json::from_str(&raw).map_err(|err| format!("config parse failed ({path}): {err}"))?;

    let local_private_key_bytes =
        decode_hex_exact("local_private_key_hex", &cfg.local_private_key_hex, 32)?;
    let local_private_key = SecretKey::from_slice(&local_private_key_bytes)
        .map_err(|_| "invalid local_private_key_hex".to_string())?;

    let peer_static_pubkey_bytes =
        decode_hex_exact("peer_static_pubkey_hex", &cfg.peer_static_pubkey_hex, 33)?;
    let peer_static_pubkey = PublicKey::from_slice(&peer_static_pubkey_bytes)
        .map_err(|_| "invalid peer_static_pubkey_hex".to_string())?;

    Ok(ParsedBridgeConfig {
        node_id: cfg.node_id,
        serial_device: cfg.serial_device,
        serial_baud: cfg.serial_baud.unwrap_or(DEFAULT_SERIAL_BAUD),
        serial_read_timeout_ms: cfg
            .serial_read_timeout_ms
            .unwrap_or(DEFAULT_SERIAL_READ_TIMEOUT_MS),
        local_norad_id: cfg.local_norad_id,
        peer_norad_id: cfg.peer_norad_id,
        local_private_key,
        peer_static_pubkey,
        udp_forward_addr: cfg.udp_forward_addr,
        udp_bind_addr: cfg.udp_bind_addr.unwrap_or_else(|| "0.0.0.0:0".to_string()),
        request_timeout_ms: cfg.request_timeout_ms.unwrap_or(DEFAULT_REQUEST_TIMEOUT_MS),
        server_session_timeout_ms: cfg
            .server_session_timeout_ms
            .unwrap_or(DEFAULT_SERVER_SESSION_TIMEOUT_MS),
    })
}

fn run_client_mode(config: &ParsedBridgeConfig, args: &Args) -> Result<(), String> {
    let timeout_ms = args.timeout_ms.unwrap_or(config.request_timeout_ms);
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    let mut stdin_payload = String::new();
    std::io::stdin()
        .read_to_string(&mut stdin_payload)
        .map_err(|err| format!("failed to read request from stdin: {err}"))?;
    if stdin_payload.trim().is_empty() {
        return Err("stdin request payload is empty".to_string());
    }

    let relay_request: RelayTransportRequestWire =
        serde_json::from_str(&stdin_payload).map_err(|err| {
            format!("bridge stdin is not valid RelayTransportRequestWire JSON: {err}")
        })?;

    let mut serial = open_serial(config)?;
    let session = client_handshake(&mut *serial, config, deadline)?;

    let request_bytes = serde_json::to_vec(&relay_request)
        .map_err(|err| format!("failed to encode transport request JSON: {err}"))?;
    let secure_request = encrypt_secure_frame(
        &session.tx_key,
        FRAME_DIRECTION_CALLER_TO_RESPONDER,
        &session.session_id,
        FRAME_TYPE_DATA,
        FRAME_FLAGS_NONE,
        0,
        &request_bytes,
    )?;
    send_wire_message(&mut *serial, &secure_request)?;

    let mut replay = ReplayWindow::new();
    let inbound = recv_matching_message(&mut *serial, Some(deadline), |msg| {
        matches!(msg, WireMessage::SecureFrame { .. })
    })?;
    let response_bytes = decrypt_secure_frame(
        &session.rx_key,
        FRAME_DIRECTION_RESPONDER_TO_CALLER,
        &session.session_id,
        &inbound,
        &mut replay,
    )?;
    let relay_ack: RelayTransportAckWire = serde_json::from_slice(&response_bytes)
        .map_err(|err| format!("server returned invalid RelayTransportAckWire JSON: {err}"))?;

    println!(
        "{}",
        serde_json::to_string(&relay_ack)
            .map_err(|err| format!("failed to encode ack JSON output: {err}"))?
    );
    Ok(())
}

fn run_server_mode(config: &ParsedBridgeConfig, args: &Args) -> Result<(), String> {
    let per_session_timeout_ms = args.timeout_ms.unwrap_or(config.server_session_timeout_ms);
    let mut serial = open_serial(config)?;

    log_event(
        "satlyt-bcf-bridge",
        "server_started",
        json!({
            "node_id": config.node_id,
            "serial_device": config.serial_device,
            "serial_baud": config.serial_baud,
            "local_norad_id": config.local_norad_id,
            "peer_norad_id": config.peer_norad_id,
            "udp_forward_addr": config.udp_forward_addr,
        }),
    );

    loop {
        let hail = recv_matching_message(&mut *serial, None, |msg| {
            matches!(msg, WireMessage::Hail { .. })
        })?;

        let session = match server_handle_hail(&mut *serial, config, &hail) {
            Ok(session) => session,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "hail_rejected",
                    json!({
                        "node_id": config.node_id,
                        "error": err,
                    }),
                );
                continue;
            }
        };

        let session_deadline = Instant::now() + Duration::from_millis(per_session_timeout_ms);
        let mut replay = ReplayWindow::new();
        let request_wire =
            match recv_matching_message(&mut *serial, Some(session_deadline), |msg| {
                matches!(msg, WireMessage::SecureFrame { .. })
            }) {
                Ok(msg) => msg,
                Err(err) => {
                    log_event(
                        "satlyt-bcf-bridge",
                        "session_failed",
                        json!({
                            "node_id": config.node_id,
                            "error": format!("missing secure request frame: {err}"),
                        }),
                    );
                    continue;
                }
            };

        let request_plain = match decrypt_secure_frame(
            &session.rx_key,
            FRAME_DIRECTION_CALLER_TO_RESPONDER,
            &session.session_id,
            &request_wire,
            &mut replay,
        ) {
            Ok(data) => data,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("secure request decrypt failed: {err}"),
                    }),
                );
                continue;
            }
        };

        let relay_request: RelayTransportRequestWire = match serde_json::from_slice(&request_plain)
        {
            Ok(req) => req,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("request JSON parse failed: {err}"),
                    }),
                );
                continue;
            }
        };

        let forward_bytes = match serde_json::to_vec(&relay_request) {
            Ok(bytes) => bytes,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("request JSON serialization failed: {err}"),
                    }),
                );
                continue;
            }
        };

        let udp_response = match forward_to_local_counterparty(config, &forward_bytes) {
            Ok(bytes) => bytes,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("udp forward failed: {err}"),
                    }),
                );
                continue;
            }
        };

        let relay_ack: RelayTransportAckWire = match serde_json::from_slice(&udp_response) {
            Ok(ack) => ack,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("udp response parse failed: {err}"),
                    }),
                );
                continue;
            }
        };
        let relay_ack_bytes = match serde_json::to_vec(&relay_ack) {
            Ok(bytes) => bytes,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("ack JSON encode failed: {err}"),
                    }),
                );
                continue;
            }
        };

        let response_wire = match encrypt_secure_frame(
            &session.tx_key,
            FRAME_DIRECTION_RESPONDER_TO_CALLER,
            &session.session_id,
            FRAME_TYPE_DATA,
            FRAME_FLAGS_NONE,
            0,
            &relay_ack_bytes,
        ) {
            Ok(msg) => msg,
            Err(err) => {
                log_event(
                    "satlyt-bcf-bridge",
                    "session_failed",
                    json!({
                        "node_id": config.node_id,
                        "error": format!("ack frame encryption failed: {err}"),
                    }),
                );
                continue;
            }
        };

        if let Err(err) = send_wire_message(&mut *serial, &response_wire) {
            log_event(
                "satlyt-bcf-bridge",
                "session_failed",
                json!({
                    "node_id": config.node_id,
                    "error": format!("sending response frame failed: {err}"),
                }),
            );
            continue;
        }

        log_event(
            "satlyt-bcf-bridge",
            "session_complete",
            json!({
                "node_id": config.node_id,
                "request_id": relay_ack.request_id,
                "session_id": relay_ack.session_id,
                "ack_status": relay_ack.ack_status,
            }),
        );
    }
}

fn client_handshake(
    serial: &mut dyn SerialPort,
    config: &ParsedBridgeConfig,
    deadline: Instant,
) -> Result<ActiveSession, String> {
    let secp = Secp256k1::new();
    let caller_eph_secret = random_secret_key();
    let caller_eph_pub = PublicKey::from_secret_key(&secp, &caller_eph_secret);

    let dh1 = ecdh(&caller_eph_secret, &config.peer_static_pubkey);
    let hail_key = derive_hail_key(&dh1, config.peer_norad_id)?;

    let mut hail_nonce = [0u8; 8];
    OsRng.fill_bytes(&mut hail_nonce);
    let hail_body = HailBody {
        source_norad: config.local_norad_id,
        center_freq: 0,
        bandwidth: 0x01,
        mode: 0x01,
        chip_rate: 0x32,
        nonce: hail_nonce,
        flags: 0x01,
    };

    let mut hail_iv = [0u8; 12];
    OsRng.fill_bytes(&mut hail_iv);
    let (hail_ciphertext, hail_tag) =
        aes_gcm_encrypt(&hail_key, &hail_iv, &[], &hail_body.encode())?;
    let hail_msg = WireMessage::Hail {
        version: SISL_VERSION,
        target_norad: config.peer_norad_id,
        caller_eph_pubkey_hex: hex_encode(&caller_eph_pub.serialize()),
        iv_hex: hex_encode(&hail_iv),
        ciphertext_hex: hex_encode(&hail_ciphertext),
        tag_hex: hex_encode(&hail_tag),
    };
    send_wire_message(serial, &hail_msg)?;

    let ack_msg = recv_matching_message(serial, Some(deadline), |msg| {
        matches!(msg, WireMessage::HailAck { .. })
    })?;
    let (
        version,
        caller_norad,
        responder_eph_pubkey_hex,
        ack_iv_hex,
        ack_ciphertext_hex,
        ack_tag_hex,
    ) = match ack_msg {
        WireMessage::HailAck {
            version,
            caller_norad,
            responder_eph_pubkey_hex,
            iv_hex,
            ciphertext_hex,
            tag_hex,
        } => (
            version,
            caller_norad,
            responder_eph_pubkey_hex,
            iv_hex,
            ciphertext_hex,
            tag_hex,
        ),
        _ => return Err("unexpected wire message while waiting for HAIL_ACK".to_string()),
    };

    if version != SISL_VERSION {
        return Err(format!(
            "invalid hail ack version: expected {SISL_VERSION}, got {version}"
        ));
    }
    if caller_norad != config.local_norad_id {
        return Err(format!(
            "hail ack caller_norad mismatch: expected {}, got {}",
            config.local_norad_id, caller_norad
        ));
    }

    let responder_eph_pub_bytes =
        decode_hex_exact("responder_eph_pubkey_hex", &responder_eph_pubkey_hex, 33)?;
    let responder_eph_pub = PublicKey::from_slice(&responder_eph_pub_bytes)
        .map_err(|_| "invalid responder ephemeral pubkey".to_string())?;

    let dh2 = ecdh(&config.local_private_key, &responder_eph_pub);
    let dh3 = ecdh(&caller_eph_secret, &responder_eph_pub);
    let session_keys = derive_session_keys(
        &dh1,
        &dh2,
        &dh3,
        config.local_norad_id,
        config.peer_norad_id,
        &caller_eph_pub.serialize(),
        &responder_eph_pub.serialize(),
    )?;

    let ack_iv = decode_hex_exact("ack.iv_hex", &ack_iv_hex, 12)?;
    let ack_ciphertext = decode_hex_any("ack.ciphertext_hex", &ack_ciphertext_hex)?;
    let ack_tag = decode_hex_exact("ack.tag_hex", &ack_tag_hex, 16)?;
    let ack_plain = aes_gcm_decrypt(
        &session_keys.ack_key,
        &to_arr12(&ack_iv)?,
        &[],
        &ack_ciphertext,
        &to_arr16(&ack_tag)?,
    )?;
    let ack_body = HailAckBody::decode(&ack_plain)?;

    if ack_body.responder_norad != config.peer_norad_id {
        return Err(format!(
            "hail ack responder_norad mismatch: expected {}, got {}",
            config.peer_norad_id, ack_body.responder_norad
        ));
    }
    if ack_body.nonce_echo != hail_nonce {
        return Err("hail ack nonce echo mismatch".to_string());
    }
    if ack_body.status != SISL_STATUS_READY {
        return Err(format!(
            "responder returned non-ready hail status {}",
            ack_body.status
        ));
    }

    Ok(ActiveSession {
        tx_key: session_keys.caller_to_responder,
        rx_key: session_keys.responder_to_caller,
        session_id: session_keys.session_id,
    })
}

fn server_handle_hail(
    serial: &mut dyn SerialPort,
    config: &ParsedBridgeConfig,
    hail_msg: &WireMessage,
) -> Result<ActiveSession, String> {
    let (
        version,
        target_norad,
        caller_eph_pubkey_hex,
        hail_iv_hex,
        hail_ciphertext_hex,
        hail_tag_hex,
    ) = match hail_msg {
        WireMessage::Hail {
            version,
            target_norad,
            caller_eph_pubkey_hex,
            iv_hex,
            ciphertext_hex,
            tag_hex,
        } => (
            *version,
            *target_norad,
            caller_eph_pubkey_hex.clone(),
            iv_hex.clone(),
            ciphertext_hex.clone(),
            tag_hex.clone(),
        ),
        _ => return Err("expected hail wire message".to_string()),
    };

    if version != SISL_VERSION {
        return Err(format!(
            "invalid hail version: expected {SISL_VERSION}, got {version}"
        ));
    }
    if target_norad != config.local_norad_id {
        return Err(format!(
            "hail target_norad mismatch: expected {}, got {}",
            config.local_norad_id, target_norad
        ));
    }

    let caller_eph_pub_bytes =
        decode_hex_exact("caller_eph_pubkey_hex", &caller_eph_pubkey_hex, 33)?;
    let caller_eph_pub = PublicKey::from_slice(&caller_eph_pub_bytes)
        .map_err(|_| "invalid caller ephemeral pubkey".to_string())?;

    let dh1 = ecdh(&config.local_private_key, &caller_eph_pub);
    let hail_key = derive_hail_key(&dh1, config.local_norad_id)?;

    let hail_iv = decode_hex_exact("hail.iv_hex", &hail_iv_hex, 12)?;
    let hail_ciphertext = decode_hex_any("hail.ciphertext_hex", &hail_ciphertext_hex)?;
    let hail_tag = decode_hex_exact("hail.tag_hex", &hail_tag_hex, 16)?;
    let hail_plain = aes_gcm_decrypt(
        &hail_key,
        &to_arr12(&hail_iv)?,
        &[],
        &hail_ciphertext,
        &to_arr16(&hail_tag)?,
    )?;
    let hail_body = HailBody::decode(&hail_plain)?;

    if hail_body.source_norad != config.peer_norad_id {
        return Err("untrusted source_norad in hail".to_string());
    }

    let secp = Secp256k1::new();
    let responder_eph_secret = random_secret_key();
    let responder_eph_pub = PublicKey::from_secret_key(&secp, &responder_eph_secret);

    let dh2 = ecdh(&responder_eph_secret, &config.peer_static_pubkey);
    let dh3 = ecdh(&responder_eph_secret, &caller_eph_pub);
    let session_keys = derive_session_keys(
        &dh1,
        &dh2,
        &dh3,
        hail_body.source_norad,
        config.local_norad_id,
        &caller_eph_pub.serialize(),
        &responder_eph_pub.serialize(),
    )?;

    let ack_body = HailAckBody {
        responder_norad: config.local_norad_id,
        status: SISL_STATUS_READY,
        nonce_echo: hail_body.nonce,
    };
    let mut ack_iv = [0u8; 12];
    OsRng.fill_bytes(&mut ack_iv);
    let (ack_ciphertext, ack_tag) =
        aes_gcm_encrypt(&session_keys.ack_key, &ack_iv, &[], &ack_body.encode())?;
    let ack_msg = WireMessage::HailAck {
        version: SISL_VERSION,
        caller_norad: hail_body.source_norad,
        responder_eph_pubkey_hex: hex_encode(&responder_eph_pub.serialize()),
        iv_hex: hex_encode(&ack_iv),
        ciphertext_hex: hex_encode(&ack_ciphertext),
        tag_hex: hex_encode(&ack_tag),
    };
    send_wire_message(serial, &ack_msg)?;

    Ok(ActiveSession {
        tx_key: session_keys.responder_to_caller,
        rx_key: session_keys.caller_to_responder,
        session_id: session_keys.session_id,
    })
}

fn forward_to_local_counterparty(
    config: &ParsedBridgeConfig,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let target = config
        .udp_forward_addr
        .as_deref()
        .ok_or_else(|| "udp_forward_addr is required for server mode".to_string())?;
    let socket = UdpSocket::bind(&config.udp_bind_addr)
        .map_err(|err| format!("udp bind failed ({}): {err}", config.udp_bind_addr))?;
    socket
        .set_read_timeout(Some(Duration::from_millis(config.request_timeout_ms)))
        .map_err(|err| format!("udp timeout setup failed: {err}"))?;
    socket
        .send_to(payload, target)
        .map_err(|err| format!("udp send failed ({target}): {err}"))?;

    let mut recv_buf = [0u8; 16384];
    let (len, _) = socket
        .recv_from(&mut recv_buf)
        .map_err(|err| format!("udp receive failed: {err}"))?;
    Ok(recv_buf[..len].to_vec())
}

fn encrypt_secure_frame(
    key: &[u8; 32],
    direction: u8,
    session_id: &[u8; 7],
    frame_type: u8,
    flags: u8,
    sequence: u32,
    plaintext: &[u8],
) -> Result<WireMessage, String> {
    let frame_header = build_frame_header(SISL_VERSION, frame_type, flags, plaintext.len())?;
    let iv = construct_frame_iv(direction, sequence, session_id);
    let aad = frame_aad(&frame_header, sequence);
    let (ciphertext, tag) = aes_gcm_encrypt(key, &iv, &aad, plaintext)?;

    let mut crc_input = Vec::with_capacity(4 + 4 + 12 + ciphertext.len() + 16);
    crc_input.extend_from_slice(&frame_header);
    crc_input.extend_from_slice(&sequence.to_be_bytes());
    crc_input.extend_from_slice(&iv);
    crc_input.extend_from_slice(&ciphertext);
    crc_input.extend_from_slice(&tag);
    let crc = crc32c::crc32c(&crc_input);

    Ok(WireMessage::SecureFrame {
        version: SISL_VERSION,
        frame_type,
        flags,
        payload_len: plaintext.len() as u16,
        sequence,
        ciphertext_hex: hex_encode(&ciphertext),
        tag_hex: hex_encode(&tag),
        crc32c: crc,
    })
}

fn decrypt_secure_frame(
    key: &[u8; 32],
    direction: u8,
    session_id: &[u8; 7],
    wire: &WireMessage,
    replay: &mut ReplayWindow,
) -> Result<Vec<u8>, String> {
    let (version, frame_type, flags, payload_len, sequence, ciphertext_hex, tag_hex, expected_crc) =
        match wire {
            WireMessage::SecureFrame {
                version,
                frame_type,
                flags,
                payload_len,
                sequence,
                ciphertext_hex,
                tag_hex,
                crc32c,
            } => (
                *version,
                *frame_type,
                *flags,
                *payload_len,
                *sequence,
                ciphertext_hex.clone(),
                tag_hex.clone(),
                *crc32c,
            ),
            _ => return Err("expected secure frame wire message".to_string()),
        };

    if version != SISL_VERSION {
        return Err(format!(
            "secure frame version mismatch: expected {SISL_VERSION}, got {version}"
        ));
    }
    if frame_type != FRAME_TYPE_DATA {
        return Err(format!("unsupported secure frame type {}", frame_type));
    }
    if !replay.accept(sequence) {
        return Err(format!("replay window rejected sequence {}", sequence));
    }

    let ciphertext = decode_hex_any("secure_frame.ciphertext_hex", &ciphertext_hex)?;
    let tag = decode_hex_exact("secure_frame.tag_hex", &tag_hex, 16)?;
    if ciphertext.len() != payload_len as usize {
        return Err(format!(
            "secure frame payload_len mismatch: header={}, ciphertext={}",
            payload_len,
            ciphertext.len()
        ));
    }

    let frame_header = build_frame_header(version, frame_type, flags, payload_len as usize)?;
    let iv = construct_frame_iv(direction, sequence, session_id);

    let mut crc_input = Vec::with_capacity(4 + 4 + 12 + ciphertext.len() + 16);
    crc_input.extend_from_slice(&frame_header);
    crc_input.extend_from_slice(&sequence.to_be_bytes());
    crc_input.extend_from_slice(&iv);
    crc_input.extend_from_slice(&ciphertext);
    crc_input.extend_from_slice(&tag);
    let actual_crc = crc32c::crc32c(&crc_input);
    if actual_crc != expected_crc {
        return Err(format!(
            "secure frame crc32c mismatch: expected {expected_crc:#010x}, got {actual_crc:#010x}"
        ));
    }

    let aad = frame_aad(&frame_header, sequence);
    aes_gcm_decrypt(key, &iv, &aad, &ciphertext, &to_arr16(&tag)?)
}

fn derive_hail_key(dh1: &[u8; 32], responder_norad: u32) -> Result<[u8; 32], String> {
    let salt = sha256_label("SISL-v2-hail");
    let info = responder_norad.to_be_bytes();
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(Some(&salt), dh1)
        .expand(&info, &mut out)
        .map_err(|_| "hail key derivation failed".to_string())?;
    Ok(out)
}

fn derive_session_keys(
    dh1: &[u8; 32],
    dh2: &[u8; 32],
    dh3: &[u8; 32],
    caller_norad: u32,
    responder_norad: u32,
    caller_eph_pub: &[u8; 33],
    responder_eph_pub: &[u8; 33],
) -> Result<SessionKeys, String> {
    let mut shared_secret = [0u8; 96];
    shared_secret[0..32].copy_from_slice(dh1);
    shared_secret[32..64].copy_from_slice(dh2);
    shared_secret[64..96].copy_from_slice(dh3);

    let mut transcript = Vec::with_capacity(8 + 33 + 33);
    transcript.extend_from_slice(&caller_norad.min(responder_norad).to_be_bytes());
    transcript.extend_from_slice(&caller_norad.max(responder_norad).to_be_bytes());
    transcript.extend_from_slice(caller_eph_pub);
    transcript.extend_from_slice(responder_eph_pub);

    let salt = sha256_label("SISL-v2-X3DH");
    let mut key_material = [0u8; 160];
    Hkdf::<Sha256>::new(Some(&salt), &shared_secret)
        .expand(&transcript, &mut key_material)
        .map_err(|_| "session key derivation failed".to_string())?;

    let mut ack_key = [0u8; 32];
    ack_key.copy_from_slice(&key_material[32..64]);
    let mut caller_to_responder = [0u8; 32];
    caller_to_responder.copy_from_slice(&key_material[64..96]);
    let mut responder_to_caller = [0u8; 32];
    responder_to_caller.copy_from_slice(&key_material[96..128]);

    let mut sid_hasher = Sha256::new();
    sid_hasher.update(caller_eph_pub);
    sid_hasher.update(responder_eph_pub);
    let sid_digest = sid_hasher.finalize();
    let mut session_id = [0u8; 7];
    session_id.copy_from_slice(&sid_digest[0..7]);

    Ok(SessionKeys {
        ack_key,
        caller_to_responder,
        responder_to_caller,
        session_id,
    })
}

fn ecdh(secret_key: &SecretKey, public_key: &PublicKey) -> [u8; 32] {
    SharedSecret::new(public_key, secret_key).secret_bytes()
}

fn random_secret_key() -> SecretKey {
    loop {
        let mut bytes = [0u8; 32];
        OsRng.fill_bytes(&mut bytes);
        if let Ok(secret) = SecretKey::from_slice(&bytes) {
            return secret;
        }
    }
}

fn build_frame_header(
    version: u8,
    frame_type: u8,
    flags: u8,
    payload_len: usize,
) -> Result<[u8; 4], String> {
    if payload_len > u16::MAX as usize {
        return Err(format!(
            "payload too large for SISL frame: {} bytes",
            payload_len
        ));
    }
    let len_u16 = payload_len as u16;
    Ok([
        ((version & 0x0F) << 4) | (frame_type & 0x0F),
        flags,
        (len_u16 >> 8) as u8,
        (len_u16 & 0xFF) as u8,
    ])
}

fn construct_frame_iv(direction: u8, sequence: u32, session_id: &[u8; 7]) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[0] = direction;
    iv[1..5].copy_from_slice(&sequence.to_be_bytes());
    iv[5..12].copy_from_slice(session_id);
    iv
}

fn frame_aad(frame_header: &[u8; 4], sequence: u32) -> [u8; 8] {
    let mut aad = [0u8; 8];
    aad[0..4].copy_from_slice(frame_header);
    aad[4..8].copy_from_slice(&sequence.to_be_bytes());
    aad
}

fn aes_gcm_encrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<(Vec<u8>, [u8; 16]), String> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES key length".to_string())?;
    let nonce = Nonce::from_slice(iv);
    let mut buffer = plaintext.to_vec();
    let tag = cipher
        .encrypt_in_place_detached(nonce, aad, &mut buffer)
        .map_err(|_| "AES-GCM encryption failed".to_string())?;
    let mut tag_bytes = [0u8; 16];
    tag_bytes.copy_from_slice(tag.as_slice());
    Ok((buffer, tag_bytes))
}

fn aes_gcm_decrypt(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let cipher =
        Aes256Gcm::new_from_slice(key).map_err(|_| "invalid AES key length".to_string())?;
    let nonce = Nonce::from_slice(iv);
    let mut buffer = ciphertext.to_vec();
    cipher
        .decrypt_in_place_detached(nonce, aad, &mut buffer, Tag::from_slice(tag))
        .map_err(|_| "AES-GCM authentication/decryption failed".to_string())?;
    Ok(buffer)
}

fn sha256_label(value: &str) -> [u8; 32] {
    let digest = Sha256::digest(value.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

fn decode_hex_any(field: &str, value: &str) -> Result<Vec<u8>, String> {
    scrap_linux_udp::hex_decode(value).ok_or_else(|| format!("invalid hex for {field}"))
}

fn decode_hex_exact(field: &str, value: &str, expected_len: usize) -> Result<Vec<u8>, String> {
    let bytes = decode_hex_any(field, value)?;
    if bytes.len() != expected_len {
        return Err(format!(
            "invalid length for {field}: expected {expected_len}, got {}",
            bytes.len()
        ));
    }
    Ok(bytes)
}

fn to_arr12(bytes: &[u8]) -> Result<[u8; 12], String> {
    if bytes.len() != 12 {
        return Err(format!("expected 12 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 12];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn to_arr16(bytes: &[u8]) -> Result<[u8; 16], String> {
    if bytes.len() != 16 {
        return Err(format!("expected 16 bytes, got {}", bytes.len()));
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(bytes);
    Ok(out)
}

fn encode_u24(value: u32, out: &mut [u8]) {
    out[0] = ((value >> 16) & 0xFF) as u8;
    out[1] = ((value >> 8) & 0xFF) as u8;
    out[2] = (value & 0xFF) as u8;
}

fn decode_u24(value: &[u8]) -> Result<u32, String> {
    if value.len() != 3 {
        return Err(format!("u24 requires 3 bytes, got {}", value.len()));
    }
    Ok(((value[0] as u32) << 16) | ((value[1] as u32) << 8) | value[2] as u32)
}

fn open_serial(config: &ParsedBridgeConfig) -> Result<Box<dyn SerialPort>, String> {
    serialport::new(&config.serial_device, config.serial_baud)
        .timeout(Duration::from_millis(config.serial_read_timeout_ms))
        .open()
        .map_err(|err| {
            format!(
                "failed to open serial device {} at {} baud: {err}",
                config.serial_device, config.serial_baud
            )
        })
}

fn send_wire_message(port: &mut dyn SerialPort, message: &WireMessage) -> Result<(), String> {
    let mut payload =
        serde_json::to_vec(message).map_err(|err| format!("wire JSON encoding failed: {err}"))?;
    payload.push(b'\n');
    port.write_all(&payload)
        .map_err(|err| format!("serial write failed: {err}"))?;
    port.flush()
        .map_err(|err| format!("serial flush failed: {err}"))?;
    Ok(())
}

fn recv_matching_message<F>(
    port: &mut dyn SerialPort,
    deadline: Option<Instant>,
    mut predicate: F,
) -> Result<WireMessage, String>
where
    F: FnMut(&WireMessage) -> bool,
{
    loop {
        let msg = recv_wire_message(port, deadline)?;
        if predicate(&msg) {
            return Ok(msg);
        }
    }
}

fn recv_wire_message(
    port: &mut dyn SerialPort,
    deadline: Option<Instant>,
) -> Result<WireMessage, String> {
    let mut line = Vec::with_capacity(512);
    let mut byte = [0u8; 1];

    loop {
        if let Some(limit) = deadline {
            if Instant::now() >= limit {
                return Err("timed out waiting for serial message".to_string());
            }
        }

        match port.read(&mut byte) {
            Ok(0) => {}
            Ok(_) => {
                if byte[0] == b'\n' {
                    if line.is_empty() {
                        continue;
                    }
                    return serde_json::from_slice(&line)
                        .map_err(|err| format!("invalid wire JSON: {err}"));
                }
                line.push(byte[0]);
                if line.len() > MAX_WIRE_LINE_LEN {
                    return Err(format!(
                        "wire line exceeded {} bytes without newline",
                        MAX_WIRE_LINE_LEN
                    ));
                }
            }
            Err(err) if err.kind() == ErrorKind::TimedOut => {}
            Err(err) => return Err(format!("serial read failed: {err}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex_to_arr32(value: &str) -> [u8; 32] {
        let bytes = scrap_linux_udp::hex_decode(value).unwrap();
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        out
    }

    fn hex_to_arr33(value: &str) -> [u8; 33] {
        let bytes = scrap_linux_udp::hex_decode(value).unwrap();
        let mut out = [0u8; 33];
        out.copy_from_slice(&bytes);
        out
    }

    #[test]
    fn replay_window_rejects_duplicate_sequence() {
        let mut window = ReplayWindow::new();
        assert!(window.accept(7));
        assert!(!window.accept(7));
        assert!(window.accept(8));
        assert!(window.accept(6));
        assert!(!window.accept(6));
    }

    #[test]
    fn secure_frame_roundtrip_and_replay_reject() {
        let key = [0x11u8; 32];
        let session_id = [0x22u8; 7];
        let plaintext = b"relay-ack-json";

        let wire = encrypt_secure_frame(
            &key,
            FRAME_DIRECTION_CALLER_TO_RESPONDER,
            &session_id,
            FRAME_TYPE_DATA,
            FRAME_FLAGS_NONE,
            42,
            plaintext,
        )
        .unwrap();

        let mut replay = ReplayWindow::new();
        let decoded = decrypt_secure_frame(
            &key,
            FRAME_DIRECTION_CALLER_TO_RESPONDER,
            &session_id,
            &wire,
            &mut replay,
        )
        .unwrap();
        assert_eq!(decoded, plaintext);

        let duplicate = decrypt_secure_frame(
            &key,
            FRAME_DIRECTION_CALLER_TO_RESPONDER,
            &session_id,
            &wire,
            &mut replay,
        );
        assert!(duplicate.is_err());
    }

    #[test]
    fn session_key_derivation_matches_spec_vector() {
        let dh1 = hex_to_arr32("1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
        let dh2 = hex_to_arr32("fedcba0987654321fedcba0987654321fedcba0987654321fedcba0987654321");
        let dh3 = hex_to_arr32("abcdef1234567890abcdef1234567890abcdef1234567890abcdef1234567890");
        let caller_eph_pub =
            hex_to_arr33("02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa");
        let responder_eph_pub =
            hex_to_arr33("03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");

        let keys = derive_session_keys(
            &dh1,
            &dh2,
            &dh3,
            12345,
            54321,
            &caller_eph_pub,
            &responder_eph_pub,
        )
        .unwrap();

        assert_eq!(
            hex_encode(&keys.ack_key),
            "c639385d06ef28ae7e65877760f6ddbf7d0b952793fe23f8f39fcdf47ee2464f"
        );
        assert_eq!(
            hex_encode(&keys.caller_to_responder),
            "a6dfa305a3530b42db4402950bb1d6ffb2be78c36636ab7d0c8a96e7e5061bf1"
        );
        assert_eq!(
            hex_encode(&keys.responder_to_caller),
            "10479a856e31db1d42739376c0d3b8b513c6d08f6dffd18896304f69ca25561f"
        );
    }
}
