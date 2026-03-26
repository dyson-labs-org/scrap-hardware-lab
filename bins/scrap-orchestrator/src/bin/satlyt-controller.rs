use clap::Parser;
use scrap_core_lite::relay::{
    decode_relay_receipt, encode_relay_request, sha256, sign_relay_request, validate_relay_receipt,
    RelayAlgorithm, RelayRequest, Secp256k1Signer, Signer,
};
use scrap_linux_udp::hex_encode;
use scrap_linux_udp::satlyt::{
    decode_fixed_hex, load_satlyt_controller_config, log_event, now_millis, now_secs,
    transport_timeout_ms, write_bytes, ControllerRelayCommandWire, ControllerRelayResultWire,
    SATLYT_WIRE_VERSION,
};
use serde_json::json;
use std::fs;
use std::net::UdpSocket;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser, Debug)]
#[command(name = "satlyt-controller", about = "Satlyt controller relay harness")]
struct Args {
    #[arg(long)]
    config: String,

    #[arg(long, default_value = "Payload X")]
    payload: String,

    #[arg(long)]
    payload_file: Option<String>,

    #[arg(long)]
    request_id: Option<String>,

    #[arg(long)]
    session_id: Option<String>,

    #[arg(long, action = clap::ArgAction::SetTrue)]
    tamper_wire_payload: bool,

    #[arg(long)]
    receipt_out: Option<String>,

    #[arg(long, action = clap::ArgAction::SetTrue)]
    print_public_key: bool,

    #[arg(long)]
    private_key_hex: Option<String>,
}

fn load_signer(private_key_hex: &str) -> Result<Secp256k1Signer, String> {
    let private_key = decode_fixed_hex("controller_private_key_hex", private_key_hex, 32)?;
    Secp256k1Signer::from_private_key(&private_key)
        .map_err(|err| format!("invalid private key: {err}"))
}

fn load_payload(args: &Args) -> Result<Vec<u8>, String> {
    if let Some(path) = args.payload_file.as_deref() {
        return fs::read(path).map_err(|err| format!("failed to read payload file {path}: {err}"));
    }
    Ok(args.payload.as_bytes().to_vec())
}

fn sanitize_id(value: &str) -> String {
    value
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                c
            } else {
                '_'
            }
        })
        .collect()
}

fn run() -> Result<(), String> {
    let args = Args::parse();
    let config = load_satlyt_controller_config(&args.config)?;
    let private_key_hex = args
        .private_key_hex
        .as_deref()
        .unwrap_or(config.controller_private_key_hex.as_str());
    let signer = load_signer(private_key_hex)?;

    if args.print_public_key {
        println!("{}", hex_encode(&signer.public_key_bytes()));
        return Ok(());
    }

    let payload = load_payload(&args)?;
    let payload_digest = sha256(&payload);
    let payload_digest_hex = hex_encode(&payload_digest);

    let mut wire_payload = payload.clone();
    if args.tamper_wire_payload {
        if wire_payload.is_empty() {
            wire_payload.push(0x01);
        } else {
            wire_payload[0] ^= 0xFF;
        }
    }

    let now = now_secs();
    let unique = now_millis();
    let session_id = args
        .session_id
        .unwrap_or_else(|| format!("sess-{}", unique));
    let request_id = args.request_id.unwrap_or_else(|| format!("req-{}", unique));

    let mut relay_request = RelayRequest {
        alg: RelayAlgorithm::Secp256k1,
        session_id: session_id.clone(),
        request_id: request_id.clone(),
        src: config.controller_node_id.clone(),
        dst: config.node02_id.clone(),
        timestamp: now,
        payload_digest,
        requester_pubkey: Vec::new(),
        signature: Vec::new(),
    };
    sign_relay_request(&mut relay_request, &signer)
        .map_err(|err| format!("failed to sign relay request: {err}"))?;

    let mut relay_request_cbor = Vec::new();
    encode_relay_request(&relay_request, &mut relay_request_cbor)
        .map_err(|err| format!("failed to encode relay request: {err}"))?;

    let command = ControllerRelayCommandWire {
        version: SATLYT_WIRE_VERSION,
        session_id: session_id.clone(),
        request_id: request_id.clone(),
        src_node_id: config.controller_node_id.clone(),
        dst_node_id: config.node02_id.clone(),
        transport_mode: config.transport_mode.clone(),
        payload_hex: hex_encode(&wire_payload),
        payload_digest_hex: payload_digest_hex.clone(),
        relay_request_cbor_hex: hex_encode(&relay_request_cbor),
    };

    let socket = UdpSocket::bind(&config.controller_bind_addr).map_err(|err| {
        format!(
            "failed to bind controller socket {}: {err}",
            config.controller_bind_addr
        )
    })?;
    let timeout_ms = transport_timeout_ms(config.request_timeout_ms);
    socket
        .set_read_timeout(Some(Duration::from_millis(timeout_ms)))
        .map_err(|err| format!("failed to set timeout: {err}"))?;

    let payload_bytes = serde_json::to_vec(&command)
        .map_err(|err| format!("failed to encode command wire payload: {err}"))?;
    socket
        .send_to(&payload_bytes, &config.node01_addr)
        .map_err(|err| {
            format!(
                "failed to send command to node-01 {}: {err}",
                config.node01_addr
            )
        })?;

    log_event(
        "satlyt-controller",
        "relay_request_sent",
        json!({
            "request_id": request_id,
            "session_id": session_id,
            "src_node_id": config.controller_node_id,
            "dst_node_id": config.node02_id,
            "transport_mode": config.transport_mode,
            "relay_status": "sent",
            "ack_status": "pending",
            "node01_addr": config.node01_addr,
            "payload_digest_hex": payload_digest_hex,
            "tampered_wire_payload": args.tamper_wire_payload,
        }),
    );

    let mut recv_buf = [0u8; 16384];
    let (len, _) = socket
        .recv_from(&mut recv_buf)
        .map_err(|err| format!("timed out waiting for node-01 result: {err}"))?;
    let result: ControllerRelayResultWire = serde_json::from_slice(&recv_buf[..len])
        .map_err(|err| format!("failed to parse node-01 relay result: {err}"))?;

    log_event(
        "satlyt-controller",
        "relay_result_received",
        json!({
            "request_id": result.request_id,
            "session_id": result.session_id,
            "src_node_id": result.src_node_id,
            "dst_node_id": result.dst_node_id,
            "transport_mode": result.transport_mode,
            "relay_status": result.relay_status,
            "ack_status": result.ack_status,
            "receipt_path": result.receipt_path,
            "receipt_digest_hex": result.receipt_digest_hex,
            "error": result.error,
        }),
    );

    if result.relay_status != "success" {
        return Err(format!(
            "relay execution failed with status='{}', ack_status='{}', error={}",
            result.relay_status,
            result.ack_status,
            result.error.unwrap_or_else(|| "none".to_string())
        ));
    }

    let receipt_hex = result
        .receipt_cbor_hex
        .as_deref()
        .ok_or_else(|| "node-01 returned success without receipt bytes".to_string())?;
    let receipt_bytes = scrap_linux_udp::satlyt::decode_hex_field("receipt_cbor_hex", receipt_hex)?;
    let receipt = decode_relay_receipt(&receipt_bytes)
        .map_err(|err| format!("receipt decode failed: {err}"))?;
    validate_relay_receipt(&receipt).map_err(|err| format!("receipt signature invalid: {err}"))?;

    if receipt.session_id != session_id {
        return Err("receipt session_id mismatch".to_string());
    }
    if receipt.request_id != request_id {
        return Err("receipt request_id mismatch".to_string());
    }
    if receipt.relayer != config.node01_id {
        return Err(format!(
            "receipt relayer mismatch: expected {}, got {}",
            config.node01_id, receipt.relayer
        ));
    }
    if receipt.counterparty_id != config.node02_id {
        return Err(format!(
            "receipt counterparty mismatch: expected {}, got {}",
            config.node02_id, receipt.counterparty_id
        ));
    }
    if receipt.payload_digest != payload_digest {
        return Err("receipt payload_digest mismatch".to_string());
    }
    if !receipt.delivered {
        return Err("receipt delivered=false".to_string());
    }

    let receipt_output_path = if let Some(path) = args.receipt_out {
        PathBuf::from(path)
    } else {
        PathBuf::from(&config.receipt_dir).join(format!(
            "{}-{}.cbor",
            sanitize_id(&session_id),
            sanitize_id(&request_id)
        ))
    };
    write_bytes(&receipt_output_path, &receipt_bytes)?;

    let metadata_output_path = receipt_output_path.with_extension("json");
    write_bytes(
        &metadata_output_path,
        serde_json::to_string_pretty(&json!({
            "request_id": request_id,
            "session_id": session_id,
            "src_node_id": config.controller_node_id,
            "dst_node_id": config.node02_id,
            "relay_status": result.relay_status,
            "ack_status": result.ack_status,
            "transport_mode": result.transport_mode,
            "payload_digest_hex": payload_digest_hex,
            "receipt_path_remote": result.receipt_path,
            "receipt_digest_hex_remote": result.receipt_digest_hex,
            "local_receipt_path": receipt_output_path,
            "local_metadata_path": metadata_output_path,
        }))
        .map_err(|err| format!("metadata serialization failed: {err}"))?
        .as_bytes(),
    )?;

    log_event(
        "satlyt-controller",
        "relay_receipt_verified",
        json!({
            "request_id": receipt.request_id,
            "session_id": receipt.session_id,
            "src_node_id": config.node01_id,
            "dst_node_id": receipt.counterparty_id,
            "transport_mode": config.transport_mode,
            "relay_status": "success",
            "ack_status": result.ack_status,
            "receipt_path": receipt_output_path,
            "receipt_digest_hex": hex_encode(&sha256(&receipt_bytes)),
        }),
    );

    Ok(())
}

fn main() {
    match run() {
        Ok(()) => std::process::exit(0),
        Err(err) => {
            eprintln!("satlyt-controller failed: {err}");
            if err.contains("timed out waiting") {
                std::process::exit(2);
            }
            if err.contains("relay execution failed") {
                std::process::exit(3);
            }
            if err.contains("receipt") {
                std::process::exit(4);
            }
            std::process::exit(1);
        }
    }
}
