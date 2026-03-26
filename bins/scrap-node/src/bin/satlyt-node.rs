use clap::Parser;
use scrap_core_lite::relay::{
    decode_relay_ack, decode_relay_request, encode_relay_ack, encode_relay_receipt,
    relay_ack_matches_request, sha256, sign_relay_ack, validate_relay_ack, validate_relay_request,
    RelayAck, RelayRequest, Secp256k1Signer,
};
use scrap_edge::emit_relay_receipt;
use scrap_linux_udp::hex_encode;
use scrap_linux_udp::satlyt::{
    bridge_round_trip, decode_fixed_hex, load_satlyt_node_config, log_event, now_millis, now_secs,
    save_receipt_artifacts, transport_timeout_ms, udp_round_trip, ControllerRelayCommandWire,
    ControllerRelayResultWire, RelayTransportAckWire, RelayTransportRequestWire, SatlytNodeConfig,
    SatlytNodeRole, SATLYT_WIRE_VERSION,
};
use serde_json::json;
use std::net::UdpSocket;

#[derive(Parser, Debug)]
#[command(name = "satlyt-node", about = "Satlyt relay runtime node service")]
struct Args {
    #[arg(long)]
    config: String,
}

fn load_signer(private_key_hex: &str) -> Result<Secp256k1Signer, String> {
    let private_key_bytes = decode_fixed_hex("private_key_hex", private_key_hex, 32)?;
    Secp256k1Signer::from_private_key(&private_key_bytes)
        .map_err(|err| format!("invalid private key: {err}"))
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
        .collect::<String>()
}

fn decode_command_request(
    command: &ControllerRelayCommandWire,
) -> Result<(RelayRequest, Vec<u8>, [u8; 32]), String> {
    let request_bytes = scrap_linux_udp::satlyt::decode_hex_field(
        "relay_request_cbor_hex",
        &command.relay_request_cbor_hex,
    )?;
    let request = decode_relay_request(&request_bytes)
        .map_err(|err| format!("relay request decode failed: {err}"))?;
    let payload = scrap_linux_udp::satlyt::decode_hex_field("payload_hex", &command.payload_hex)?;
    let digest = sha256(&payload);
    Ok((request, payload, digest))
}

fn check_request_authorization(
    config: &SatlytNodeConfig,
    request: &RelayRequest,
) -> Result<(), String> {
    validate_relay_request(request)
        .map_err(|err| format!("relay request signature invalid: {err}"))?;

    if let Some(controller_id) = config.controller_node_id.as_deref() {
        if request.src != controller_id {
            return Err(format!(
                "unexpected request source '{}'; expected '{}'",
                request.src, controller_id
            ));
        }
    }

    if let Some(counterparty_id) = config.counterparty_node_id.as_deref() {
        if request.dst != counterparty_id {
            return Err(format!(
                "unexpected request destination '{}'; expected '{}'",
                request.dst, counterparty_id
            ));
        }
    }

    if let Some(authorized_pubkey_hex) = config.authorized_requester_pubkey_hex.as_deref() {
        let authorized_pubkey = scrap_linux_udp::satlyt::decode_hex_field(
            "authorized_requester_pubkey_hex",
            authorized_pubkey_hex,
        )?;
        if request.requester_pubkey != authorized_pubkey {
            return Err("requester pubkey not authorized".to_string());
        }
    }

    Ok(())
}

fn build_failure_result(
    config: &SatlytNodeConfig,
    command: &ControllerRelayCommandWire,
    relay_status: &str,
    ack_status: &str,
    error: String,
) -> ControllerRelayResultWire {
    ControllerRelayResultWire {
        version: SATLYT_WIRE_VERSION,
        session_id: command.session_id.clone(),
        request_id: command.request_id.clone(),
        src_node_id: config.node_id.clone(),
        dst_node_id: command.dst_node_id.clone(),
        transport_mode: command.transport_mode.clone(),
        relay_status: relay_status.to_string(),
        ack_status: ack_status.to_string(),
        relay_ack_cbor_hex: None,
        receipt_cbor_hex: None,
        receipt_path: None,
        receipt_digest_hex: None,
        error: Some(error),
    }
}

fn run_relay_transport(
    config: &SatlytNodeConfig,
    wire_request: &RelayTransportRequestWire,
    timeout_ms: u64,
) -> Result<RelayTransportAckWire, String> {
    if config.transport.mode == "udp"
        || config.transport.mode == "bbb-udp"
        || config.transport.mode == "ethernet"
    {
        let payload = serde_json::to_vec(wire_request)
            .map_err(|err| format!("failed to encode transport request: {err}"))?;
        let response_bytes = udp_round_trip(&config.transport, &payload, timeout_ms)?;
        return serde_json::from_slice(&response_bytes)
            .map_err(|err| format!("transport ack parse failed: {err}"));
    }

    if config.transport.mode == "bcf-sisl" {
        return bridge_round_trip(&config.transport, wire_request, timeout_ms);
    }

    Err(format!(
        "unsupported transport mode '{}'; expected one of udp, bbb-udp, ethernet, bcf-sisl",
        config.transport.mode
    ))
}

fn handle_relay_command(
    config: &SatlytNodeConfig,
    command: &ControllerRelayCommandWire,
    signer: &Secp256k1Signer,
) -> ControllerRelayResultWire {
    let (request, _payload, payload_digest) = match decode_command_request(command) {
        Ok(parts) => parts,
        Err(err) => {
            return build_failure_result(config, command, "request_invalid", "missing", err);
        }
    };

    let payload_digest_hex = hex_encode(&payload_digest);
    if command.payload_digest_hex.to_lowercase() != payload_digest_hex {
        return build_failure_result(
            config,
            command,
            "request_invalid",
            "missing",
            "payload_digest_hex does not match payload".to_string(),
        );
    }

    if request.payload_digest != payload_digest {
        return build_failure_result(
            config,
            command,
            "request_invalid",
            "missing",
            "relay request digest does not match payload".to_string(),
        );
    }

    if request.request_id != command.request_id || request.session_id != command.session_id {
        return build_failure_result(
            config,
            command,
            "request_invalid",
            "missing",
            "command identifiers do not match relay request".to_string(),
        );
    }

    if let Err(err) = check_request_authorization(config, &request) {
        return build_failure_result(config, command, "request_invalid", "missing", err);
    }

    let wire_request = RelayTransportRequestWire {
        version: SATLYT_WIRE_VERSION,
        session_id: command.session_id.clone(),
        request_id: command.request_id.clone(),
        src_node_id: config.node_id.clone(),
        dst_node_id: command.dst_node_id.clone(),
        transport_mode: config.transport.mode.clone(),
        payload_hex: command.payload_hex.clone(),
        payload_digest_hex: command.payload_digest_hex.clone(),
        relay_request_cbor_hex: command.relay_request_cbor_hex.clone(),
    };

    let timeout_ms = transport_timeout_ms(config.ack_timeout_ms);
    let wire_ack = match run_relay_transport(config, &wire_request, timeout_ms) {
        Ok(ack) => ack,
        Err(err) => {
            return build_failure_result(config, command, "transport_failed", "missing", err);
        }
    };

    let relay_ack_hex = wire_ack.relay_ack_cbor_hex.clone();
    let relay_ack = match relay_ack_hex
        .as_deref()
        .map(|value| scrap_linux_udp::satlyt::decode_hex_field("relay_ack_cbor_hex", value))
        .transpose()
    {
        Ok(Some(bytes)) => match decode_relay_ack(&bytes) {
            Ok(ack) => ack,
            Err(err) => {
                return build_failure_result(
                    config,
                    command,
                    "ack_invalid",
                    "invalid",
                    format!("failed to decode relay ack: {err}"),
                );
            }
        },
        Ok(None) => {
            return build_failure_result(
                config,
                command,
                "ack_missing",
                "missing",
                wire_ack.error.clone().unwrap_or_else(|| {
                    "counterparty did not return relay_ack_cbor_hex".to_string()
                }),
            );
        }
        Err(err) => {
            return build_failure_result(config, command, "ack_invalid", "invalid", err);
        }
    };

    if let Err(err) = validate_relay_ack(&relay_ack) {
        return build_failure_result(
            config,
            command,
            "ack_invalid",
            "invalid",
            format!("relay ack signature invalid: {err}"),
        );
    }

    if !relay_ack_matches_request(&request, &relay_ack) {
        return build_failure_result(
            config,
            command,
            "ack_invalid",
            "invalid",
            "relay ack does not match request".to_string(),
        );
    }

    if !relay_ack.accepted {
        return ControllerRelayResultWire {
            version: SATLYT_WIRE_VERSION,
            session_id: command.session_id.clone(),
            request_id: command.request_id.clone(),
            src_node_id: config.node_id.clone(),
            dst_node_id: command.dst_node_id.clone(),
            transport_mode: config.transport.mode.clone(),
            relay_status: "ack_rejected".to_string(),
            ack_status: "rejected".to_string(),
            relay_ack_cbor_hex: relay_ack_hex,
            receipt_cbor_hex: None,
            receipt_path: None,
            receipt_digest_hex: None,
            error: wire_ack.error.clone(),
        };
    }

    let receipt = match emit_relay_receipt(
        &request,
        Some(&relay_ack),
        &config.node_id,
        format!("rcpt-{}-{}", sanitize_id(&command.request_id), now_millis()),
        now_secs(),
        signer,
    ) {
        Ok(Some(receipt)) => receipt,
        Ok(None) => {
            return build_failure_result(
                config,
                command,
                "receipt_not_emitted",
                "accepted",
                "receipt emission returned none".to_string(),
            );
        }
        Err(err) => {
            return build_failure_result(
                config,
                command,
                "receipt_failed",
                "accepted",
                format!("receipt generation failed: {err}"),
            );
        }
    };

    let mut receipt_cbor = Vec::new();
    if let Err(err) = encode_relay_receipt(&receipt, &mut receipt_cbor) {
        return build_failure_result(
            config,
            command,
            "receipt_failed",
            "accepted",
            format!("receipt encode failed: {err}"),
        );
    }

    let receipt_hex = hex_encode(&receipt_cbor);
    let receipts_dir = config
        .receipts_dir
        .as_deref()
        .unwrap_or("demo/runtime/satlyt/receipts");
    let file_stem = format!(
        "{}-{}-{}",
        sanitize_id(&command.session_id),
        sanitize_id(&command.request_id),
        now_millis()
    );
    let metadata = json!({
        "session_id": command.session_id,
        "request_id": command.request_id,
        "src_node_id": config.node_id,
        "dst_node_id": command.dst_node_id,
        "transport_mode": config.transport.mode,
        "ack_status": "accepted",
        "relay_status": "success",
        "payload_digest_hex": payload_digest_hex,
        "counterparty_id": relay_ack.responder,
    });

    let artifact = match save_receipt_artifacts(receipts_dir, &file_stem, &receipt_cbor, &metadata)
    {
        Ok(artifact) => artifact,
        Err(err) => {
            return build_failure_result(
                config,
                command,
                "receipt_failed",
                "accepted",
                format!("receipt persistence failed: {err}"),
            );
        }
    };

    ControllerRelayResultWire {
        version: SATLYT_WIRE_VERSION,
        session_id: command.session_id.clone(),
        request_id: command.request_id.clone(),
        src_node_id: config.node_id.clone(),
        dst_node_id: command.dst_node_id.clone(),
        transport_mode: config.transport.mode.clone(),
        relay_status: "success".to_string(),
        ack_status: "accepted".to_string(),
        relay_ack_cbor_hex: relay_ack_hex,
        receipt_cbor_hex: Some(receipt_hex),
        receipt_path: Some(artifact.receipt_path),
        receipt_digest_hex: Some(artifact.receipt_digest_hex),
        error: None,
    }
}

fn build_signed_ack(
    request: &RelayRequest,
    responder_id: &str,
    accepted: bool,
    signer: &Secp256k1Signer,
    reason: Option<String>,
) -> Result<RelayTransportAckWire, String> {
    let mut ack = RelayAck {
        alg: request.alg,
        session_id: request.session_id.clone(),
        request_id: request.request_id.clone(),
        ack_id: format!("ack-{}-{}", sanitize_id(&request.request_id), now_millis()),
        responder: responder_id.to_string(),
        accepted,
        timestamp: now_secs(),
        payload_digest: request.payload_digest,
        relayer_pubkey: Vec::new(),
        signature: Vec::new(),
    };

    sign_relay_ack(&mut ack, signer).map_err(|err| format!("ack signing failed: {err}"))?;

    let mut ack_cbor = Vec::new();
    encode_relay_ack(&ack, &mut ack_cbor).map_err(|err| format!("ack encode failed: {err}"))?;

    Ok(RelayTransportAckWire {
        version: SATLYT_WIRE_VERSION,
        session_id: request.session_id.clone(),
        request_id: request.request_id.clone(),
        src_node_id: responder_id.to_string(),
        dst_node_id: request.src.clone(),
        transport_mode: "counterparty".to_string(),
        ack_status: if accepted {
            "accepted".to_string()
        } else {
            "rejected".to_string()
        },
        relay_ack_cbor_hex: Some(hex_encode(&ack_cbor)),
        error: reason,
    })
}

fn handle_counterparty_request(
    config: &SatlytNodeConfig,
    wire_request: &RelayTransportRequestWire,
    signer: &Secp256k1Signer,
) -> RelayTransportAckWire {
    let request_bytes = match scrap_linux_udp::satlyt::decode_hex_field(
        "relay_request_cbor_hex",
        &wire_request.relay_request_cbor_hex,
    ) {
        Ok(bytes) => bytes,
        Err(err) => {
            return RelayTransportAckWire {
                version: SATLYT_WIRE_VERSION,
                session_id: wire_request.session_id.clone(),
                request_id: wire_request.request_id.clone(),
                src_node_id: config.node_id.clone(),
                dst_node_id: wire_request.src_node_id.clone(),
                transport_mode: config.transport.mode.clone(),
                ack_status: "invalid".to_string(),
                relay_ack_cbor_hex: None,
                error: Some(err),
            };
        }
    };

    let request = match decode_relay_request(&request_bytes) {
        Ok(request) => request,
        Err(err) => {
            return RelayTransportAckWire {
                version: SATLYT_WIRE_VERSION,
                session_id: wire_request.session_id.clone(),
                request_id: wire_request.request_id.clone(),
                src_node_id: config.node_id.clone(),
                dst_node_id: wire_request.src_node_id.clone(),
                transport_mode: config.transport.mode.clone(),
                ack_status: "invalid".to_string(),
                relay_ack_cbor_hex: None,
                error: Some(format!("relay request decode failed: {err}")),
            };
        }
    };

    let payload =
        match scrap_linux_udp::satlyt::decode_hex_field("payload_hex", &wire_request.payload_hex) {
            Ok(payload) => payload,
            Err(err) => {
                return build_signed_ack(&request, &config.node_id, false, signer, Some(err))
                    .unwrap_or(RelayTransportAckWire {
                        version: SATLYT_WIRE_VERSION,
                        session_id: wire_request.session_id.clone(),
                        request_id: wire_request.request_id.clone(),
                        src_node_id: config.node_id.clone(),
                        dst_node_id: wire_request.src_node_id.clone(),
                        transport_mode: config.transport.mode.clone(),
                        ack_status: "invalid".to_string(),
                        relay_ack_cbor_hex: None,
                        error: Some("failed to decode payload_hex".to_string()),
                    });
            }
        };

    if let Some(expected_source) = config.relay_source_node_id.as_deref() {
        if wire_request.src_node_id != expected_source {
            return build_signed_ack(
                &request,
                &config.node_id,
                false,
                signer,
                Some(format!(
                    "unexpected relay source '{}'; expected '{}'",
                    wire_request.src_node_id, expected_source
                )),
            )
            .unwrap_or_else(|_| RelayTransportAckWire {
                version: SATLYT_WIRE_VERSION,
                session_id: request.session_id.clone(),
                request_id: request.request_id.clone(),
                src_node_id: config.node_id.clone(),
                dst_node_id: wire_request.src_node_id.clone(),
                transport_mode: config.transport.mode.clone(),
                ack_status: "invalid".to_string(),
                relay_ack_cbor_hex: None,
                error: Some("relay source authorization failed".to_string()),
            });
        }
    }

    if let Some(controller_id) = config.controller_node_id.as_deref() {
        if request.src != controller_id {
            return build_signed_ack(
                &request,
                &config.node_id,
                false,
                signer,
                Some(format!(
                    "unexpected controller source '{}'; expected '{}'",
                    request.src, controller_id
                )),
            )
            .unwrap_or_else(|_| RelayTransportAckWire {
                version: SATLYT_WIRE_VERSION,
                session_id: request.session_id.clone(),
                request_id: request.request_id.clone(),
                src_node_id: config.node_id.clone(),
                dst_node_id: wire_request.src_node_id.clone(),
                transport_mode: config.transport.mode.clone(),
                ack_status: "invalid".to_string(),
                relay_ack_cbor_hex: None,
                error: Some("controller source mismatch".to_string()),
            });
        }
    }

    if request.dst != config.node_id {
        return build_signed_ack(
            &request,
            &config.node_id,
            false,
            signer,
            Some(format!(
                "request destination '{}' does not match this node '{}'",
                request.dst, config.node_id
            )),
        )
        .unwrap_or_else(|_| RelayTransportAckWire {
            version: SATLYT_WIRE_VERSION,
            session_id: request.session_id.clone(),
            request_id: request.request_id.clone(),
            src_node_id: config.node_id.clone(),
            dst_node_id: wire_request.src_node_id.clone(),
            transport_mode: config.transport.mode.clone(),
            ack_status: "invalid".to_string(),
            relay_ack_cbor_hex: None,
            error: Some("destination mismatch".to_string()),
        });
    }

    if let Some(authorized_pubkey_hex) = config.authorized_requester_pubkey_hex.as_deref() {
        if let Ok(authorized_pubkey) = scrap_linux_udp::satlyt::decode_hex_field(
            "authorized_requester_pubkey_hex",
            authorized_pubkey_hex,
        ) {
            if request.requester_pubkey != authorized_pubkey {
                return build_signed_ack(
                    &request,
                    &config.node_id,
                    false,
                    signer,
                    Some("requester pubkey not authorized".to_string()),
                )
                .unwrap_or_else(|_| RelayTransportAckWire {
                    version: SATLYT_WIRE_VERSION,
                    session_id: request.session_id.clone(),
                    request_id: request.request_id.clone(),
                    src_node_id: config.node_id.clone(),
                    dst_node_id: wire_request.src_node_id.clone(),
                    transport_mode: config.transport.mode.clone(),
                    ack_status: "invalid".to_string(),
                    relay_ack_cbor_hex: None,
                    error: Some("requester pubkey not authorized".to_string()),
                });
            }
        }
    }

    if let Err(err) = validate_relay_request(&request) {
        return build_signed_ack(
            &request,
            &config.node_id,
            false,
            signer,
            Some(format!("request signature invalid: {err}")),
        )
        .unwrap_or_else(|_| RelayTransportAckWire {
            version: SATLYT_WIRE_VERSION,
            session_id: request.session_id.clone(),
            request_id: request.request_id.clone(),
            src_node_id: config.node_id.clone(),
            dst_node_id: wire_request.src_node_id.clone(),
            transport_mode: config.transport.mode.clone(),
            ack_status: "invalid".to_string(),
            relay_ack_cbor_hex: None,
            error: Some("request signature invalid".to_string()),
        });
    }

    let payload_digest = sha256(&payload);
    if request.payload_digest != payload_digest {
        return build_signed_ack(
            &request,
            &config.node_id,
            false,
            signer,
            Some("payload digest mismatch".to_string()),
        )
        .unwrap_or_else(|_| RelayTransportAckWire {
            version: SATLYT_WIRE_VERSION,
            session_id: request.session_id.clone(),
            request_id: request.request_id.clone(),
            src_node_id: config.node_id.clone(),
            dst_node_id: wire_request.src_node_id.clone(),
            transport_mode: config.transport.mode.clone(),
            ack_status: "invalid".to_string(),
            relay_ack_cbor_hex: None,
            error: Some("payload digest mismatch".to_string()),
        });
    }

    match build_signed_ack(&request, &config.node_id, true, signer, None) {
        Ok(ack) => ack,
        Err(err) => RelayTransportAckWire {
            version: SATLYT_WIRE_VERSION,
            session_id: request.session_id.clone(),
            request_id: request.request_id.clone(),
            src_node_id: config.node_id.clone(),
            dst_node_id: wire_request.src_node_id.clone(),
            transport_mode: config.transport.mode.clone(),
            ack_status: "invalid".to_string(),
            relay_ack_cbor_hex: None,
            error: Some(err),
        },
    }
}

fn run_relay_service(config: SatlytNodeConfig) -> Result<(), String> {
    let signer = load_signer(&config.private_key_hex)?;
    let socket = UdpSocket::bind(&config.listen_addr)
        .map_err(|err| format!("failed to bind relay node at {}: {err}", config.listen_addr))?;

    log_event(
        "satlyt-node",
        "relay_service_started",
        json!({
            "request_id": "",
            "session_id": "",
            "src_node_id": config.node_id,
            "dst_node_id": config.counterparty_node_id,
            "transport_mode": config.transport.mode,
            "relay_status": "ready",
            "ack_status": "none",
            "listen_addr": config.listen_addr,
            "receipts_dir": config.receipts_dir,
        }),
    );

    let mut recv_buf = [0u8; 16384];
    loop {
        let (len, source_addr) = socket
            .recv_from(&mut recv_buf)
            .map_err(|err| format!("relay receive failed: {err}"))?;
        let command: ControllerRelayCommandWire = match serde_json::from_slice(&recv_buf[..len]) {
            Ok(command) => command,
            Err(err) => {
                log_event(
                    "satlyt-node",
                    "controller_command_invalid",
                    json!({
                        "request_id": "",
                        "session_id": "",
                        "src_node_id": config.node_id,
                        "dst_node_id": "",
                        "transport_mode": config.transport.mode,
                        "relay_status": "request_invalid",
                        "ack_status": "missing",
                        "error": format!("invalid controller command JSON: {err}"),
                    }),
                );
                continue;
            }
        };

        let result = handle_relay_command(&config, &command, &signer);
        log_event(
            "satlyt-node",
            "relay_result",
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
                "reply_to": source_addr.to_string(),
            }),
        );

        let payload = serde_json::to_vec(&result)
            .map_err(|err| format!("failed to encode relay result: {err}"))?;
        let _ = socket.send_to(&payload, source_addr);
    }
}

fn run_counterparty_service(config: SatlytNodeConfig) -> Result<(), String> {
    let signer = load_signer(&config.private_key_hex)?;
    let socket = UdpSocket::bind(&config.listen_addr).map_err(|err| {
        format!(
            "failed to bind counterparty node at {}: {err}",
            config.listen_addr
        )
    })?;

    log_event(
        "satlyt-node",
        "counterparty_service_started",
        json!({
            "request_id": "",
            "session_id": "",
            "src_node_id": config.node_id,
            "dst_node_id": "",
            "transport_mode": config.transport.mode,
            "relay_status": "ready",
            "ack_status": "none",
            "listen_addr": config.listen_addr,
        }),
    );

    let mut recv_buf = [0u8; 16384];
    loop {
        let (len, source_addr) = socket
            .recv_from(&mut recv_buf)
            .map_err(|err| format!("counterparty receive failed: {err}"))?;

        let wire_request: RelayTransportRequestWire = match serde_json::from_slice(&recv_buf[..len])
        {
            Ok(request) => request,
            Err(err) => {
                log_event(
                    "satlyt-node",
                    "transport_request_invalid",
                    json!({
                        "request_id": "",
                        "session_id": "",
                        "src_node_id": config.node_id,
                        "dst_node_id": "",
                        "transport_mode": config.transport.mode,
                        "relay_status": "request_invalid",
                        "ack_status": "invalid",
                        "error": format!("invalid transport request JSON: {err}"),
                    }),
                );
                continue;
            }
        };

        let wire_ack = handle_counterparty_request(&config, &wire_request, &signer);
        log_event(
            "satlyt-node",
            "counterparty_ack",
            json!({
                "request_id": wire_ack.request_id,
                "session_id": wire_ack.session_id,
                "src_node_id": wire_ack.src_node_id,
                "dst_node_id": wire_request.src_node_id,
                "transport_mode": config.transport.mode,
                "relay_status": "counterparty_processed",
                "ack_status": wire_ack.ack_status,
                "error": wire_ack.error,
            }),
        );

        let payload = serde_json::to_vec(&wire_ack)
            .map_err(|err| format!("failed to encode transport ack: {err}"))?;
        let _ = socket.send_to(&payload, source_addr);
    }
}

fn main() {
    let args = Args::parse();
    let config = match load_satlyt_node_config(&args.config) {
        Ok(config) => config,
        Err(err) => {
            eprintln!("satlyt-node config error: {err}");
            std::process::exit(2);
        }
    };

    let result = match config.role {
        SatlytNodeRole::Relay => run_relay_service(config),
        SatlytNodeRole::Counterparty => run_counterparty_service(config),
    };

    if let Err(err) = result {
        eprintln!("satlyt-node failed: {err}");
        std::process::exit(1);
    }
}
