#![no_std]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec;
use alloc::vec::Vec;
use scrap_core_lite::relay::{
    relay_ack_matches_request, sign_relay_ack, sign_relay_receipt, validate_relay_ack,
    validate_relay_request, RelayAck, RelayError, RelayReceipt, RelayRequest, Signer,
};
use scrap_core_lite::{
    build_task_rejected, Envelope, Payload, RouteTable, TaskRequest, TaskResult, Token,
    MAX_ARGS_LEN, MAX_COMMAND_LEN, MAX_NODE_ID_LEN, MSG_TASK_REQUEST,
};

pub const DETAIL_SUBJECT_MISMATCH: &str = "token subject does not match commander_pubkey";
pub const DETAIL_REPLAY: &str = "replay detected (token_id already used)";

pub trait ReplayCache {
    fn check_and_add(&mut self, token_id: &[u8]) -> bool;
}

pub trait TokenVerifier {
    fn verify(
        &self,
        token: &Token,
        commander_pubkey: &str,
        expected_audience: &str,
        required_capability: &str,
        now: u64,
        revoked: &[Vec<u8>],
        expected_commander_pubkey: Option<&str>,
    ) -> Result<(), Vec<String>>;
}

#[derive(Debug)]
pub struct Context<'a, R: ReplayCache, V: TokenVerifier> {
    pub node_id: &'a str,
    pub routes: &'a RouteTable,
    pub replay: &'a mut R,
    pub revoked: &'a [Vec<u8>],
    pub commander_pubkey: Option<&'a str>,
    pub allow_mock_signatures: bool,
    pub verifier: &'a V,
}

#[derive(Debug)]
pub enum Action {
    Forward {
        next_hop: String,
        envelope: Envelope,
    },
    Execute {
        task: TaskRequest,
        envelope: Envelope,
    },
    Reply {
        envelope: Envelope,
    },
    Drop,
}

pub fn handle_envelope<R: ReplayCache, V: TokenVerifier>(
    ctx: &mut Context<'_, R, V>,
    mut env: Envelope,
    now: u64,
) -> Action {
    if env.dst != ctx.node_id {
        if env.hop_limit == 0 {
            let reject = build_task_rejected(
                env.trace_id.clone(),
                ctx.node_id.to_string(),
                env.src.clone(),
                0,
                "hop_limit_exceeded".to_string(),
                vec!["hop limit exceeded".to_string()],
            );
            return Action::Reply { envelope: reject };
        }
        env.hop_limit = env.hop_limit.saturating_sub(1);
        if let Some(next_hop) = ctx.routes.next_hop(&env.dst) {
            return Action::Forward {
                next_hop: next_hop.to_string(),
                envelope: env,
            };
        }
        let reject = build_task_rejected(
            env.trace_id.clone(),
            ctx.node_id.to_string(),
            env.src.clone(),
            env.hop_limit,
            "no_route".to_string(),
            vec!["no route to destination".to_string()],
        );
        return Action::Reply { envelope: reject };
    }

    if env.msg_type != MSG_TASK_REQUEST {
        return Action::Drop;
    }

    let task = match env.payload.clone() {
        Payload::TaskRequest(task) => task,
        _ => return Action::Drop,
    };

    let mut details: Vec<String> = Vec::new();

    if task.command.len() > MAX_COMMAND_LEN || task.args.len() > MAX_ARGS_LEN {
        details.push("command or args too long".to_string());
    }

    if details.is_empty() {
        if let Err(mut issues) = ctx.verifier.verify(
            &task.token,
            &task.commander_pubkey,
            ctx.node_id,
            &task.command,
            now,
            ctx.revoked,
            ctx.commander_pubkey,
        ) {
            details.append(&mut issues);
        }
    }

    if details.is_empty() {
        if !ctx.replay.check_and_add(&task.token.token_id) {
            details.push(DETAIL_REPLAY.to_string());
        }
    }

    if !details.is_empty() {
        let reject = build_task_rejected(
            env.trace_id.clone(),
            ctx.node_id.to_string(),
            task.reply_to.clone(),
            env.hop_limit,
            "validation_failed".to_string(),
            details,
        );
        return Action::Reply { envelope: reject };
    }

    Action::Execute {
        task,
        envelope: env,
    }
}

pub fn process_relay_request<S: Signer>(
    request: &RelayRequest,
    responder_id: &str,
    ack_id: String,
    timestamp: u64,
    signer: &S,
) -> Result<RelayAck, RelayError> {
    validate_relay_request(request)?;

    let mut ack = RelayAck {
        alg: request.alg,
        session_id: request.session_id.clone(),
        request_id: request.request_id.clone(),
        ack_id,
        responder: responder_id.to_string(),
        accepted: true,
        timestamp,
        payload_digest: request.payload_digest,
        relayer_pubkey: Vec::new(),
        signature: Vec::new(),
    };

    sign_relay_ack(&mut ack, signer)?;
    Ok(ack)
}

pub fn emit_relay_receipt<S: Signer>(
    request: &RelayRequest,
    ack: Option<&RelayAck>,
    relay_node_id: &str,
    receipt_id: String,
    timestamp: u64,
    signer: &S,
) -> Result<Option<RelayReceipt>, RelayError> {
    let Some(ack) = ack else {
        return Ok(None);
    };

    if validate_relay_ack(ack).is_err() {
        return Ok(None);
    }

    if !ack.accepted || !relay_ack_matches_request(request, ack) {
        return Ok(None);
    }

    let mut receipt = RelayReceipt {
        alg: request.alg,
        session_id: request.session_id.clone(),
        request_id: request.request_id.clone(),
        ack_id: ack.ack_id.clone(),
        receipt_id,
        relayer: relay_node_id.to_string(),
        counterparty_id: ack.responder.clone(),
        delivered: true,
        timestamp,
        payload_digest: request.payload_digest,
        relay_pubkey: Vec::new(),
        signature: Vec::new(),
    };

    sign_relay_receipt(&mut receipt, signer)?;
    Ok(Some(receipt))
}

pub fn build_result_envelope(
    trace_id: Vec<u8>,
    src: String,
    dst: String,
    hop_limit: u8,
    status: u8,
    output_digest: Vec<u8>,
    duration_ms: u32,
) -> Envelope {
    let result = TaskResult {
        status,
        output_digest,
        telemetry: scrap_core_lite::Telemetry {
            duration_ms,
            node_id: src.clone(),
        },
    };
    scrap_core_lite::build_task_result(trace_id, src, dst, hop_limit, result)
}

pub fn parse_command(task: &TaskRequest) -> Option<(&str, u64)> {
    let cmd = task.command.as_str();
    if cmd == "demo.hash" || cmd == "demo.sleep" {
        let arg = task.args.parse::<u64>().ok()?;
        return Some((cmd, arg));
    }
    None
}

pub fn simple_digest(input: u64) -> Vec<u8> {
    let mut acc = input ^ 0xA5A5_A5A5_A5A5_A5A5u64;
    let mut out = Vec::with_capacity(32);
    for _ in 0..4 {
        acc = acc.wrapping_mul(6364136223846793005).wrapping_add(1);
        out.extend_from_slice(&acc.to_be_bytes());
    }
    out
}

pub fn validate_node_id(node_id: &str) -> bool {
    !node_id.is_empty() && node_id.len() <= MAX_NODE_ID_LEN
}

pub fn validate_token_subject(token: &Token) -> bool {
    !token.subject.is_empty() && token.subject.len() <= MAX_NODE_ID_LEN
}
#[cfg(test)]
mod relay_flow_tests {
    use super::*;
    use scrap_core_lite::relay::{
        sign_relay_request, validate_relay_receipt, RelayAlgorithm, RelayRequest, Secp256k1Signer,
    };

    fn signer(byte: u8) -> Secp256k1Signer {
        let privkey = [byte; 32];
        Secp256k1Signer::from_private_key(&privkey).unwrap()
    }

    fn request_fixture() -> RelayRequest {
        RelayRequest {
            alg: RelayAlgorithm::Secp256k1,
            session_id: "sess-e2e-01".to_string(),
            request_id: "req-e2e-01".to_string(),
            src: "CTRL".to_string(),
            dst: "NODE-02".to_string(),
            timestamp: 1_705_330_000,
            payload_digest: [7u8; 32],
            requester_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn end_to_end_relay_flow_receipt_validates() {
        let controller = signer(1);
        let node01 = signer(2);
        let node02 = signer(3);

        let mut request = request_fixture();
        sign_relay_request(&mut request, &controller).unwrap();

        let ack = process_relay_request(
            &request,
            "NODE-02",
            "ack-e2e-01".to_string(),
            1_705_330_010,
            &node02,
        )
        .unwrap();

        let receipt = emit_relay_receipt(
            &request,
            Some(&ack),
            "NODE-01",
            "rcpt-e2e-01".to_string(),
            1_705_330_020,
            &node01,
        )
        .unwrap()
        .expect("receipt expected for valid ack");

        validate_relay_receipt(&receipt).unwrap();
    }

    #[test]
    fn missing_ack_no_success_receipt() {
        let controller = signer(1);
        let node01 = signer(2);

        let mut request = request_fixture();
        sign_relay_request(&mut request, &controller).unwrap();

        let receipt = emit_relay_receipt(
            &request,
            None,
            "NODE-01",
            "rcpt-missing-ack".to_string(),
            1_705_330_030,
            &node01,
        )
        .unwrap();

        assert!(receipt.is_none());
    }

    #[test]
    fn invalid_ack_no_success_receipt() {
        let controller = signer(1);
        let node01 = signer(2);
        let node02 = signer(3);

        let mut request = request_fixture();
        sign_relay_request(&mut request, &controller).unwrap();

        let mut ack = process_relay_request(
            &request,
            "NODE-02",
            "ack-invalid-01".to_string(),
            1_705_330_040,
            &node02,
        )
        .unwrap();

        ack.signature[0] ^= 0x55;

        let receipt = emit_relay_receipt(
            &request,
            Some(&ack),
            "NODE-01",
            "rcpt-invalid-ack".to_string(),
            1_705_330_050,
            &node01,
        )
        .unwrap();

        assert!(receipt.is_none());
    }
}
