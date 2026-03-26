use clap::Parser;
use scrap_core_lite::relay::{decode_relay_receipt, validate_relay_receipt};
use scrap_linux_udp::hex_decode;
use serde_json::json;
use std::fs;
use std::process;

const EXIT_OK: i32 = 0;
const EXIT_SIGNATURE_FAILED: i32 = 1;
const EXIT_INPUT_ERROR: i32 = 2;
const EXIT_EXPECTATION_FAILED: i32 = 3;

#[derive(Parser, Debug)]
#[command(
    name = "verify_relay_receipt",
    about = "Verify a Satlyt relay receipt (.cbor) and optional expected fields"
)]
struct Args {
    #[arg(value_name = "RECEIPT_CBOR")]
    receipt_path: String,

    #[arg(long)]
    expected_session_id: Option<String>,

    #[arg(long)]
    expected_request_id: Option<String>,

    #[arg(long)]
    expected_relayer: Option<String>,

    #[arg(long)]
    expected_counterparty: Option<String>,

    #[arg(long)]
    expected_payload_digest_hex: Option<String>,
}

fn fail_with(code: i32, message: &str) -> ! {
    eprintln!("{message}");
    process::exit(code);
}

fn main() {
    let args = Args::parse();

    let bytes = match fs::read(&args.receipt_path) {
        Ok(bytes) => bytes,
        Err(err) => fail_with(
            EXIT_INPUT_ERROR,
            &format!("failed to read receipt '{}': {err}", args.receipt_path),
        ),
    };

    let receipt = match decode_relay_receipt(&bytes) {
        Ok(receipt) => receipt,
        Err(err) => fail_with(
            EXIT_INPUT_ERROR,
            &format!("failed to decode relay receipt CBOR: {err}"),
        ),
    };

    if let Err(err) = validate_relay_receipt(&receipt) {
        fail_with(
            EXIT_SIGNATURE_FAILED,
            &format!("relay receipt signature verification failed: {err}"),
        );
    }

    if let Some(expected) = args.expected_session_id.as_deref() {
        if receipt.session_id != expected {
            fail_with(
                EXIT_EXPECTATION_FAILED,
                &format!(
                    "receipt session_id mismatch: expected '{}', got '{}'",
                    expected, receipt.session_id
                ),
            );
        }
    }
    if let Some(expected) = args.expected_request_id.as_deref() {
        if receipt.request_id != expected {
            fail_with(
                EXIT_EXPECTATION_FAILED,
                &format!(
                    "receipt request_id mismatch: expected '{}', got '{}'",
                    expected, receipt.request_id
                ),
            );
        }
    }
    if let Some(expected) = args.expected_relayer.as_deref() {
        if receipt.relayer != expected {
            fail_with(
                EXIT_EXPECTATION_FAILED,
                &format!(
                    "receipt relayer mismatch: expected '{}', got '{}'",
                    expected, receipt.relayer
                ),
            );
        }
    }
    if let Some(expected) = args.expected_counterparty.as_deref() {
        if receipt.counterparty_id != expected {
            fail_with(
                EXIT_EXPECTATION_FAILED,
                &format!(
                    "receipt counterparty mismatch: expected '{}', got '{}'",
                    expected, receipt.counterparty_id
                ),
            );
        }
    }
    if let Some(expected_hex) = args.expected_payload_digest_hex.as_deref() {
        let expected = match hex_decode(expected_hex) {
            Some(bytes) if bytes.len() == receipt.payload_digest.len() => bytes,
            Some(bytes) => fail_with(
                EXIT_INPUT_ERROR,
                &format!(
                    "expected_payload_digest_hex has invalid length: expected {}, got {}",
                    receipt.payload_digest.len(),
                    bytes.len()
                ),
            ),
            None => fail_with(
                EXIT_INPUT_ERROR,
                "expected_payload_digest_hex is not valid lowercase/uppercase hex",
            ),
        };

        if receipt.payload_digest.as_slice() != expected.as_slice() {
            fail_with(
                EXIT_EXPECTATION_FAILED,
                &format!(
                    "receipt payload_digest mismatch: expected '{}', got '{}'",
                    expected_hex,
                    scrap_linux_udp::hex_encode(&receipt.payload_digest)
                ),
            );
        }
    }

    println!(
        "{}",
        json!({
            "status": "ok",
            "message": "relay receipt signature and requested expectations verified",
            "session_id": receipt.session_id,
            "request_id": receipt.request_id,
            "receipt_id": receipt.receipt_id,
            "relayer": receipt.relayer,
            "counterparty_id": receipt.counterparty_id,
            "payload_digest_hex": scrap_linux_udp::hex_encode(&receipt.payload_digest),
        })
    );
    process::exit(EXIT_OK);
}
