use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::fmt;

use minicbor::{decode::Decoder, encode::Encoder};
use secp256k1::{Message, PublicKey as SecpPublicKey, Secp256k1, SecretKey};
use sha2::{Digest, Sha256};

pub const RELAY_REQUEST_DOMAIN: &str = "SCRAP/relay_request/v1";
pub const RELAY_ACK_DOMAIN: &str = "SCRAP/relay_ack/v1";
pub const RELAY_RECEIPT_DOMAIN: &str = "SCRAP/relay_receipt/v1";

pub const RELAY_DIGEST_LEN: usize = 32;
pub const RELAY_PUBKEY_LEN: usize = 33;
pub const RELAY_SIGNATURE_LEN: usize = 64;

const KEY_ALG: u8 = 0;
const KEY_SESSION_ID: u8 = 1;
const KEY_REQUEST_ID: u8 = 2;
const KEY_SRC: u8 = 3;
const KEY_DST: u8 = 4;
const KEY_TIMESTAMP: u8 = 5;
const KEY_PAYLOAD_DIGEST: u8 = 6;
const KEY_PUBKEY: u8 = 7;
const KEY_SIGNATURE: u8 = 8;

const KEY_ACK_ID: u8 = 3;
const KEY_RESPONDER: u8 = 4;
const KEY_ACCEPTED: u8 = 5;
const KEY_ACK_TIMESTAMP: u8 = 6;
const KEY_ACK_DIGEST: u8 = 7;
const KEY_ACK_PUBKEY: u8 = 8;
const KEY_ACK_SIGNATURE: u8 = 9;

const KEY_RECEIPT_ID: u8 = 4;
const KEY_RELAYER: u8 = 5;
const KEY_DELIVERED: u8 = 6;
const KEY_RECEIPT_TIMESTAMP: u8 = 7;
const KEY_RECEIPT_DIGEST: u8 = 8;
const KEY_RECEIPT_PUBKEY: u8 = 9;
const KEY_RECEIPT_SIGNATURE: u8 = 10;
const KEY_COUNTERPARTY: u8 = 11;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RelayAlgorithm {
    Secp256k1,
    Ed25519Legacy,
}

impl RelayAlgorithm {
    pub fn as_str(self) -> &'static str {
        match self {
            RelayAlgorithm::Secp256k1 => "ES256K",
            RelayAlgorithm::Ed25519Legacy => "Ed25519",
        }
    }

    pub fn from_str(value: &str) -> Result<Self, RelayError> {
        match value {
            "ES256K" => Ok(RelayAlgorithm::Secp256k1),
            "Ed25519" => Ok(RelayAlgorithm::Ed25519Legacy),
            _ => Err(RelayError::UnsupportedAlgorithm(value.to_string())),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayRequest {
    pub alg: RelayAlgorithm,
    pub session_id: String,
    pub request_id: String,
    pub src: String,
    pub dst: String,
    pub timestamp: u64,
    pub payload_digest: [u8; RELAY_DIGEST_LEN],
    pub requester_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayAck {
    pub alg: RelayAlgorithm,
    pub session_id: String,
    pub request_id: String,
    pub ack_id: String,
    pub responder: String,
    pub accepted: bool,
    pub timestamp: u64,
    pub payload_digest: [u8; RELAY_DIGEST_LEN],
    pub relayer_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RelayReceipt {
    pub alg: RelayAlgorithm,
    pub session_id: String,
    pub request_id: String,
    pub ack_id: String,
    pub receipt_id: String,
    pub relayer: String,
    pub counterparty_id: String,
    pub delivered: bool,
    pub timestamp: u64,
    pub payload_digest: [u8; RELAY_DIGEST_LEN],
    pub relay_pubkey: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    CborEncode(String),
    CborDecode(String),
    MissingField(&'static str),
    InvalidHashLength { expected: usize, got: usize },
    InvalidPublicKey,
    InvalidSignature,
    VerificationFailed,
    UnsupportedAlgorithm(String),
}

impl fmt::Display for RelayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            RelayError::CborEncode(msg) => write!(f, "CBOR encode error: {msg}"),
            RelayError::CborDecode(msg) => write!(f, "CBOR decode error: {msg}"),
            RelayError::MissingField(field) => write!(f, "missing field: {field}"),
            RelayError::InvalidHashLength { expected, got } => {
                write!(f, "invalid hash length: expected {expected}, got {got}")
            }
            RelayError::InvalidPublicKey => write!(f, "invalid public key"),
            RelayError::InvalidSignature => write!(f, "invalid signature"),
            RelayError::VerificationFailed => write!(f, "signature verification failed"),
            RelayError::UnsupportedAlgorithm(alg) => write!(f, "unsupported algorithm: {alg}"),
        }
    }
}

pub trait Signer {
    fn algorithm(&self) -> RelayAlgorithm;
    fn public_key_bytes(&self) -> Vec<u8>;
    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RelayError>;
}

pub trait Verifier {
    fn algorithm(&self) -> RelayAlgorithm;
    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, RelayError>;
}

pub struct Secp256k1Signer {
    secret_key: SecretKey,
}

impl Secp256k1Signer {
    pub fn from_private_key(private_key: &[u8]) -> Result<Self, RelayError> {
        let secret_key =
            SecretKey::from_slice(private_key).map_err(|_| RelayError::InvalidSignature)?;
        Ok(Self { secret_key })
    }
}

impl Signer for Secp256k1Signer {
    fn algorithm(&self) -> RelayAlgorithm {
        RelayAlgorithm::Secp256k1
    }

    fn public_key_bytes(&self) -> Vec<u8> {
        let secp = Secp256k1::new();
        let public_key = SecpPublicKey::from_secret_key(&secp, &self.secret_key);
        public_key.serialize().to_vec()
    }

    fn sign(&self, message: &[u8]) -> Result<Vec<u8>, RelayError> {
        let secp = Secp256k1::new();
        let hash = sha256(message);
        let msg = Message::from_digest(hash);
        let sig = secp.sign_ecdsa(&msg, &self.secret_key);
        Ok(sig.serialize_compact().to_vec())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Secp256k1Verifier;

impl Verifier for Secp256k1Verifier {
    fn algorithm(&self) -> RelayAlgorithm {
        RelayAlgorithm::Secp256k1
    }

    fn verify(
        &self,
        public_key: &[u8],
        message: &[u8],
        signature: &[u8],
    ) -> Result<bool, RelayError> {
        verify_compact_signature(public_key, message, signature)
    }
}

pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn verify_compact_signature(
    public_key: &[u8],
    message: &[u8],
    signature: &[u8],
) -> Result<bool, RelayError> {
    let secp = Secp256k1::new();
    let pubkey = SecpPublicKey::from_slice(public_key).map_err(|_| RelayError::InvalidPublicKey)?;
    let sig = secp256k1::ecdsa::Signature::from_compact(signature)
        .map_err(|_| RelayError::InvalidSignature)?;
    let hash = sha256(message);
    let msg = Message::from_digest(hash);
    Ok(secp.verify_ecdsa(&msg, &sig, &pubkey).is_ok())
}

fn encode_err(err: minicbor::encode::Error<core::convert::Infallible>) -> RelayError {
    RelayError::CborEncode(alloc::format!("{err}"))
}

fn decode_err(err: minicbor::decode::Error) -> RelayError {
    RelayError::CborDecode(alloc::format!("{err}"))
}

fn ensure_secp_algorithm(alg: RelayAlgorithm) -> Result<(), RelayError> {
    if alg != RelayAlgorithm::Secp256k1 {
        return Err(RelayError::UnsupportedAlgorithm(alg.as_str().to_string()));
    }
    Ok(())
}

fn ensure_pubkey(pubkey: &[u8]) -> Result<(), RelayError> {
    if pubkey.len() != RELAY_PUBKEY_LEN {
        return Err(RelayError::InvalidPublicKey);
    }
    Ok(())
}

fn ensure_signature(signature: &[u8]) -> Result<(), RelayError> {
    if signature.len() != RELAY_SIGNATURE_LEN {
        return Err(RelayError::InvalidSignature);
    }
    Ok(())
}

fn domain_wrap(domain: &str, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + domain.len() + payload.len());
    out.extend_from_slice(&(domain.len() as u32).to_be_bytes());
    out.extend_from_slice(domain.as_bytes());
    out.extend_from_slice(payload);
    out
}
fn encode_request_signing_payload(
    request: &RelayRequest,
    out: &mut Vec<u8>,
) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(8).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(request.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&request.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&request.request_id).map_err(encode_err)?;
    enc.u8(KEY_SRC).map_err(encode_err)?;
    enc.str(&request.src).map_err(encode_err)?;
    enc.u8(KEY_DST).map_err(encode_err)?;
    enc.str(&request.dst).map_err(encode_err)?;
    enc.u8(KEY_TIMESTAMP).map_err(encode_err)?;
    enc.u64(request.timestamp).map_err(encode_err)?;
    enc.u8(KEY_PAYLOAD_DIGEST).map_err(encode_err)?;
    enc.bytes(&request.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_PUBKEY).map_err(encode_err)?;
    enc.bytes(&request.requester_pubkey).map_err(encode_err)?;
    Ok(())
}

fn request_signing_message_with_domain(
    request: &RelayRequest,
    domain: &str,
) -> Result<Vec<u8>, RelayError> {
    let mut payload = Vec::new();
    encode_request_signing_payload(request, &mut payload)?;
    Ok(domain_wrap(domain, &payload))
}

fn request_signing_message(request: &RelayRequest) -> Result<Vec<u8>, RelayError> {
    request_signing_message_with_domain(request, RELAY_REQUEST_DOMAIN)
}

fn encode_ack_signing_payload(ack: &RelayAck, out: &mut Vec<u8>) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(9).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(ack.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&ack.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&ack.request_id).map_err(encode_err)?;
    enc.u8(KEY_ACK_ID).map_err(encode_err)?;
    enc.str(&ack.ack_id).map_err(encode_err)?;
    enc.u8(KEY_RESPONDER).map_err(encode_err)?;
    enc.str(&ack.responder).map_err(encode_err)?;
    enc.u8(KEY_ACCEPTED).map_err(encode_err)?;
    enc.bool(ack.accepted).map_err(encode_err)?;
    enc.u8(KEY_ACK_TIMESTAMP).map_err(encode_err)?;
    enc.u64(ack.timestamp).map_err(encode_err)?;
    enc.u8(KEY_ACK_DIGEST).map_err(encode_err)?;
    enc.bytes(&ack.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_ACK_PUBKEY).map_err(encode_err)?;
    enc.bytes(&ack.relayer_pubkey).map_err(encode_err)?;
    Ok(())
}

fn ack_signing_message(ack: &RelayAck) -> Result<Vec<u8>, RelayError> {
    let mut payload = Vec::new();
    encode_ack_signing_payload(ack, &mut payload)?;
    Ok(domain_wrap(RELAY_ACK_DOMAIN, &payload))
}

fn encode_receipt_signing_payload(
    receipt: &RelayReceipt,
    out: &mut Vec<u8>,
) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(11).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(receipt.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&receipt.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&receipt.request_id).map_err(encode_err)?;
    enc.u8(KEY_ACK_ID).map_err(encode_err)?;
    enc.str(&receipt.ack_id).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_ID).map_err(encode_err)?;
    enc.str(&receipt.receipt_id).map_err(encode_err)?;
    enc.u8(KEY_RELAYER).map_err(encode_err)?;
    enc.str(&receipt.relayer).map_err(encode_err)?;
    enc.u8(KEY_COUNTERPARTY).map_err(encode_err)?;
    enc.str(&receipt.counterparty_id).map_err(encode_err)?;
    enc.u8(KEY_DELIVERED).map_err(encode_err)?;
    enc.bool(receipt.delivered).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_TIMESTAMP).map_err(encode_err)?;
    enc.u64(receipt.timestamp).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_DIGEST).map_err(encode_err)?;
    enc.bytes(&receipt.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_PUBKEY).map_err(encode_err)?;
    enc.bytes(&receipt.relay_pubkey).map_err(encode_err)?;
    Ok(())
}

fn receipt_signing_message(receipt: &RelayReceipt) -> Result<Vec<u8>, RelayError> {
    let mut payload = Vec::new();
    encode_receipt_signing_payload(receipt, &mut payload)?;
    Ok(domain_wrap(RELAY_RECEIPT_DOMAIN, &payload))
}

pub fn relay_ack_matches_request(request: &RelayRequest, ack: &RelayAck) -> bool {
    request.session_id == ack.session_id
        && request.request_id == ack.request_id
        && request.payload_digest == ack.payload_digest
}

pub fn sign_relay_request(
    request: &mut RelayRequest,
    signer: &dyn Signer,
) -> Result<(), RelayError> {
    ensure_secp_algorithm(signer.algorithm())?;
    request.alg = RelayAlgorithm::Secp256k1;
    request.requester_pubkey = signer.public_key_bytes();
    ensure_pubkey(&request.requester_pubkey)?;
    let message = request_signing_message(request)?;
    request.signature = signer.sign(&message)?;
    ensure_signature(&request.signature)?;
    Ok(())
}

pub fn sign_relay_ack(ack: &mut RelayAck, signer: &dyn Signer) -> Result<(), RelayError> {
    ensure_secp_algorithm(signer.algorithm())?;
    ack.alg = RelayAlgorithm::Secp256k1;
    ack.relayer_pubkey = signer.public_key_bytes();
    ensure_pubkey(&ack.relayer_pubkey)?;
    let message = ack_signing_message(ack)?;
    ack.signature = signer.sign(&message)?;
    ensure_signature(&ack.signature)?;
    Ok(())
}

pub fn sign_relay_receipt(
    receipt: &mut RelayReceipt,
    signer: &dyn Signer,
) -> Result<(), RelayError> {
    ensure_secp_algorithm(signer.algorithm())?;
    receipt.alg = RelayAlgorithm::Secp256k1;
    receipt.relay_pubkey = signer.public_key_bytes();
    ensure_pubkey(&receipt.relay_pubkey)?;
    let message = receipt_signing_message(receipt)?;
    receipt.signature = signer.sign(&message)?;
    ensure_signature(&receipt.signature)?;
    Ok(())
}

pub fn validate_relay_request(request: &RelayRequest) -> Result<(), RelayError> {
    validate_relay_request_with_verifier(request, &Secp256k1Verifier)
}

pub fn validate_relay_request_with_verifier(
    request: &RelayRequest,
    verifier: &dyn Verifier,
) -> Result<(), RelayError> {
    ensure_secp_algorithm(request.alg)?;
    ensure_pubkey(&request.requester_pubkey)?;
    ensure_signature(&request.signature)?;
    let message = request_signing_message(request)?;
    let valid = verifier.verify(&request.requester_pubkey, &message, &request.signature)?;
    if !valid {
        return Err(RelayError::VerificationFailed);
    }
    Ok(())
}

pub fn validate_relay_ack(ack: &RelayAck) -> Result<(), RelayError> {
    validate_relay_ack_with_verifier(ack, &Secp256k1Verifier)
}

pub fn validate_relay_ack_with_verifier(
    ack: &RelayAck,
    verifier: &dyn Verifier,
) -> Result<(), RelayError> {
    ensure_secp_algorithm(ack.alg)?;
    ensure_pubkey(&ack.relayer_pubkey)?;
    ensure_signature(&ack.signature)?;
    let message = ack_signing_message(ack)?;
    let valid = verifier.verify(&ack.relayer_pubkey, &message, &ack.signature)?;
    if !valid {
        return Err(RelayError::VerificationFailed);
    }
    Ok(())
}

pub fn validate_relay_receipt(receipt: &RelayReceipt) -> Result<(), RelayError> {
    validate_relay_receipt_with_verifier(receipt, &Secp256k1Verifier)
}

pub fn validate_relay_receipt_with_verifier(
    receipt: &RelayReceipt,
    verifier: &dyn Verifier,
) -> Result<(), RelayError> {
    ensure_secp_algorithm(receipt.alg)?;
    ensure_pubkey(&receipt.relay_pubkey)?;
    ensure_signature(&receipt.signature)?;
    let message = receipt_signing_message(receipt)?;
    let valid = verifier.verify(&receipt.relay_pubkey, &message, &receipt.signature)?;
    if !valid {
        return Err(RelayError::VerificationFailed);
    }
    Ok(())
}
pub fn encode_relay_request(request: &RelayRequest, out: &mut Vec<u8>) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(9).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(request.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&request.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&request.request_id).map_err(encode_err)?;
    enc.u8(KEY_SRC).map_err(encode_err)?;
    enc.str(&request.src).map_err(encode_err)?;
    enc.u8(KEY_DST).map_err(encode_err)?;
    enc.str(&request.dst).map_err(encode_err)?;
    enc.u8(KEY_TIMESTAMP).map_err(encode_err)?;
    enc.u64(request.timestamp).map_err(encode_err)?;
    enc.u8(KEY_PAYLOAD_DIGEST).map_err(encode_err)?;
    enc.bytes(&request.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_PUBKEY).map_err(encode_err)?;
    enc.bytes(&request.requester_pubkey).map_err(encode_err)?;
    enc.u8(KEY_SIGNATURE).map_err(encode_err)?;
    enc.bytes(&request.signature).map_err(encode_err)?;
    Ok(())
}

pub fn decode_relay_request(data: &[u8]) -> Result<RelayRequest, RelayError> {
    let mut dec = Decoder::new(data);
    let len = dec.map().map_err(decode_err)?.unwrap_or(0);

    let mut alg = None;
    let mut session_id = None;
    let mut request_id = None;
    let mut src = None;
    let mut dst = None;
    let mut timestamp = None;
    let mut payload_digest = None;
    let mut requester_pubkey = None;
    let mut signature = None;

    for _ in 0..len {
        let key = dec.u8().map_err(decode_err)?;
        match key {
            KEY_ALG => {
                let value = dec.str().map_err(decode_err)?;
                alg = Some(RelayAlgorithm::from_str(value)?);
            }
            KEY_SESSION_ID => session_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_REQUEST_ID => request_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_SRC => src = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_DST => dst = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_TIMESTAMP => timestamp = Some(dec.u64().map_err(decode_err)?),
            KEY_PAYLOAD_DIGEST => payload_digest = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_PUBKEY => requester_pubkey = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_SIGNATURE => signature = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            _ => dec.skip().map_err(decode_err)?,
        }
    }

    let digest_vec = payload_digest.ok_or(RelayError::MissingField("payload_digest"))?;
    if digest_vec.len() != RELAY_DIGEST_LEN {
        return Err(RelayError::InvalidHashLength {
            expected: RELAY_DIGEST_LEN,
            got: digest_vec.len(),
        });
    }

    let mut digest = [0u8; RELAY_DIGEST_LEN];
    digest.copy_from_slice(&digest_vec);

    Ok(RelayRequest {
        alg: alg.ok_or(RelayError::MissingField("alg"))?,
        session_id: session_id.ok_or(RelayError::MissingField("session_id"))?,
        request_id: request_id.ok_or(RelayError::MissingField("request_id"))?,
        src: src.ok_or(RelayError::MissingField("src"))?,
        dst: dst.ok_or(RelayError::MissingField("dst"))?,
        timestamp: timestamp.ok_or(RelayError::MissingField("timestamp"))?,
        payload_digest: digest,
        requester_pubkey: requester_pubkey.ok_or(RelayError::MissingField("requester_pubkey"))?,
        signature: signature.ok_or(RelayError::MissingField("signature"))?,
    })
}

pub fn encode_relay_ack(ack: &RelayAck, out: &mut Vec<u8>) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(10).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(ack.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&ack.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&ack.request_id).map_err(encode_err)?;
    enc.u8(KEY_ACK_ID).map_err(encode_err)?;
    enc.str(&ack.ack_id).map_err(encode_err)?;
    enc.u8(KEY_RESPONDER).map_err(encode_err)?;
    enc.str(&ack.responder).map_err(encode_err)?;
    enc.u8(KEY_ACCEPTED).map_err(encode_err)?;
    enc.bool(ack.accepted).map_err(encode_err)?;
    enc.u8(KEY_ACK_TIMESTAMP).map_err(encode_err)?;
    enc.u64(ack.timestamp).map_err(encode_err)?;
    enc.u8(KEY_ACK_DIGEST).map_err(encode_err)?;
    enc.bytes(&ack.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_ACK_PUBKEY).map_err(encode_err)?;
    enc.bytes(&ack.relayer_pubkey).map_err(encode_err)?;
    enc.u8(KEY_ACK_SIGNATURE).map_err(encode_err)?;
    enc.bytes(&ack.signature).map_err(encode_err)?;
    Ok(())
}

pub fn decode_relay_ack(data: &[u8]) -> Result<RelayAck, RelayError> {
    let mut dec = Decoder::new(data);
    let len = dec.map().map_err(decode_err)?.unwrap_or(0);

    let mut alg = None;
    let mut session_id = None;
    let mut request_id = None;
    let mut ack_id = None;
    let mut responder = None;
    let mut accepted = None;
    let mut timestamp = None;
    let mut payload_digest = None;
    let mut relayer_pubkey = None;
    let mut signature = None;

    for _ in 0..len {
        let key = dec.u8().map_err(decode_err)?;
        match key {
            KEY_ALG => {
                let value = dec.str().map_err(decode_err)?;
                alg = Some(RelayAlgorithm::from_str(value)?);
            }
            KEY_SESSION_ID => session_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_REQUEST_ID => request_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_ACK_ID => ack_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_RESPONDER => responder = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_ACCEPTED => accepted = Some(dec.bool().map_err(decode_err)?),
            KEY_ACK_TIMESTAMP => timestamp = Some(dec.u64().map_err(decode_err)?),
            KEY_ACK_DIGEST => payload_digest = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_ACK_PUBKEY => relayer_pubkey = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_ACK_SIGNATURE => signature = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            _ => dec.skip().map_err(decode_err)?,
        }
    }

    let digest_vec = payload_digest.ok_or(RelayError::MissingField("payload_digest"))?;
    if digest_vec.len() != RELAY_DIGEST_LEN {
        return Err(RelayError::InvalidHashLength {
            expected: RELAY_DIGEST_LEN,
            got: digest_vec.len(),
        });
    }

    let mut digest = [0u8; RELAY_DIGEST_LEN];
    digest.copy_from_slice(&digest_vec);

    Ok(RelayAck {
        alg: alg.ok_or(RelayError::MissingField("alg"))?,
        session_id: session_id.ok_or(RelayError::MissingField("session_id"))?,
        request_id: request_id.ok_or(RelayError::MissingField("request_id"))?,
        ack_id: ack_id.ok_or(RelayError::MissingField("ack_id"))?,
        responder: responder.ok_or(RelayError::MissingField("responder"))?,
        accepted: accepted.ok_or(RelayError::MissingField("accepted"))?,
        timestamp: timestamp.ok_or(RelayError::MissingField("timestamp"))?,
        payload_digest: digest,
        relayer_pubkey: relayer_pubkey.ok_or(RelayError::MissingField("relayer_pubkey"))?,
        signature: signature.ok_or(RelayError::MissingField("signature"))?,
    })
}

pub fn encode_relay_receipt(receipt: &RelayReceipt, out: &mut Vec<u8>) -> Result<(), RelayError> {
    let mut enc = Encoder::new(out);
    enc.map(12).map_err(encode_err)?;
    enc.u8(KEY_ALG).map_err(encode_err)?;
    enc.str(receipt.alg.as_str()).map_err(encode_err)?;
    enc.u8(KEY_SESSION_ID).map_err(encode_err)?;
    enc.str(&receipt.session_id).map_err(encode_err)?;
    enc.u8(KEY_REQUEST_ID).map_err(encode_err)?;
    enc.str(&receipt.request_id).map_err(encode_err)?;
    enc.u8(KEY_ACK_ID).map_err(encode_err)?;
    enc.str(&receipt.ack_id).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_ID).map_err(encode_err)?;
    enc.str(&receipt.receipt_id).map_err(encode_err)?;
    enc.u8(KEY_RELAYER).map_err(encode_err)?;
    enc.str(&receipt.relayer).map_err(encode_err)?;
    enc.u8(KEY_COUNTERPARTY).map_err(encode_err)?;
    enc.str(&receipt.counterparty_id).map_err(encode_err)?;
    enc.u8(KEY_DELIVERED).map_err(encode_err)?;
    enc.bool(receipt.delivered).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_TIMESTAMP).map_err(encode_err)?;
    enc.u64(receipt.timestamp).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_DIGEST).map_err(encode_err)?;
    enc.bytes(&receipt.payload_digest).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_PUBKEY).map_err(encode_err)?;
    enc.bytes(&receipt.relay_pubkey).map_err(encode_err)?;
    enc.u8(KEY_RECEIPT_SIGNATURE).map_err(encode_err)?;
    enc.bytes(&receipt.signature).map_err(encode_err)?;
    Ok(())
}

pub fn decode_relay_receipt(data: &[u8]) -> Result<RelayReceipt, RelayError> {
    let mut dec = Decoder::new(data);
    let len = dec.map().map_err(decode_err)?.unwrap_or(0);

    let mut alg = None;
    let mut session_id = None;
    let mut request_id = None;
    let mut ack_id = None;
    let mut receipt_id = None;
    let mut relayer = None;
    let mut counterparty_id = None;
    let mut delivered = None;
    let mut timestamp = None;
    let mut payload_digest = None;
    let mut relay_pubkey = None;
    let mut signature = None;

    for _ in 0..len {
        let key = dec.u8().map_err(decode_err)?;
        match key {
            KEY_ALG => {
                let value = dec.str().map_err(decode_err)?;
                alg = Some(RelayAlgorithm::from_str(value)?);
            }
            KEY_SESSION_ID => session_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_REQUEST_ID => request_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_ACK_ID => ack_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_RECEIPT_ID => receipt_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_RELAYER => relayer = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_COUNTERPARTY => counterparty_id = Some(dec.str().map_err(decode_err)?.to_string()),
            KEY_DELIVERED => delivered = Some(dec.bool().map_err(decode_err)?),
            KEY_RECEIPT_TIMESTAMP => timestamp = Some(dec.u64().map_err(decode_err)?),
            KEY_RECEIPT_DIGEST => payload_digest = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_RECEIPT_PUBKEY => relay_pubkey = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            KEY_RECEIPT_SIGNATURE => signature = Some(dec.bytes().map_err(decode_err)?.to_vec()),
            _ => dec.skip().map_err(decode_err)?,
        }
    }

    let digest_vec = payload_digest.ok_or(RelayError::MissingField("payload_digest"))?;
    if digest_vec.len() != RELAY_DIGEST_LEN {
        return Err(RelayError::InvalidHashLength {
            expected: RELAY_DIGEST_LEN,
            got: digest_vec.len(),
        });
    }

    let mut digest = [0u8; RELAY_DIGEST_LEN];
    digest.copy_from_slice(&digest_vec);

    Ok(RelayReceipt {
        alg: alg.ok_or(RelayError::MissingField("alg"))?,
        session_id: session_id.ok_or(RelayError::MissingField("session_id"))?,
        request_id: request_id.ok_or(RelayError::MissingField("request_id"))?,
        ack_id: ack_id.ok_or(RelayError::MissingField("ack_id"))?,
        receipt_id: receipt_id.ok_or(RelayError::MissingField("receipt_id"))?,
        relayer: relayer.ok_or(RelayError::MissingField("relayer"))?,
        counterparty_id: counterparty_id.ok_or(RelayError::MissingField("counterparty_id"))?,
        delivered: delivered.ok_or(RelayError::MissingField("delivered"))?,
        timestamp: timestamp.ok_or(RelayError::MissingField("timestamp"))?,
        payload_digest: digest,
        relay_pubkey: relay_pubkey.ok_or(RelayError::MissingField("relay_pubkey"))?,
        signature: signature.ok_or(RelayError::MissingField("signature"))?,
    })
}
#[cfg(test)]
mod tests {
    use super::*;

    fn signer_from_byte(byte: u8) -> Secp256k1Signer {
        let privkey = [byte; 32];
        Secp256k1Signer::from_private_key(&privkey).unwrap()
    }

    fn digest_from_seed(seed: u8) -> [u8; RELAY_DIGEST_LEN] {
        let mut d = [0u8; RELAY_DIGEST_LEN];
        for (idx, item) in d.iter_mut().enumerate() {
            *item = seed.wrapping_add(idx as u8);
        }
        d
    }

    fn sample_request() -> RelayRequest {
        RelayRequest {
            alg: RelayAlgorithm::Secp256k1,
            session_id: "sess-001".to_string(),
            request_id: "req-001".to_string(),
            src: "CTRL".to_string(),
            dst: "NODE-02".to_string(),
            timestamp: 1_705_320_000,
            payload_digest: digest_from_seed(9),
            requester_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    fn sample_ack() -> RelayAck {
        RelayAck {
            alg: RelayAlgorithm::Secp256k1,
            session_id: "sess-001".to_string(),
            request_id: "req-001".to_string(),
            ack_id: "ack-001".to_string(),
            responder: "NODE-02".to_string(),
            accepted: true,
            timestamp: 1_705_320_010,
            payload_digest: digest_from_seed(9),
            relayer_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    fn sample_receipt() -> RelayReceipt {
        RelayReceipt {
            alg: RelayAlgorithm::Secp256k1,
            session_id: "sess-001".to_string(),
            request_id: "req-001".to_string(),
            ack_id: "ack-001".to_string(),
            receipt_id: "rcpt-001".to_string(),
            relayer: "NODE-01".to_string(),
            counterparty_id: "NODE-02".to_string(),
            delivered: true,
            timestamp: 1_705_320_020,
            payload_digest: digest_from_seed(9),
            relay_pubkey: Vec::new(),
            signature: Vec::new(),
        }
    }

    #[test]
    fn relay_request_sign_verify() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();
        validate_relay_request(&request).unwrap();
    }

    #[test]
    fn relay_ack_sign_verify() {
        let signer = signer_from_byte(2);
        let mut ack = sample_ack();
        sign_relay_ack(&mut ack, &signer).unwrap();
        validate_relay_ack(&ack).unwrap();
    }

    #[test]
    fn relay_receipt_sign_verify() {
        let signer = signer_from_byte(3);
        let mut receipt = sample_receipt();
        sign_relay_receipt(&mut receipt, &signer).unwrap();
        validate_relay_receipt(&receipt).unwrap();
    }

    #[test]
    fn invalid_signature_rejected() {
        let signer = signer_from_byte(3);
        let mut receipt = sample_receipt();
        sign_relay_receipt(&mut receipt, &signer).unwrap();
        receipt.signature[0] ^= 0x01;
        assert!(matches!(
            validate_relay_receipt(&receipt),
            Err(RelayError::VerificationFailed) | Err(RelayError::InvalidSignature)
        ));
    }

    #[test]
    fn wrong_public_key_rejected() {
        let signer = signer_from_byte(1);
        let wrong = signer_from_byte(2);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();
        request.requester_pubkey = wrong.public_key_bytes();
        assert!(matches!(
            validate_relay_request(&request),
            Err(RelayError::VerificationFailed)
        ));
    }

    #[test]
    fn wrong_signing_domain_rejected() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        request.requester_pubkey = signer.public_key_bytes();
        let wrong_message =
            request_signing_message_with_domain(&request, RELAY_ACK_DOMAIN).unwrap();
        request.signature = signer.sign(&wrong_message).unwrap();
        assert!(matches!(
            validate_relay_request(&request),
            Err(RelayError::VerificationFailed)
        ));
    }

    #[test]
    fn altered_payload_digest_rejected() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();
        request.payload_digest[0] ^= 0x80;
        assert!(matches!(
            validate_relay_request(&request),
            Err(RelayError::VerificationFailed)
        ));
    }

    #[test]
    fn altered_request_id_rejected() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();
        request.request_id = "req-tampered".to_string();
        assert!(matches!(
            validate_relay_request(&request),
            Err(RelayError::VerificationFailed)
        ));
    }

    #[test]
    fn altered_session_id_rejected() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();
        request.session_id = "sess-tampered".to_string();
        assert!(matches!(
            validate_relay_request(&request),
            Err(RelayError::VerificationFailed)
        ));
    }

    #[test]
    fn relay_request_cbor_roundtrip() {
        let signer = signer_from_byte(1);
        let mut request = sample_request();
        sign_relay_request(&mut request, &signer).unwrap();

        let mut encoded = Vec::new();
        encode_relay_request(&request, &mut encoded).unwrap();
        let decoded = decode_relay_request(&encoded).unwrap();
        assert_eq!(request, decoded);
    }

    #[test]
    fn relay_ack_cbor_roundtrip() {
        let signer = signer_from_byte(2);
        let mut ack = sample_ack();
        sign_relay_ack(&mut ack, &signer).unwrap();

        let mut encoded = Vec::new();
        encode_relay_ack(&ack, &mut encoded).unwrap();
        let decoded = decode_relay_ack(&encoded).unwrap();
        assert_eq!(ack, decoded);
    }

    #[test]
    fn relay_receipt_cbor_roundtrip() {
        let signer = signer_from_byte(3);
        let mut receipt = sample_receipt();
        sign_relay_receipt(&mut receipt, &signer).unwrap();

        let mut encoded = Vec::new();
        encode_relay_receipt(&receipt, &mut encoded).unwrap();
        let decoded = decode_relay_receipt(&encoded).unwrap();
        assert_eq!(receipt, decoded);
    }
}
