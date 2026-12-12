//! Pinned mutual-TLS JSON-RPC transport and crash-idempotent DeFMI PQC note submission
//! state machine for `PqcMode::On` OCLOB settlement.
//!
//! Security invariants:
//! - Only `https://` endpoints with pinned server certificate SHA-256 fingerprints over
//!   mutual TLS (`SslConnector`) are accepted; plaintext `http://` is refused fail-closed.
//! - URL host/path reject CRLF and control characters; HTTP header and body reads are
//!   strictly bounded; chunked decoding checks `checked_add` and rejects trailing data.
//! - DeFMI query responses are parsed from the real VM envelope (`stateRoot`,
//!   `acceptedHeight`, `blockID`, `result`) so both normal and state-synced validators
//!   report canonical acceptance metadata.
//! - Partial submissions query `defmivm.pqcNoteLedger` `result.pending` to resume from
//!   `uploadedChunks` rather than blindly re-sending `Begin`.

use crate::edge_client::AgreedRoundExecution;
use crate::executor::RoundPlan;
use crate::network::{ClientTlsConfig, certificate_fingerprint};
use crate::pqc_settlement::{PqcRoundSettlementBundle, PqcSlotSettlement};
use defmi::avalanche::AvalancheRpcClient;
use defmi_avalanche_vm::research_pqc_notes::{BEGIN_METHOD, CHUNK_METHOD, COMMIT_METHOD};
use defmi_avalanche_vm::transaction::TransactionEnvelope;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use zkfmi_crypto::mode::DeploymentCryptoPolicy;

const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum response bytes for DeFMI RPC calls (`txStatus`, `pqcNoteReceipt`, `pqcNoteLedger`).
pub const MAX_DEFMI_RPC_RESPONSE_BYTES: usize = 2 * 1024 * 1024;
/// Maximum response bytes for a multi-slot `PqcRoundSettlementBundle` returned by the producer.
pub const MAX_PRODUCER_RESPONSE_BYTES: usize = 32 * 1024 * 1024;

/// JSON-RPC transport boundary used by `NativeMarketRuntime::settle_pqc`.
pub trait PqcDefmiRpc: Send + Sync {
    fn call(&self, method: &str, params: Value) -> Result<Value, String>;
}

/// Production provider hook invoked automatically by `NativeMarketRuntime::settle_pqc`
/// whenever a matched `PqcMode::On` round does not yet have a durable bundle in `MarketJournal`.
pub trait PqcSettlementProvider: Send + Sync {
    fn produce_round_bundle(
        &self,
        policy: &DeploymentCryptoPolicy,
        base_asset: [u8; 32],
        quote_asset: [u8; 32],
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
    ) -> Result<PqcRoundSettlementBundle, String>;
}

/// Production DeFMI JSON-RPC adapter backed by [`defmi::avalanche::AvalancheRpcClient`].
pub struct AvalanchePqcDefmiRpc {
    client: AvalancheRpcClient,
}

impl AvalanchePqcDefmiRpc {
    pub fn new(client: AvalancheRpcClient) -> Self {
        Self { client }
    }
}

impl PqcDefmiRpc for AvalanchePqcDefmiRpc {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.client.call(method, params)
    }
}

fn parse_https_endpoint(endpoint: &str) -> Result<(String, String, String), String> {
    if endpoint.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("PQC TLS endpoint contains forbidden control characters or whitespace".into());
    }
    let rest = endpoint
        .strip_prefix("https://")
        .ok_or("PQC JSON-RPC endpoint must use https:// with pinned mutual TLS")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || path.contains('?') && path.contains('#') {
        return Err("malformed PQC TLS endpoint authority or path".into());
    }
    let server_name = authority
        .rsplit_once(':')
        .map(|(h, _)| h)
        .unwrap_or(authority);
    if server_name.is_empty() {
        return Err("PQC TLS endpoint missing host".into());
    }
    Ok((authority.to_owned(), server_name.to_owned(), path.to_owned()))
}

pub(crate) fn decode_http_body(header: &str, raw_body: &[u8]) -> Result<Vec<u8>, String> {
    let is_chunked = header.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
        if let Some(cl_line) = header
            .lines()
            .find(|line| line.to_ascii_lowercase().starts_with("content-length:"))
        {
            let expected: usize = cl_line
                .split_once(':')
                .map(|(_, v)| v.trim())
                .ok_or("malformed Content-Length header")?
                .parse()
                .map_err(|_| "invalid Content-Length value")?;
            if raw_body.len() != expected {
                return Err("HTTP response body length disagrees with Content-Length".into());
            }
        }
        return Ok(raw_body.to_vec());
    }
    let mut out = Vec::new();
    let mut cursor = raw_body;
    loop {
        let line_end = cursor
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or("malformed chunked HTTP response")?;
        let size_str = std::str::from_utf8(&cursor[..line_end])
            .map_err(|_| "non-UTF8 chunk size")?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let size = usize::from_str_radix(size_str, 16)
            .map_err(|_| "invalid hex chunk size in HTTP response")?;
        cursor = &cursor[line_end + 2..];
        if size == 0 {
            if cursor != b"\r\n" {
                return Err("trailing data after terminating HTTP chunk".into());
            }
            break;
        }
        let end_with_crlf = size
            .checked_add(2)
            .ok_or("HTTP chunk size arithmetic overflow")?;
        if cursor.len() < end_with_crlf || &cursor[size..end_with_crlf] != b"\r\n" {
            return Err("truncated or malformed HTTP chunk payload".into());
        }
        out.extend_from_slice(&cursor[..size]);
        cursor = &cursor[end_with_crlf..];
    }
    Ok(out)
}

/// Pinned mutual-TLS JSON-RPC 2.0 client enforcing server certificate SHA-256 pinning
/// and strict HTTP header/body size bounds.
pub struct PinnedTlsJsonRpcClient {
    authority: String,
    server_name: String,
    path: String,
    tls: ClientTlsConfig,
    expected_cert_sha256: [u8; 32],
    timeout: Duration,
    max_response_bytes: usize,
}

impl PinnedTlsJsonRpcClient {
    pub fn new(
        endpoint: &str,
        tls: ClientTlsConfig,
        expected_cert_sha256: [u8; 32],
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self, String> {
        if expected_cert_sha256 == [0u8; 32] {
            return Err("PQC TLS JSON-RPC client requires non-zero pinned certificate digest".into());
        }
        if max_response_bytes == 0 || max_response_bytes > 64 * 1024 * 1024 {
            return Err("PQC TLS JSON-RPC response bound is out of range".into());
        }
        let (authority, server_name, path) = parse_https_endpoint(endpoint)?;
        Ok(Self {
            authority,
            server_name,
            path,
            tls,
            expected_cert_sha256,
            timeout,
            max_response_bytes,
        })
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        let body = serde_json::to_vec(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": method,
            "params": params,
        }))
        .map_err(|e| e.to_string())?;
        let tcp = TcpStream::connect(&self.authority)
            .map_err(|e| format!("failed to connect to PQC TLS endpoint {}: {e}", self.authority))?;
        tcp.set_read_timeout(Some(self.timeout))
            .and_then(|_| tcp.set_write_timeout(Some(self.timeout)))
            .map_err(|e| e.to_string())?;
        let mut tls_stream = self
            .tls
            .connector
            .connect(&self.server_name, tcp)
            .map_err(|e| format!("PQC mutual TLS handshake failed: {e}"))?;
        let peer_cert = tls_stream
            .ssl()
            .peer_certificate()
            .ok_or("PQC TLS server omitted its certificate")?;
        let peer_der = peer_cert.to_der().map_err(|e| e.to_string())?;
        if certificate_fingerprint(&peer_der) != self.expected_cert_sha256 {
            return Err("PQC TLS server certificate fingerprint does not match pinned digest".into());
        }
        let request = format!(
            "POST {} HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.path,
            self.authority,
            body.len()
        );
        tls_stream
            .write_all(request.as_bytes())
            .and_then(|_| tls_stream.write_all(&body))
            .and_then(|_| tls_stream.flush())
            .map_err(|e| format!("failed writing PQC TLS JSON-RPC request: {e}"))?;

        let max_total = MAX_HTTP_HEADER_BYTES.saturating_add(self.max_response_bytes);
        let mut raw = Vec::new();
        tls_stream
            .take((max_total as u64).saturating_add(1))
            .read_to_end(&mut raw)
            .map_err(|e| format!("failed reading PQC TLS JSON-RPC response: {e}"))?;
        if raw.len() > max_total {
            return Err("PQC TLS JSON-RPC response exceeded bounded size limit".into());
        }
        let sep = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or("malformed HTTP response from PQC TLS endpoint")?;
        if sep > MAX_HTTP_HEADER_BYTES {
            return Err("PQC TLS HTTP response header exceeded 16 KiB bound".into());
        }
        let header = std::str::from_utf8(&raw[..sep])
            .map_err(|_| "non-UTF8 HTTP header from PQC TLS endpoint")?;
        if !header.starts_with("HTTP/1.1 200") && !header.starts_with("HTTP/1.0 200") {
            return Err(format!(
                "PQC TLS JSON-RPC endpoint returned non-200 status: {}",
                header.lines().next().unwrap_or("unknown")
            ));
        }
        let decoded = decode_http_body(header, &raw[sep + 4..])?;
        if decoded.len() > self.max_response_bytes {
            return Err("PQC TLS decoded response exceeded bounded size limit".into());
        }
        let response: Value =
            serde_json::from_slice(&decoded).map_err(|e| format!("invalid JSON-RPC body: {e}"))?;
        if let Some(error) = response.get("error").filter(|e| !e.is_null()) {
            return Err(format!("PQC JSON-RPC {method} error: {error}"));
        }
        response
            .get("result")
            .cloned()
            .ok_or_else(|| format!("PQC JSON-RPC {method} response missing result"))
    }
}

impl PqcDefmiRpc for PinnedTlsJsonRpcClient {
    fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        PinnedTlsJsonRpcClient::call(self, method, params)
    }
}

/// Pinned mTLS client implementing [`PqcSettlementProvider`] for `oclob-market-worker`.
pub struct PinnedTlsPqcSettlementProvider {
    client: PinnedTlsJsonRpcClient,
}

impl PinnedTlsPqcSettlementProvider {
    pub fn new(
        endpoint: &str,
        tls: ClientTlsConfig,
        expected_cert_sha256: [u8; 32],
        timeout: Duration,
    ) -> Result<Self, String> {
        Ok(Self {
            client: PinnedTlsJsonRpcClient::new(
                endpoint,
                tls,
                expected_cert_sha256,
                timeout,
                MAX_PRODUCER_RESPONSE_BYTES,
            )?,
        })
    }
}

impl PqcSettlementProvider for PinnedTlsPqcSettlementProvider {
    fn produce_round_bundle(
        &self,
        policy: &DeploymentCryptoPolicy,
        base_asset: [u8; 32],
        quote_asset: [u8; 32],
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
    ) -> Result<PqcRoundSettlementBundle, String> {
        let result = self.client.call(
            "oclob.producePqcSettlementBundle",
            json!({
                "policy": policy,
                "baseAsset": hex::encode(base_asset),
                "quoteAsset": hex::encode(quote_asset),
                "plan": plan,
                "execution": execution,
                "slots": slots,
            }),
        )?;
        serde_json::from_value(result)
            .map_err(|e| format!("invalid PqcRoundSettlementBundle from producer RPC: {e}"))
    }
}

/// Canonical receipt summary returned after all matched slots of a `PqcMode::On` round
/// have been accepted on DeFMI and verified via `defmivm.pqcNoteReceipt`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PqcSettledSummary {
    pub transaction_id: String,
    pub block_id: String,
    pub before_root: [u8; 32],
    pub after_root: [u8; 32],
    pub height: u64,
    pub statement: [u8; 32],
}

struct VerifiedCommitReceipt {
    committed_height: u64,
    committed_tx_id: Option<String>,
    committed_before_root: Option<[u8; 32]>,
}

fn decode_hex_root(value: &Value, field: &str) -> Result<[u8; 32], String> {
    let hex_str = value
        .get(field)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("DeFMI response missing {field}"))?;
    let bytes = hex::decode(hex_str).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| format!("DeFMI response {field} is not 32 bytes"))
}

fn decode_optional_hex_root(value: &serde_json::Map<String, Value>, field: &str) -> Result<Option<[u8; 32]>, String> {
    let Some(hex_str) = value.get(field).and_then(Value::as_str).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    let bytes = hex::decode(hex_str).map_err(|e| e.to_string())?;
    let arr: [u8; 32] = bytes
        .try_into()
        .map_err(|_| format!("DeFMI receipt {field} is not 32 bytes"))?;
    Ok(Some(arr))
}

fn poll_pqc_tx_accepted(client: &dyn PqcDefmiRpc, tx_id: &str) -> Result<Value, String> {
    for _ in 0..120 {
        let status = client.call(
            "defmivm.txStatus",
            json!({ "txID": tx_id, "includeBlockDetails": true }),
        )?;
        match status.get("status").and_then(Value::as_str) {
            Some("accepted") => return Ok(status),
            Some("rejected") => {
                return Err(format!(
                    "DeFMI rejected PQC note transaction {tx_id}: {}",
                    status
                        .get("reason")
                        .and_then(Value::as_str)
                        .unwrap_or("unspecified")
                ));
            }
            Some("pending" | "processing" | "unknown") => {
                std::thread::sleep(Duration::from_millis(250));
            }
            other => {
                return Err(format!(
                    "DeFMI returned unexpected txStatus {other:?} for {tx_id}"
                ));
            }
        }
    }
    Err(format!(
        "timed out waiting for DeFMI PQC tx {tx_id} acceptance"
    ))
}

/// Query real DeFMI VM `defmivm.pqcNoteReceipt` (`result.receipt`) and verify
/// `statementDigest` + `proofSha512`. Extracts ONLY commit-specific receipt metadata
/// (`committedHeight`, `committedTxId`, `committedBeforeRoot`) and never repurposes
/// the RPC envelope's current chain-tip `acceptedHeight`/`blockID`/`stateRoot`.
fn query_verified_pqc_receipt(
    client: &dyn PqcDefmiRpc,
    slot_tx: &PqcSlotSettlement,
) -> Result<Option<VerifiedCommitReceipt>, String> {
    let resp = client.call(
        "defmivm.pqcNoteReceipt",
        json!({ "operationId": slot_tx.operation_id_hex }),
    )?;
    // Validate envelope structure without repurposing tip metadata for commit finality.
    let _ = decode_hex_root(&resp, "stateRoot")?;
    if resp.get("acceptedHeight").and_then(Value::as_u64).is_none() {
        return Err("defmivm.pqcNoteReceipt missing acceptedHeight".into());
    }
    if resp.get("blockID").and_then(Value::as_str).is_none() {
        return Err("defmivm.pqcNoteReceipt missing blockID".into());
    }
    let result_obj = resp
        .get("result")
        .and_then(Value::as_object)
        .ok_or("defmivm.pqcNoteReceipt missing result object")?;
    let Some(receipt_obj) = result_obj.get("receipt").and_then(Value::as_object) else {
        return Ok(None);
    };
    let actual_stmt = receipt_obj
        .get("statementDigest")
        .and_then(Value::as_str)
        .ok_or("DeFMI pqcNoteReceipt missing result.receipt.statementDigest")?;
    if actual_stmt != slot_tx.statement_digest_hex {
        return Err("DeFMI pqcNoteReceipt statementDigest mismatch".into());
    }
    let actual_proof = receipt_obj
        .get("proofSha512")
        .and_then(Value::as_str)
        .ok_or("DeFMI pqcNoteReceipt missing result.receipt.proofSha512")?;
    if actual_proof != slot_tx.proof_sha512_hex {
        return Err("DeFMI pqcNoteReceipt proofSha512 mismatch".into());
    }
    let committed_height = receipt_obj
        .get("committedHeight")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let committed_tx_id = receipt_obj
        .get("committedTxId")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_owned);
    let committed_before_root = decode_optional_hex_root(receipt_obj, "committedBeforeRoot")?;
    Ok(Some(VerifiedCommitReceipt {
        committed_height,
        committed_tx_id,
        committed_before_root,
    }))
}

/// Query `defmivm.pqcNoteLedger` `result.pending` for an in-flight operation so partial
/// submissions resume cleanly from `uploadedChunks` instead of blindly re-sending `Begin`.
fn query_pending_uploaded_chunks(
    client: &dyn PqcDefmiRpc,
    operation_id_hex: &str,
    expected_chunk_count: usize,
) -> Result<Option<usize>, String> {
    let resp = client.call("defmivm.pqcNoteLedger", json!({}))?;
    let pending = resp
        .get("result")
        .and_then(|r| r.get("pending"))
        .and_then(Value::as_array)
        .ok_or("defmivm.pqcNoteLedger missing result.pending array")?;
    for entry in pending {
        if entry.get("operationId").and_then(Value::as_str) == Some(operation_id_hex) {
            let uploaded = entry
                .get("uploadedChunks")
                .and_then(Value::as_u64)
                .ok_or("pending PQC entry missing uploadedChunks")?
                as usize;
            let total = entry
                .get("chunkCount")
                .and_then(Value::as_u64)
                .ok_or("pending PQC entry missing chunkCount")? as usize;
            if total != expected_chunk_count || uploaded > total {
                return Err(format!(
                    "pending PQC operation {operation_id_hex} chunkCount mismatch ({uploaded}/{total} vs expected {expected_chunk_count})"
                ));
            }
            return Ok(Some(uploaded));
        }
    }
    Ok(None)
}

/// Submit every slot of a verified [`PqcRoundSettlementBundle`] over `client`:
/// - Skips slots whose verified `result.receipt` is already committed on-chain.
/// - Resumes in-flight partial submissions from `defmivm.pqcNoteLedger` `uploadedChunks`.
/// - Falls back to the canonical `pqcNoteReceipt` envelope (`stateRoot`, `acceptedHeight`,
///   `blockID`) when a state-synced validator returns `txStatus` without block details.
pub fn submit_pqc_round_transactions(
    bundle: &PqcRoundSettlementBundle,
    round_id: [u8; 32],
    output: [u8; 32],
    client: &dyn PqcDefmiRpc,
) -> Result<PqcSettledSummary, String> {
    let mut last_tx_id = String::new();
    let mut last_block_id = String::new();
    let mut last_height = 0u64;
    let mut first_before_root = [0u8; 32];
    let mut last_after_root = [0u8; 32];
    let mut combined_stmt = Sha256::new();
    combined_stmt.update(b"OCLOB:PQC-SETTLED-ROUND:v1");
    combined_stmt.update(round_id);
    combined_stmt.update(output);

    for (idx, slot_tx) in bundle.slots.iter().enumerate() {
        let (commit_tx_id, commit_status, begin_status, receipt_env) =
            if let Some(existing_env) = query_verified_pqc_receipt(client, slot_tx)? {
                let commit_env =
                    TransactionEnvelope::new(COMMIT_METHOD, slot_tx.commit_params.clone())?;
                let commit_tx_id = commit_env.id()?.to_string();
                let commit_status = poll_pqc_tx_accepted(client, &commit_tx_id)?;
                let begin_status = if idx == 0 {
                    let begin_env =
                        TransactionEnvelope::new(BEGIN_METHOD, slot_tx.begin_params.clone())?;
                    Some(poll_pqc_tx_accepted(client, &begin_env.id()?.to_string())?)
                } else {
                    None
                };
                (commit_tx_id, commit_status, begin_status, existing_env)
            } else {
                let resume_from = query_pending_uploaded_chunks(
                    client,
                    &slot_tx.operation_id_hex,
                    slot_tx.chunk_params.len(),
                )?;
                let begin_status = if resume_from.is_some() {
                    if idx == 0 {
                        let begin_env =
                            TransactionEnvelope::new(BEGIN_METHOD, slot_tx.begin_params.clone())?;
                        Some(poll_pqc_tx_accepted(client, &begin_env.id()?.to_string())?)
                    } else {
                        None
                    }
                } else {
                    let begin_resp = client.call(BEGIN_METHOD, slot_tx.begin_params.clone())?;
                    let begin_tx_id = begin_resp
                        .get("txID")
                        .and_then(Value::as_str)
                        .ok_or("defmivm.issuePqcNoteBegin missing txID")?;
                    Some(poll_pqc_tx_accepted(client, begin_tx_id)?)
                };
                let start_chunk = resume_from.unwrap_or(0);
                for (chunk_idx, chunk) in slot_tx.chunk_params.iter().enumerate().skip(start_chunk)
                {
                    let chunk_resp = client.call(CHUNK_METHOD, chunk.clone())?;
                    let chunk_tx_id = chunk_resp
                        .get("txID")
                        .and_then(Value::as_str)
                        .ok_or("defmivm.issuePqcNoteProofChunk missing txID")?;
                    poll_pqc_tx_accepted(client, chunk_tx_id).map_err(|e| {
                        format!(
                            "pending PQC operation {} stalled at chunk {chunk_idx} (requires re-approval or defmivm.issuePqcNoteAbort): {e}",
                            slot_tx.operation_id_hex
                        )
                    })?;
                }
                let commit_resp = client.call(COMMIT_METHOD, slot_tx.commit_params.clone())?;
                let commit_tx_id = commit_resp
                    .get("txID")
                    .and_then(Value::as_str)
                    .ok_or("defmivm.issuePqcNoteCommit missing txID")?
                    .to_owned();
                let commit_status = poll_pqc_tx_accepted(client, &commit_tx_id).map_err(|e| {
                    format!(
                        "pending PQC operation {} commit failed (requires re-approval or defmivm.issuePqcNoteAbort): {e}",
                        slot_tx.operation_id_hex
                    )
                })?;
                let verified_env = query_verified_pqc_receipt(client, slot_tx)?.ok_or_else(|| {
                    format!(
                        "DeFMI PQC note commit did not produce a verified receipt for operation {}",
                        slot_tx.operation_id_hex
                    )
                })?;
                (commit_tx_id, commit_status, begin_status, verified_env)
            };

        if idx == 0 {
            if let Some(bs) = &begin_status {
                if let Ok(root) = decode_hex_root(bs, "beforeRoot") {
                    first_before_root = root;
                } else if let Ok(root) = decode_hex_root(&slot_tx.begin_params, "expectedBeforeRoot")
                {
                    first_before_root = root;
                } else if let Some(root) = receipt_env.committed_before_root {
                    first_before_root = root;
                }
            } else if let Ok(root) = decode_hex_root(&slot_tx.begin_params, "expectedBeforeRoot") {
                first_before_root = root;
            } else if let Some(root) = receipt_env.committed_before_root {
                first_before_root = root;
            }
        }
        if let Some(ref receipt_tx) = receipt_env.committed_tx_id {
            if receipt_tx != &commit_tx_id {
                return Err(format!(
                    "DeFMI pqcNoteReceipt committedTxId {receipt_tx} disagrees with commit tx {commit_tx_id}"
                ));
            }
        }
        let tx_height = commit_status.get("height").and_then(Value::as_u64);
        if let (Some(h), ch) = (tx_height, receipt_env.committed_height) {
            if ch > 0 && h != ch {
                return Err(format!(
                    "DeFMI txStatus height {h} disagrees with pqcNoteReceipt committedHeight {ch}"
                ));
            }
        }
        last_height = tx_height
            .or_else(|| (receipt_env.committed_height > 0).then_some(receipt_env.committed_height))
            .ok_or_else(|| {
                format!(
                    "DeFMI commit for operation {} has neither txStatus.height nor pqcNoteReceipt.committedHeight",
                    slot_tx.operation_id_hex
                )
            })?;
        last_tx_id = commit_tx_id;
        // Record exact commit blockID/afterRoot when available; on state-synced validators
        // that omit historical block details, never substitute the current chain tip's
        // blockID or stateRoot as the historical commit's finality values.
        last_block_id = commit_status
            .get("blockID")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .unwrap_or_else(|| format!("state-synced:height:{last_height}:tx:{last_tx_id}"));
        last_after_root = decode_hex_root(&commit_status, "afterRoot").unwrap_or([0u8; 32]);
        combined_stmt.update(slot_tx.statement_digest()?.as_bytes());
    }

    Ok(PqcSettledSummary {
        transaction_id: last_tx_id,
        block_id: last_block_id,
        before_root: first_before_root,
        after_root: last_after_root,
        height: last_height,
        statement: combined_stmt.finalize().into(),
    })
}
