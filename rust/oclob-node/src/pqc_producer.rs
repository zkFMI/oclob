//! Producer wiring for `PqcMode::On` OCLOB settlement bundles.
//!
//! Converts an agreed 7-node OCLOB matching round (`RoundPlan` + `AgreedRoundExecution`)
//! together with each matched slot's live DeFMI PQC reservations and 7-node venue shares
//! into a verified [`PqcRoundSettlementBundle`] carrying:
//!   1. A single-circuit VOLE-in-the-head [`PqcMatchSettlementProof`] bound to
//!      `(policy, market_id, canonical_match_id(round_id, slot, output))`.
//!   2. Real 7-node shared-witness DeFMI PQC `Fill` proofs (`defmi::pqc_notes::venue`)
//!      encoded into canonical `defmivm.issuePqcNote{Begin,ProofChunk,Commit}` JSON RPC
//!      payloads (`defmi_avalanche_vm::research_pqc_notes::Action`) signed by the
//!      deployment's governance quorum.
//!
//! The resulting bundle is verified with [`PqcRoundSettlementBundle::verify_all`] before
//! being written durably to `MarketJournal` across bounded per-chunk / per-slot entries
//! plus a crash-atomic manifest at `pqc-settlement:{id}`, where
//! `NativeMarketRuntime::settle_pqc` consumes and submits it.

use crate::edge_client::AgreedRoundExecution;
use crate::executor::RoundPlan;
use crate::pqc_settlement::{
    PqcMatchSettlementProof, PqcRoundSettlementBundle, PqcSlotSettlement, canonical_market_id,
    canonical_match_id,
};
use defmi::avalanche::AvalancheRpcClient;
use defmi::facility::QuorumApproval;
use defmi::pqc_notes::venue::{self, Components, FillDraft, FillShares, FillTerms};
use defmi::pqc_notes::{Digest512, Reservation};
use defmi_avalanche_vm::research_pqc_notes::{
    Action, BasisRequest, PROOF_CHUNK_BYTES, ProofChunk, TransitionRequest,
};
use defmi_avalanche_vm::transaction::TransactionEnvelope;
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha512};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;
use zkfmi_crypto::mode::{DeploymentCryptoPolicy, ProofSecurity};
use zkfmi_crypto::pqc_proof::AmountOpening;

const PQC_OPERATION_ID_DOMAIN: &[u8] = b"OCLOB:PQC-FILL-OPERATION-ID:v1";

/// Deterministic 64-byte DeFMI PQC operation identifier bound to one agreed OCLOB slot.
pub fn canonical_pqc_operation_id(
    policy: &DeploymentCryptoPolicy,
    market_id: [u8; 32],
    round_id: [u8; 32],
    slot: usize,
    public_output_sha256: [u8; 32],
) -> Result<Digest512, String> {
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "canonical PQC operation id requires PqcMode::On".to_owned())?;
    let policy_bytes = policy.encode().map_err(|e| e.to_string())?;
    let mut hash = Sha512::new();
    hash.update(PQC_OPERATION_ID_DOMAIN);
    hash.update((policy_bytes.len() as u64).to_be_bytes());
    hash.update(&policy_bytes);
    hash.update(market_id);
    hash.update(round_id);
    hash.update((slot as u64).to_be_bytes());
    hash.update(public_output_sha256);
    Ok(Digest512::from_bytes(hash.finalize().into()))
}

/// JSON-RPC transport boundary used by `NativeMarketRuntime::settle_pqc` to submit
/// `defmivm.issuePqcNote{Begin,ProofChunk,Commit}`, poll `defmivm.txStatus`, and verify
/// `defmivm.pqcNoteReceipt`.
pub trait PqcDefmiRpc: Send + Sync {
    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String>;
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
    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        self.client.call(method, params)
    }
}

fn post_json_rpc(
    endpoint: &str,
    method: &str,
    params: serde_json::Value,
    timeout: Duration,
) -> Result<serde_json::Value, String> {
    let trimmed = endpoint
        .strip_prefix("http://")
        .ok_or_else(|| format!("PQC HTTP JSON-RPC endpoint must start with http://: {endpoint}"))?;
    let (host_port, path) = match trimmed.find('/') {
        Some(idx) => (&trimmed[..idx], &trimmed[idx..]),
        None => (trimmed, "/"),
    };
    let body = serde_json::to_vec(&serde_json::json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": method,
        "params": params,
    }))
    .map_err(|e| e.to_string())?;
    let mut stream = TcpStream::connect(host_port)
        .map_err(|e| format!("failed to connect to PQC JSON-RPC endpoint {host_port}: {e}"))?;
    stream
        .set_read_timeout(Some(timeout))
        .and_then(|_| stream.set_write_timeout(Some(timeout)))
        .map_err(|e| e.to_string())?;
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    );
    stream
        .write_all(request.as_bytes())
        .and_then(|_| stream.write_all(&body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("failed writing PQC JSON-RPC request: {e}"))?;
    let mut raw = Vec::new();
    stream
        .read_to_end(&mut raw)
        .map_err(|e| format!("failed reading PQC JSON-RPC response: {e}"))?;
    let sep = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or("malformed HTTP response from PQC JSON-RPC endpoint")?;
    let header = std::str::from_utf8(&raw[..sep])
        .map_err(|_| "non-UTF8 HTTP header from PQC JSON-RPC endpoint")?;
    if !header.starts_with("HTTP/1.1 200") && !header.starts_with("HTTP/1.0 200") {
        return Err(format!(
            "PQC JSON-RPC endpoint returned non-200 status: {}",
            header.lines().next().unwrap_or("unknown")
        ));
    }
    let decoded_body = decode_http_body(header, &raw[sep + 4..])?;
    let response: serde_json::Value = serde_json::from_slice(&decoded_body)
        .map_err(|e| format!("invalid JSON-RPC body: {e}"))?;
    if let Some(error) = response.get("error").filter(|e| !e.is_null()) {
        return Err(format!("PQC JSON-RPC {method} error: {error}"));
    }
    response
        .get("result")
        .cloned()
        .ok_or_else(|| format!("PQC JSON-RPC {method} response missing result"))
}

fn decode_http_body(header: &str, raw_body: &[u8]) -> Result<Vec<u8>, String> {
    let is_chunked = header.lines().any(|line| {
        let lower = line.to_ascii_lowercase();
        lower.starts_with("transfer-encoding:") && lower.contains("chunked")
    });
    if !is_chunked {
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
            break;
        }
        if cursor.len() < size + 2 || &cursor[size..size + 2] != b"\r\n" {
            return Err("truncated chunked HTTP response".into());
        }
        out.extend_from_slice(&cursor[..size]);
        cursor = &cursor[size + 2..];
    }
    Ok(out)
}

/// HTTP JSON-RPC client implementing [`PqcDefmiRpc`] for live DeFMI endpoints.
pub struct HttpPqcDefmiRpc {
    endpoint: String,
    timeout: Duration,
}

impl HttpPqcDefmiRpc {
    pub fn new(endpoint: impl Into<String>, timeout: Duration) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout,
        }
    }
}

impl PqcDefmiRpc for HttpPqcDefmiRpc {
    fn call(&self, method: &str, params: serde_json::Value) -> Result<serde_json::Value, String> {
        post_json_rpc(&self.endpoint, method, params, self.timeout)
    }
}

/// HTTP JSON-RPC client implementing [`PqcSettlementProvider`] so `oclob-market-worker`
/// automatically requests verified `PqcRoundSettlementBundle`s from a live PQC venue producer.
pub struct HttpPqcSettlementProvider {
    endpoint: String,
    timeout: Duration,
}

impl HttpPqcSettlementProvider {
    pub fn new(endpoint: impl Into<String>, timeout: Duration) -> Self {
        Self {
            endpoint: endpoint.into(),
            timeout,
        }
    }
}

impl PqcSettlementProvider for HttpPqcSettlementProvider {
    fn produce_round_bundle(
        &self,
        policy: &DeploymentCryptoPolicy,
        base_asset: [u8; 32],
        quote_asset: [u8; 32],
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
    ) -> Result<PqcRoundSettlementBundle, String> {
        let result = post_json_rpc(
            &self.endpoint,
            "oclob.producePqcSettlementBundle",
            serde_json::json!({
                "policy": policy,
                "baseAsset": hex::encode(base_asset),
                "quoteAsset": hex::encode(quote_asset),
                "plan": plan,
                "execution": execution,
                "slots": slots,
            }),
            self.timeout,
        )?;
        serde_json::from_value(result)
            .map_err(|e| format!("invalid PqcRoundSettlementBundle from producer RPC: {e}"))
    }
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

/// Live DeFMI PQC reservation state and 7-node shares for one matched OCLOB slot.
pub struct PqcMatchedSlotInput<'a> {
    pub slot: usize,
    pub securities_reservation: &'a Reservation,
    pub cash_reservation: &'a Reservation,
    pub securities_shares: &'a [Components],
    pub cash_shares: &'a [Components],
    /// Buyer's remaining cash reservation balance prior to this matched slot.
    pub buyer_initial_reserve_amount: u64,
}

/// Verified journal bundle together with each matched slot's updated 7-node venue drafts.
pub struct PqcProducedRound {
    pub bundle: PqcRoundSettlementBundle,
    pub drafts: Vec<FillDraft>,
}

fn encode_action_params(
    action: &Action,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<serde_json::Value, String> {
    let bytes = action.encode(approval, before_root)?;
    let envelope = TransactionEnvelope::decode(&bytes)?;
    Ok(envelope.params)
}

/// Stateful canonical-root reader & quorum authorizer for sequential DeFMI PQC actions
/// (`Begin` -> `ProofChunk*` -> `Commit`), ensuring every transaction chains cleanly off
/// the preceding canonical root.
pub trait PqcActionAuthorizer {
    fn current_canonical_root(&mut self) -> Result<[u8; 32], String>;
    fn approve_action(&mut self, action: &Action) -> Result<([u8; 32], QuorumApproval), String>;
}

/// Produce and verify a complete [`PqcRoundSettlementBundle`] from an agreed OCLOB
/// matching round, generating both the single-circuit OCLOB VOLEith match proof and the
/// 7-node shared-witness DeFMI PQC `Fill` proof + quorum-approved `Begin`/`Chunk`/`Commit`
/// RPC payloads for every matched slot.
#[allow(clippy::too_many_arguments)]
pub fn produce_pqc_round_settlement_bundle(
    policy: &DeploymentCryptoPolicy,
    base_asset: [u8; 32],
    quote_asset: [u8; 32],
    plan: &RoundPlan,
    execution: &AgreedRoundExecution,
    slots: &[usize],
    venue_nodes: &[venue::Node],
    slot_inputs: &[PqcMatchedSlotInput<'_>],
    action_authorizer: &mut impl PqcActionAuthorizer,
) -> Result<PqcProducedRound, String> {
    policy
        .require_proof_security(ProofSecurity::PostQuantum)
        .map_err(|_| "PQC settlement producer requires PqcMode::On".to_owned())?;
    if slots.is_empty() || slots.len() != slot_inputs.len() {
        return Err("matched slot inputs do not align with agreed matched slots".into());
    }
    let output = execution
        .receipts
        .first()
        .ok_or("market execution has no node receipts")?
        .public_output_sha256;
    if execution
        .receipts
        .iter()
        .any(|r| r.public_output_sha256 != output)
    {
        return Err("node receipts disagree on public_output_sha256".into());
    }
    let market_id = canonical_market_id(&base_asset, &quote_asset);
    let mut produced_slots = Vec::with_capacity(slots.len());
    let mut drafts = Vec::with_capacity(slots.len());

    for (expected_slot, input) in slots.iter().zip(slot_inputs.iter()) {
        if input.slot != *expected_slot {
            return Err("PqcMatchedSlotInput slot index mismatch".into());
        }
        let slot_result = execution
            .result
            .slots
            .get(*expected_slot)
            .ok_or("matched slot missing from execution result")?;
        if !slot_result.matched || slot_result.trade_quantity == 0 || slot_result.trade_price == 0 {
            return Err(format!(
                "agreed slot {expected_slot} is not a positive matched fill"
            ));
        }
        if input.securities_reservation.head.asset_id != base_asset
            || input.cash_reservation.head.asset_id != quote_asset
        {
            return Err(format!(
                "slot {expected_slot} reservation assets do not match market pair"
            ));
        }
        let quantity = slot_result.trade_quantity;
        let price = slot_result.trade_price;
        let notional = quantity
            .checked_mul(price)
            .ok_or("OCLOB PQC fill quantity * price overflow")?;
        let remaining_reserve = input
            .buyer_initial_reserve_amount
            .checked_sub(notional)
            .ok_or("buyer cash reservation insufficient for matched fill notional")?;

        // 1. Single-circuit OCLOB VOLEith settlement proof bound to (market_id, match_id).
        let match_id = canonical_match_id(plan.round_id, *expected_slot, output);
        let match_proof = PqcMatchSettlementProof::prove(
            policy.clone(),
            market_id,
            match_id,
            AmountOpening::generate(quantity).map_err(|e| e.to_string())?,
            AmountOpening::generate(price).map_err(|e| e.to_string())?,
            AmountOpening::generate(input.buyer_initial_reserve_amount)
                .map_err(|e| e.to_string())?,
            AmountOpening::generate(remaining_reserve).map_err(|e| e.to_string())?,
            AmountOpening::generate(notional).map_err(|e| e.to_string())?,
        )?;

        // 2. Real 7-node shared-witness DeFMI PQC Fill draft & VOLEith proof.
        let operation_id =
            canonical_pqc_operation_id(policy, market_id, plan.round_id, *expected_slot, output)?;
        let slot_u16 = u16::try_from(*expected_slot)
            .map_err(|_| "matched slot exceeds u16 range".to_owned())?;
        let amount_shares = venue::deal_number(quantity, &mut OsRng)?;
        let price_shares = venue::deal_number(price, &mut OsRng)?;
        let fill_shares = FillShares {
            securities: input.securities_shares,
            cash: input.cash_shares,
            amount: &amount_shares,
            price: &price_shares,
        };
        let canonical_parent = action_authorizer.current_canonical_root()?;
        let fill_terms = FillTerms {
            canonical_parent,
            operation_id,
            round_id: plan.round_id,
            slot: slot_u16,
            public_output_digest: output,
            securities: input.securities_reservation,
            cash: input.cash_reservation,
        };
        let fill_draft =
            venue::draft_fill(policy, &fill_terms, venue_nodes, &fill_shares, &mut OsRng)?;
        let (reported_qty, reported_cash) = venue::read_report(&fill_draft.report)?;
        if reported_qty != quantity || reported_cash != notional {
            return Err("7-node PQC fill report disagrees with agreed OCLOB execution".into());
        }
        let statement_digest = fill_draft.statement.digest()?;
        let (fill_proof, _) = venue::prove_fill(
            &fill_draft.statement,
            &[
                input.securities_reservation.clone(),
                input.cash_reservation.clone(),
            ],
            venue_nodes,
            &fill_shares,
            &mut OsRng,
        )?;
        let transition_request = TransitionRequest::new(
            fill_draft.statement.clone(),
            BasisRequest::Reservations {
                reservation_ids: vec![
                    input.securities_reservation.head.reservation_id,
                    input.cash_reservation.head.reservation_id,
                ],
            },
            &fill_proof,
        );
        let proof_sha512 = transition_request.proof_sha512;

        // 3. Encode quorum-approved Begin -> ProofChunk* -> Commit wire RPC payloads.
        let begin_action = Action::begin(transition_request);
        let (begin_before, begin_approval) = action_authorizer.approve_action(&begin_action)?;
        let begin_params = encode_action_params(&begin_action, &begin_approval, begin_before)?;

        let chunk_count = fill_proof.len().div_ceil(PROOF_CHUNK_BYTES);
        let mut chunk_params = Vec::with_capacity(chunk_count);
        for index in 0..chunk_count {
            let chunk = ProofChunk::from_proof(operation_id, &fill_proof, index as u32)?;
            let chunk_action = Action::Chunk(chunk);
            let (chunk_before, chunk_approval) =
                action_authorizer.approve_action(&chunk_action)?;
            chunk_params.push(encode_action_params(
                &chunk_action,
                &chunk_approval,
                chunk_before,
            )?);
        }

        let commit_action = Action::Commit(operation_id);
        let (commit_before, commit_approval) = action_authorizer.approve_action(&commit_action)?;
        let commit_params = encode_action_params(&commit_action, &commit_approval, commit_before)?;

        produced_slots.push(PqcSlotSettlement {
            slot: *expected_slot,
            operation_id_hex: hex::encode(operation_id.as_bytes()),
            statement_digest_hex: hex::encode(statement_digest.as_bytes()),
            proof_sha512_hex: hex::encode(proof_sha512.as_bytes()),
            proof: match_proof,
            begin_params,
            chunk_params,
            commit_params,
        });
        drafts.push(fill_draft);
    }

    let bundle = PqcRoundSettlementBundle {
        round_id: plan.round_id,
        public_output_sha256: output,
        slots: produced_slots,
    };
    bundle.verify_all(policy, market_id, plan.round_id, output, slots)?;
    Ok(PqcProducedRound { bundle, drafts })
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

fn poll_pqc_tx_accepted(
    client: &dyn PqcDefmiRpc,
    tx_id: &str,
) -> Result<serde_json::Value, String> {
    for _ in 0..120 {
        let status = client.call("defmivm.txStatus", serde_json::json!({ "txID": tx_id }))?;
        match status.get("status").and_then(|v| v.as_str()) {
            Some("accepted") => return Ok(status),
            Some("rejected") => {
                return Err(format!(
                    "DeFMI rejected PQC note transaction {tx_id}: {}",
                    status
                        .get("reason")
                        .and_then(|v| v.as_str())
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

fn verify_pqc_note_receipt(
    client: &dyn PqcDefmiRpc,
    slot_tx: &PqcSlotSettlement,
) -> Result<bool, String> {
    let receipt_resp = client.call(
        "defmivm.pqcNoteReceipt",
        serde_json::json!({ "operationId": slot_tx.operation_id_hex }),
    )?;
    let Some(receipt_obj) = receipt_resp.get("receipt").filter(|r| r.is_object()) else {
        return Ok(false);
    };
    let actual_stmt = receipt_obj
        .get("statementDigest")
        .and_then(|v| v.as_str())
        .ok_or("DeFMI pqcNoteReceipt missing statementDigest")?;
    if actual_stmt != slot_tx.statement_digest_hex {
        return Err("DeFMI pqcNoteReceipt statementDigest mismatch".into());
    }
    let actual_proof = receipt_obj
        .get("proofSha512")
        .and_then(|v| v.as_str())
        .ok_or("DeFMI pqcNoteReceipt missing proofSha512")?;
    if actual_proof != slot_tx.proof_sha512_hex {
        return Err("DeFMI pqcNoteReceipt proofSha512 mismatch".into());
    }
    Ok(true)
}

fn decode_status_root(status: &serde_json::Value, field: &str) -> Result<[u8; 32], String> {
    let hex_str = status
        .get(field)
        .and_then(|v| v.as_str())
        .ok_or_else(|| format!("accepted txStatus missing {field}"))?;
    let bytes = hex::decode(hex_str).map_err(|e| e.to_string())?;
    bytes
        .try_into()
        .map_err(|_| format!("accepted txStatus {field} is not 32 bytes"))
}

/// Submit every slot of a verified [`PqcRoundSettlementBundle`] over `client`, skipping any
/// slot whose verified `pqcNoteReceipt` is already committed on-chain (crash-recovery safe).
pub fn submit_pqc_round_transactions(
    bundle: &PqcRoundSettlementBundle,
    round_id: [u8; 32],
    output: [u8; 32],
    client: &dyn PqcDefmiRpc,
) -> Result<PqcSettledSummary, String> {
    use defmi_avalanche_vm::research_pqc_notes::{BEGIN_METHOD, COMMIT_METHOD};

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
        let (commit_tx_id, commit_status, begin_status) = if verify_pqc_note_receipt(client, slot_tx)?
        {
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
            (commit_tx_id, commit_status, begin_status)
        } else {
            let begin_resp =
                client.call("defmivm.issuePqcNoteBegin", slot_tx.begin_params.clone())?;
            let begin_tx_id = begin_resp
                .get("txID")
                .and_then(|v| v.as_str())
                .ok_or("defmivm.issuePqcNoteBegin missing txID")?;
            let begin_status = poll_pqc_tx_accepted(client, begin_tx_id)?;
            for chunk in &slot_tx.chunk_params {
                let chunk_resp = client.call("defmivm.issuePqcNoteProofChunk", chunk.clone())?;
                let chunk_tx_id = chunk_resp
                    .get("txID")
                    .and_then(|v| v.as_str())
                    .ok_or("defmivm.issuePqcNoteProofChunk missing txID")?;
                poll_pqc_tx_accepted(client, chunk_tx_id)?;
            }
            let commit_resp =
                client.call("defmivm.issuePqcNoteCommit", slot_tx.commit_params.clone())?;
            let commit_tx_id = commit_resp
                .get("txID")
                .and_then(|v| v.as_str())
                .ok_or("defmivm.issuePqcNoteCommit missing txID")?
                .to_owned();
            let commit_status = poll_pqc_tx_accepted(client, &commit_tx_id)?;
            if !verify_pqc_note_receipt(client, slot_tx)? {
                return Err(format!(
                    "DeFMI PQC note commit did not produce a verified receipt for operation {}",
                    slot_tx.operation_id_hex
                ));
            }
            (commit_tx_id, commit_status, Some(begin_status))
        };

        if idx == 0 {
            if let Some(bs) = begin_status {
                if let Ok(root) = decode_status_root(&bs, "beforeRoot") {
                    first_before_root = root;
                }
            }
        }
        last_tx_id = commit_tx_id;
        last_block_id = commit_status
            .get("blockID")
            .and_then(|v| v.as_str())
            .ok_or("accepted txStatus missing blockID")?
            .to_owned();
        last_height = commit_status
            .get("height")
            .and_then(|v| v.as_u64())
            .ok_or("accepted txStatus missing height")?;
        last_after_root = decode_status_root(&commit_status, "afterRoot")?;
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

#[cfg(test)]
#[path = "pqc_producer_tests.rs"]
mod tests;
