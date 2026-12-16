//! Distributed 7-node producer wiring for `PqcMode::On` OCLOB settlement bundles.
//!
//! Converts an agreed 7-node OCLOB matching round (`RoundPlan` + `AgreedRoundExecution`)
//! into a verified [`PqcRoundSettlementBundle`] without pooling 7 nodes' secrets or
//! plaintext reservation balances in one prover:
//!   1. Runs 7 independent venue nodes over authenticated PQ TCP mesh channels
//!      (`defmi::pqc_notes::venue::transport::{PqMeshChannel, draft_fill_node, prove_fill_node}`),
//!      where each node holds ONLY its own `venue::Node`, its own transport `HybridSigningKey`,
//!      and its own shares of the securities and cash reservations.
//!   2. Proves the single-circuit OCLOB VOLEith binding (`PqcMatchSettlementProof`) tying
//!      the certified `(trade_quantity, trade_price, notional)` directly to
//!      `(market_id, match_id, securities_reservation, cash_reservation, defmi_statement_digest)`.
//!   3. Encodes quorum-approved `defmivm.issuePqcNote{Begin,ProofChunk,Commit}` wire payloads
//!      and verifies the entire bundle with `PqcRoundSettlementBundle::verify_all(..., execution)`.

pub use crate::pqc_rpc::{
    submit_pqc_round_transactions, AvalanchePqcDefmiRpc, PinnedTlsJsonRpcClient,
    PinnedTlsPqcSettlementProvider, PqcDefmiRpc, PqcSettledSummary, PqcSettlementProvider,
    MAX_DEFMI_RPC_RESPONSE_BYTES, MAX_PRODUCER_RESPONSE_BYTES,
};

use crate::edge_client::AgreedRoundExecution;
use crate::executor::RoundPlan;
use crate::pqc_settlement::{
    canonical_market_id, canonical_match_id, PqcMatchSettlementProof, PqcRoundSettlementBundle,
    PqcSlotSettlement,
};
use defmi::facility::QuorumApproval;
use defmi::pqc_notes::venue::transport::{
    draft_fill_node, prove_fill_node, NodeFillShares, PqMeshChannel, PqVenuePeer,
};
use defmi::pqc_notes::venue::{self, Components, FillTerms};
use defmi::pqc_notes::{Digest512, Reservation};
use defmi_avalanche_vm::research_pqc_notes::{
    Action, BasisRequest, ProofChunk, TransitionRequest, PROOF_CHUNK_BYTES,
};
use defmi_avalanche_vm::transaction::TransactionEnvelope;
use rand_core::OsRng;
use sha2::{Digest, Sha256, Sha512};
use std::net::TcpListener;
use std::time::Duration;
use zkfmi_crypto::hybrid::signature::HybridSigner;
use zkfmi_crypto::mode::{DeploymentCryptoPolicy, ProofSecurity};
use zkfmi_crypto::pqc_proof::AmountOpening;
use zkfmi_crypto::traits::Signer as _;

const PQC_OPERATION_ID_DOMAIN: &[u8] = b"OCLOB:PQC-FILL-OPERATION-ID:v1";
const PQC_MESH_SESSION_DOMAIN: &[u8] = b"OCLOB:PQC-FILL-MESH-SESSION:v1";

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

/// One independent venue node's private share material for a single matched OCLOB slot.
/// Each node holds ONLY its own index's shares; no node holds another node's shares or
/// any plaintext reservation balance.
pub struct DistributedNodeSlotShare<'a> {
    pub securities_share: &'a Components,
    pub cash_share: &'a Components,
}

/// One independent venue node participating in the authenticated 7-node PQ TCP mesh.
pub struct DistributedVenueNode {
    pub venue_node: venue::Node,
    pub transport_signer: HybridSigner,
}

/// Per-slot public reservations and per-node share handles (len == 7, indexed by node).
pub struct DistributedPqcSlotInput<'a> {
    pub slot: usize,
    pub securities_reservation: &'a Reservation,
    pub cash_reservation: &'a Reservation,
    pub node_shares: Vec<DistributedNodeSlotShare<'a>>,
}

/// Stateful canonical-root reader & quorum authorizer for sequential DeFMI PQC actions
/// (`Begin` -> `ProofChunk*` -> `Commit`), ensuring every transaction chains cleanly off
/// the preceding canonical root.
pub trait PqcActionAuthorizer {
    fn current_canonical_root(&mut self) -> Result<[u8; 32], String>;
    fn approve_action(&mut self, action: &Action) -> Result<([u8; 32], QuorumApproval), String>;
}

pub(crate) fn encode_action_params(
    action: &Action,
    approval: &QuorumApproval,
    before_root: [u8; 32],
) -> Result<serde_json::Value, String> {
    let bytes = action.encode(approval, before_root)?;
    let envelope = TransactionEnvelope::decode(&bytes)?;
    Ok(envelope.params)
}

pub(crate) fn mesh_session_id(operation_id: Digest512, phase: &[u8]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(PQC_MESH_SESSION_DOMAIN);
    hash.update(operation_id.as_bytes());
    hash.update(phase);
    hash.finalize().into()
}

/// Execute distributed 7-node `draft_fill_node` + `prove_fill_node` over authenticated PQ
/// TCP mesh sockets so each node processes ONLY its own share and transport key.
fn run_distributed_fill_mesh(
    policy: &DeploymentCryptoPolicy,
    fill_terms: &FillTerms<'_>,
    venue_nodes: &[DistributedVenueNode],
    node_shares: &[DistributedNodeSlotShare<'_>],
    amount_shares: &[Components],
    price_shares: &[Components],
) -> Result<(defmi::pqc_notes::TransitionStatement, Vec<u8>), String> {
    let parties = venue::ACCESS.parties;
    if venue_nodes.len() != parties
        || node_shares.len() != parties
        || amount_shares.len() != parties
        || price_shares.len() != parties
    {
        return Err(format!(
            "distributed PQC fill requires exactly {parties} venue nodes"
        ));
    }

    let listeners: Vec<TcpListener> = (0..parties)
        .map(|_| TcpListener::bind("127.0.0.1:0").map_err(|e| e.to_string()))
        .collect::<Result<Vec<_>, _>>()?;
    let endpoints: Vec<PqVenuePeer> = listeners
        .iter()
        .enumerate()
        .map(|(index, l)| -> Result<PqVenuePeer, String> {
            Ok(PqVenuePeer {
                index,
                addr: l.local_addr().map_err(|e| e.to_string())?,
                signing_public_key: venue_nodes[index].transport_signer.public_key(),
            })
        })
        .collect::<Result<Vec<_>, _>>()?;

    let session_id = mesh_session_id(fill_terms.operation_id, b"fill");
    let timeout = Duration::from_secs(120);
    let reservations = [fill_terms.securities.clone(), fill_terms.cash.clone()];

    let results: Vec<(defmi::pqc_notes::TransitionStatement, Vec<u8>)> = std::thread::scope(
        |scope| {
            let handles = listeners
                .into_iter()
                .enumerate()
                .map(|(idx, listener)| {
                    let node = &venue_nodes[idx];
                    let share = &node_shares[idx];
                    let amt = &amount_shares[idx];
                    let prc = &price_shares[idx];
                    let peers = &endpoints;
                    let res_pair = &reservations;
                    scope.spawn(move || -> Result<(defmi::pqc_notes::TransitionStatement, Vec<u8>), String> {
                        let mut channel = PqMeshChannel::connect(
                            idx,
                            session_id,
                            &node.transport_signer,
                            &listener,
                            peers,
                            timeout,
                        )?;
                        let input = NodeFillShares {
                            securities: share.securities_share.as_slice(),
                            cash: share.cash_share.as_slice(),
                            amount: amt.as_slice(),
                            price: prc.as_slice(),
                        };
                        let (statement, _own_out, _draft_traffic) = draft_fill_node(
                            policy,
                            fill_terms,
                            idx,
                            &node.venue_node,
                            input,
                            &mut channel,
                            &mut OsRng,
                        )?;
                        let (proof, _prove_traffic) = prove_fill_node(
                            &statement,
                            res_pair,
                            idx,
                            &node.venue_node,
                            input,
                            &mut channel,
                            &mut OsRng,
                        )?;
                        Ok((statement, proof))
                    })
                })
                .collect::<Vec<_>>();
            handles
                .into_iter()
                .map(|h| {
                    h.join()
                        .map_err(|_| "distributed PQC venue node thread panicked".to_owned())?
                })
                .collect::<Result<Vec<_>, _>>()
        },
    )?;

    let (first_stmt, first_proof) = &results[0];
    if results
        .iter()
        .any(|(s, p)| s != first_stmt || p != first_proof)
    {
        return Err(
            "distributed 7-node PQC venue nodes disagreed on Fill statement or proof".into(),
        );
    }
    Ok((first_stmt.clone(), first_proof.clone()))
}

/// Produce and verify a complete [`PqcRoundSettlementBundle`] using the distributed 7-node
/// PQ TCP mesh prover (`draft_fill_node` + `prove_fill_node`). No single node holds 7 shares
/// and no plaintext reservation balance is passed into the producer.
#[allow(clippy::too_many_arguments)]
pub fn produce_pqc_round_settlement_bundle(
    policy: &DeploymentCryptoPolicy,
    base_asset: [u8; 32],
    quote_asset: [u8; 32],
    plan: &RoundPlan,
    execution: &AgreedRoundExecution,
    slots: &[usize],
    venue_nodes: &[DistributedVenueNode],
    slot_inputs: &[DistributedPqcSlotInput<'_>],
    action_authorizer: &mut impl PqcActionAuthorizer,
) -> Result<PqcRoundSettlementBundle, String> {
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

    for (expected_slot, input) in slots.iter().zip(slot_inputs.iter()) {
        if input.slot != *expected_slot {
            return Err("DistributedPqcSlotInput slot index mismatch".into());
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

        // 1. Distributed 7-node PQ TCP mesh Fill draft & VOLEith proof (proves reserve
        //    sufficiency and exact cash == quantity * price without exposing balances).
        let operation_id =
            canonical_pqc_operation_id(policy, market_id, plan.round_id, *expected_slot, output)?;
        let slot_u16 = u16::try_from(*expected_slot)
            .map_err(|_| "matched slot exceeds u16 range".to_owned())?;
        let amount_shares = venue::deal_number(quantity, &mut OsRng)?;
        let price_shares = venue::deal_number(price, &mut OsRng)?;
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
        let (fill_statement, fill_proof) = run_distributed_fill_mesh(
            policy,
            &fill_terms,
            venue_nodes,
            &input.node_shares,
            &amount_shares,
            &price_shares,
        )?;
        let statement_digest = fill_statement.digest()?;

        // 2. Single-circuit OCLOB VOLEith settlement proof bound directly to agreed
        //    (quantity, price, notional), Fill reservation IDs, and DeFMI statement_digest.
        let match_id = canonical_match_id(plan.round_id, *expected_slot, output);
        let match_proof = PqcMatchSettlementProof::prove(
            policy.clone(),
            market_id,
            match_id,
            *input.securities_reservation.head.reservation_id.as_bytes(),
            *input.cash_reservation.head.reservation_id.as_bytes(),
            *statement_digest.as_bytes(),
            AmountOpening::generate(quantity).map_err(|e| e.to_string())?,
            AmountOpening::generate(price).map_err(|e| e.to_string())?,
            AmountOpening::generate(notional).map_err(|e| e.to_string())?,
        )?;

        let transition_request = TransitionRequest::new(
            fill_statement,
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
            let (chunk_before, chunk_approval) = action_authorizer.approve_action(&chunk_action)?;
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
    }

    let bundle = PqcRoundSettlementBundle {
        round_id: plan.round_id,
        public_output_sha256: output,
        slots: produced_slots,
    };
    bundle.verify_all(policy, market_id, plan.round_id, output, slots, execution)?;
    Ok(bundle)
}

#[cfg(test)]
#[path = "pqc_producer_tests.rs"]
mod tests;
