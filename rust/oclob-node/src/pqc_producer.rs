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
//! being written durably to `MarketJournal` at `pqc-settlement:{id}`, where
//! `NativeMarketRuntime::settle_pqc` consumes and submits it.

use crate::edge_client::AgreedRoundExecution;
use crate::executor::RoundPlan;
use crate::pqc_settlement::{
    PqcMatchSettlementProof, PqcRoundSettlementBundle, PqcSlotSettlement, canonical_market_id,
    canonical_match_id,
};
use defmi::facility::QuorumApproval;
use defmi::pqc_notes::venue::{self, Components, FillDraft, FillShares, FillTerms};
use defmi::pqc_notes::{Digest512, Reservation};
use defmi_avalanche_vm::research_pqc_notes::{
    Action, BasisRequest, PROOF_CHUNK_BYTES, ProofChunk, TransitionRequest,
};
use defmi_avalanche_vm::transaction::TransactionEnvelope;
use rand_core::OsRng;
use sha2::{Digest, Sha512};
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
        let fill_draft = venue::draft_fill(policy, &fill_terms, venue_nodes, &fill_shares, &mut OsRng)?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::executor::NodeExecutionReceipt;
    use crate::market_journal::MarketJournal;
    use crate::market_network::{MarketEndpoint, MarketServiceConfig};
    use crate::network::{ClusterNodePublic, ClusterPublicConfig};
    use defmi::facility::QuorumAuthorizer;
    use defmi::governance::{GovernanceSigner, public_development_keys_for_policy};
    use defmi::pqc_notes::proof::{self, Basis, Escrow, IssuanceTerms, Recipient, SpentNote, Window};
    use defmi::pqc_notes::{NoteOpening, SpendingKey};
    use defmi_avalanche_vm::research_pqc_notes::{BEGIN_METHOD, CHUNK_METHOD, COMMIT_METHOD};
    use defmi_avalanche_vm::state::State;
    use oclob_core::application_crypto::SigningKey;
    use oclob_core::{MAX_MATCH_SLOTS, MpcBatchResult, MpcSlotResult, OrderCommitment};
    use oclob_edge::{NodeDecryptionKey, NodeEncryptionKey};
    use oclob_ordering::OrderingCommittee;
    use rand_core::RngCore;
    use serde_json::json;
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};
    use zkfmi_crypto::hybrid::kem::HybridKemKey;
    use zkfmi_crypto::mode::PqcMode;
    use zkfmi_crypto::suite::Version;
    use zkfmi_crypto::traits::KemDecapsulator;

    const BASE_ASSET: [u8; 32] = [0x11; 32];
    const QUOTE_ASSET: [u8; 32] = [0x22; 32];
    const START_TIME: u64 = 1_790_000_000;

    fn test_policy() -> DeploymentCryptoPolicy {
        DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "oclob-pqc-producer-e2e".to_owned(),
            mode: PqcMode::On,
        }
    }

    fn fresh_id() -> Digest512 {
        let mut bytes = [0u8; 64];
        OsRng.fill_bytes(&mut bytes);
        Digest512::from_bytes(bytes)
    }

    struct TestParty {
        delivery: HybridKemKey,
        key: SpendingKey,
    }

    impl TestParty {
        fn new() -> Self {
            Self {
                delivery: HybridKemKey::generate().unwrap(),
                key: SpendingKey::generate(&mut OsRng).unwrap(),
            }
        }

        fn owner(&self, policy: &DeploymentCryptoPolicy) -> Digest512 {
            self.key.commitment(policy).unwrap()
        }

        fn payee(&self, policy: &DeploymentCryptoPolicy) -> Recipient {
            Recipient {
                owner: self.owner(policy),
                delivery_key: self.delivery.public_key(),
            }
        }
    }

    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn commit_on_state(
        state: &mut State,
        authorizer: &QuorumAuthorizer,
        signers: &BTreeMap<String, GovernanceSigner>,
        request: TransitionRequest,
        proof: &[u8],
        ts: u64,
    ) {
        let op = request.statement.operation_id;
        let apply = |s: &mut State, action: Action| {
            let before = s.root();
            let stmt = action.approval_statement().unwrap();
            let approval = authorizer.approve(stmt, before, signers).unwrap();
            let bytes = action.encode(&approval, before).unwrap();
            s.apply(&bytes, authorizer, ts).unwrap();
        };
        apply(state, Action::begin(request));
        for index in 0..proof.len().div_ceil(PROOF_CHUNK_BYTES) {
            let chunk = ProofChunk::from_proof(op, proof, index as u32).unwrap();
            apply(state, Action::Chunk(chunk));
        }
        apply(state, Action::Commit(op));
        assert!(state.research_pqc_notes.receipt(&op).is_some());
    }

    fn dummy_cluster(policy: &DeploymentCryptoPolicy) -> (ClusterPublicConfig, MarketServiceConfig, PathBuf, TempDir) {
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("oclob-pqc-prod-{}-{suffix}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let journal_path = dir.join("market.journal");
        let node_keys: [NodeEncryptionKey; 7] =
            std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap().public_key().unwrap());
        let nodes = (0..7)
            .map(|i| {
                let sk = SigningKey::from_bytes(&[(i as u8) + 1; 64]);
                ClusterNodePublic {
                    party: i as u16,
                    host: "127.0.0.1".into(),
                    rpc_port: 18000 + i as u16,
                    proof_port: 19000 + i as u16,
                    server_name: format!("node-{i}.local"),
                    tls_certificate_sha256: [(i as u8) + 10; 32],
                    share_encryption_key: node_keys[i].clone(),
                    receipt_verifying_key: sk.verifying_key().to_bytes(),
                }
            })
            .collect::<Vec<_>>();
        let cluster = ClusterPublicConfig {
            version: 6,
            deployment_crypto_policy: policy.clone(),
            market_id: "SEC-CASH".into(),
            program: "oclob_match_v1".into(),
            settlement_release_threshold: 3,
            nodes,
        };
        let config = MarketServiceConfig {
            deployment_crypto_policy: policy.clone(),
            endpoint: MarketEndpoint {
                host: "127.0.0.1".into(),
                port: 18100,
                server_name: "market.local".into(),
                certificate_sha256: [0x31; 32],
            },
            participants: vec![[0x41; 32]],
            journal: journal_path.clone(),
            journal_key: dir.join("market.key"),
            base_asset: BASE_ASSET,
            quote_asset: QUOTE_ASSET,
        };
        (cluster, config, journal_path, TempDir(dir))
    }

    #[test]
    fn pqc_producer_journal_to_defmi_vm_fill_end_to_end() {
        let policy = test_policy();
        let all_signers = public_development_keys_for_policy(&policy).unwrap();
        let nodes_vk = all_signers
            .iter()
            .map(|(n, s)| (n.clone(), s.verifying_key()))
            .collect();
        let authorizer = QuorumAuthorizer::new_for_deployment(
            nodes_vk,
            3,
            1,
            &policy.deployment_id,
            policy.clone(),
        )
        .unwrap();
        let quorum_signers: BTreeMap<String, GovernanceSigner> =
            all_signers.into_iter().take(3).collect();

        let mut vm_state = State {
            deployment_crypto_policy: Some(policy.clone()),
            ..State::default()
        };

        let seller = TestParty::new();
        let buyer = TestParty::new();
        let venue_nodes = venue::deal_nodes(&mut OsRng).unwrap();
        let venue_authority = venue::authority(&policy, &venue_nodes, &mut OsRng).unwrap();

        // 1. Issue 100 securities to seller and 10_000 cash to buyer on the real DeFMI VM.
        let sec_terms = IssuanceTerms {
            asset_id: BASE_ASSET,
            amount: 100,
        };
        let sec_issue = proof::draft_issue(
            &policy,
            vm_state.root(),
            fresh_id(),
            &sec_terms,
            &[(100, &seller.payee(&policy))],
            &mut OsRng,
        )
        .unwrap();
        let sec_issue_refs: Vec<&NoteOpening> = sec_issue.outputs.iter().collect();
        let sec_issue_proof =
            proof::prove(&sec_issue.statement, Basis::Issue(&sec_terms), &[], &sec_issue_refs)
                .unwrap();
        commit_on_state(
            &mut vm_state,
            &authorizer,
            &quorum_signers,
            TransitionRequest::new(
                sec_issue.statement,
                BasisRequest::Issue { terms: sec_terms },
                &sec_issue_proof,
            ),
            &sec_issue_proof,
            START_TIME,
        );
        let sec_opening = sec_issue.outputs.into_iter().next().unwrap();

        let cash_terms = IssuanceTerms {
            asset_id: QUOTE_ASSET,
            amount: 10_000,
        };
        let cash_issue = proof::draft_issue(
            &policy,
            vm_state.root(),
            fresh_id(),
            &cash_terms,
            &[(10_000, &buyer.payee(&policy))],
            &mut OsRng,
        )
        .unwrap();
        let cash_issue_refs: Vec<&NoteOpening> = cash_issue.outputs.iter().collect();
        let cash_issue_proof = proof::prove(
            &cash_issue.statement,
            Basis::Issue(&cash_terms),
            &[],
            &cash_issue_refs,
        )
        .unwrap();
        commit_on_state(
            &mut vm_state,
            &authorizer,
            &quorum_signers,
            TransitionRequest::new(
                cash_issue.statement,
                BasisRequest::Issue { terms: cash_terms },
                &cash_issue_proof,
            ),
            &cash_issue_proof,
            START_TIME + 1,
        );
        let cash_opening = cash_issue.outputs.into_iter().next().unwrap();

        // 2. Reserve 100 securities (seller) and 8_000 cash (buyer, with 2_000 change).
        let window_notes = vm_state.research_pqc_notes.notes(0, 2).unwrap();
        let window = Window {
            start: 0,
            commitments: window_notes.iter().map(|n| n.commitment).collect(),
        };
        let sec_res_id = fresh_id();
        let sec_res_draft = proof::draft_reserve(
            &policy,
            vm_state.root(),
            sec_res_id,
            &window,
            &[SpentNote {
                opening: &sec_opening,
                spending_key: &seller.key,
                position: 0,
            }],
            &Escrow {
                value: 100,
                owner: seller.owner(&policy),
                venue: venue_authority,
                mandate: fresh_id(),
                expires_at: START_TIME + 3600,
            },
            &[],
            &mut OsRng,
        )
        .unwrap();
        let sec_res_refs: Vec<&NoteOpening> = sec_res_draft.outputs.iter().collect();
        let sec_res_proof = proof::prove(
            &sec_res_draft.statement,
            Basis::Transfer(&window),
            &[SpentNote {
                opening: &sec_opening,
                spending_key: &seller.key,
                position: 0,
            }],
            &sec_res_refs,
        )
        .unwrap();
        commit_on_state(
            &mut vm_state,
            &authorizer,
            &quorum_signers,
            TransitionRequest::new(
                sec_res_draft.statement,
                BasisRequest::Transfer {
                    window_start: 0,
                    window_notes: 2,
                },
                &sec_res_proof,
            ),
            &sec_res_proof,
            START_TIME + 2,
        );
        let sec_reserved_opening = sec_res_draft.outputs.into_iter().next().unwrap();

        let cash_res_id = fresh_id();
        let cash_res_draft = proof::draft_reserve(
            &policy,
            vm_state.root(),
            cash_res_id,
            &window,
            &[SpentNote {
                opening: &cash_opening,
                spending_key: &buyer.key,
                position: 1,
            }],
            &Escrow {
                value: 8_000,
                owner: buyer.owner(&policy),
                venue: venue_authority,
                mandate: fresh_id(),
                expires_at: START_TIME + 3600,
            },
            &[(2_000, &buyer.payee(&policy))],
            &mut OsRng,
        )
        .unwrap();
        let cash_res_refs: Vec<&NoteOpening> = cash_res_draft.outputs.iter().collect();
        let cash_res_proof = proof::prove(
            &cash_res_draft.statement,
            Basis::Transfer(&window),
            &[SpentNote {
                opening: &cash_opening,
                spending_key: &buyer.key,
                position: 1,
            }],
            &cash_res_refs,
        )
        .unwrap();
        commit_on_state(
            &mut vm_state,
            &authorizer,
            &quorum_signers,
            TransitionRequest::new(
                cash_res_draft.statement,
                BasisRequest::Transfer {
                    window_start: 0,
                    window_notes: 2,
                },
                &cash_res_proof,
            ),
            &cash_res_proof,
            START_TIME + 3,
        );
        let cash_reserved_opening = cash_res_draft.outputs.into_iter().next().unwrap();

        // 3. Construct an agreed OCLOB matching round (slot 0: qty=25, price=104 => notional=2_600).
        let (cluster, config, journal_path, _tmp) = dummy_cluster(&policy);
        let coordinator_key = SigningKey::from_bytes(&[0x55; 64]);
        let arriving_comm = OrderCommitment([0x77; 32]);
        let resting_comm = OrderCommitment([0x66; 32]);
        let mut ordering = OrderingCommittee::deterministic_for_demo().unwrap();
        let cert = ordering
            .certify("SEC-CASH", arriving_comm, START_TIME + 3600, START_TIME + 4)
            .unwrap();
        let plan = RoundPlan::sign(
            cert,
            vec![resting_comm],
            START_TIME + 4,
            START_TIME + 300,
            &coordinator_key,
        )
        .unwrap();

        let mut slots_vec = vec![
            MpcSlotResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0,
            };
            MAX_MATCH_SLOTS
        ];
        slots_vec[0] = MpcSlotResult {
            matched: true,
            trade_price: 104,
            trade_quantity: 25,
        };
        let batch_result = MpcBatchResult {
            slots: slots_vec,
            arriving_remaining: 0,
            public_levels: Some(Vec::new()),
        };
        let public_output_sha256 = [0xAB; 32];
        let execution = AgreedRoundExecution {
            result: batch_result.clone(),
            receipts: vec![NodeExecutionReceipt {
                version: 2,
                party: 0,
                round_id: plan.round_id,
                generation: 1,
                round_commitment: [0x12; 32],
                program_sha256: [0x34; 32],
                artifact_sha256: [0x56; 32],
                private_parent_digest: [0x78; 32],
                private_state_sha256: [0xCD; 32],
                public_output_sha256,
                result: batch_result,
                depth_attestation: None,
                execution_ms: 10,
                signer: [0x01; 32],
                signature: Vec::new(),
            }],
        };

        // 4. Run the real producer -> persist into real encrypted MarketJournal -> reload.
        let sec_res = vm_state
            .research_pqc_notes
            .reservation(&sec_res_id)
            .unwrap()
            .clone();
        let cash_res = vm_state
            .research_pqc_notes
            .reservation(&cash_res_id)
            .unwrap()
            .clone();
        let sec_shares = venue::deal_reservation(&sec_reserved_opening, &mut OsRng).unwrap();
        let cash_shares = venue::deal_reservation(&cash_reserved_opening, &mut OsRng).unwrap();

        // Mirror state for deterministic root-chaining during quorum approval of Begin/Chunk/Commit.
        struct StateChainingAuthorizer<'a> {
            state: State,
            authorizer: &'a QuorumAuthorizer,
            signers: &'a BTreeMap<String, GovernanceSigner>,
            timestamp: u64,
        }
        impl PqcActionAuthorizer for StateChainingAuthorizer<'_> {
            fn current_canonical_root(&mut self) -> Result<[u8; 32], String> {
                Ok(self.state.root())
            }
            fn approve_action(
                &mut self,
                action: &Action,
            ) -> Result<([u8; 32], QuorumApproval), String> {
                let before = self.state.root();
                let stmt = action.approval_statement()?;
                let approval = self.authorizer.approve(stmt, before, self.signers)?;
                let tx_bytes = action.encode(&approval, before)?;
                self.state.apply(&tx_bytes, self.authorizer, self.timestamp)?;
                Ok((before, approval))
            }
        }
        let mut chaining = StateChainingAuthorizer {
            state: vm_state.clone(),
            authorizer: &authorizer,
            signers: &quorum_signers,
            timestamp: START_TIME + 4,
        };
        let produced = produce_pqc_round_settlement_bundle(
            &policy,
            BASE_ASSET,
            QUOTE_ASSET,
            &plan,
            &execution,
            &[0],
            &venue_nodes,
            &[PqcMatchedSlotInput {
                slot: 0,
                securities_reservation: &sec_res,
                cash_reservation: &cash_res,
                securities_shares: &sec_shares,
                cash_shares: &cash_shares,
                buyer_initial_reserve_amount: 8_000,
            }],
            &mut chaining,
        )
        .unwrap();

        let journal =
            MarketJournal::open(&journal_path, &[0x99; 32], &config, &cluster, true).unwrap();
        let id = arriving_comm.hex();
        let market_id = canonical_market_id(&BASE_ASSET, &QUOTE_ASSET);
        journal
            .save_pqc_settlement_bundle(
                &id,
                &produced.bundle,
                &policy,
                market_id,
                plan.round_id,
                public_output_sha256,
                &[0],
                START_TIME + 4,
            )
            .unwrap();

        // 5. Reload from encrypted journal and execute EVERY payload on the real DeFMI VM state!
        let reloaded: PqcRoundSettlementBundle = journal
            .get(&format!("pqc-settlement:{id}"))
            .unwrap()
            .expect("journal must contain persisted PQC settlement bundle");
        reloaded
            .verify_all(&policy, market_id, plan.round_id, public_output_sha256, &[0])
            .unwrap();

        let slot_tx = &reloaded.slots[0];
        let begin_env = TransactionEnvelope::new(BEGIN_METHOD, slot_tx.begin_params.clone())
            .unwrap()
            .encode()
            .unwrap();
        vm_state
            .apply(&begin_env, &authorizer, START_TIME + 4)
            .unwrap();
        for chunk in &slot_tx.chunk_params {
            let chunk_env = TransactionEnvelope::new(CHUNK_METHOD, chunk.clone())
                .unwrap()
                .encode()
                .unwrap();
            vm_state
                .apply(&chunk_env, &authorizer, START_TIME + 4)
                .unwrap();
        }
        let commit_env = TransactionEnvelope::new(COMMIT_METHOD, slot_tx.commit_params.clone())
            .unwrap()
            .encode()
            .unwrap();
        vm_state
            .apply(&commit_env, &authorizer, START_TIME + 4)
            .unwrap();

        // 6. Query real DeFMI `pqcNoteReceipt` and verify statementDigest + proofSha512 + derived notes!
        let receipt_resp = vm_state
            .research_pqc_notes
            .query(
                "defmivm.pqcNoteReceipt",
                &json!({ "operationId": slot_tx.operation_id_hex }),
            )
            .unwrap();
        let receipt = receipt_resp.get("receipt").and_then(|r| r.as_object()).unwrap();
        assert_eq!(
            receipt.get("statementDigest").and_then(|v| v.as_str()),
            Some(slot_tx.statement_digest_hex.as_str())
        );
        assert_eq!(
            receipt.get("proofSha512").and_then(|v| v.as_str()),
            Some(slot_tx.proof_sha512_hex.as_str())
        );
        // On-chain note list now contains the 2 fill proceeds notes (buyer securities=25, seller cash=2_600).
        assert_eq!(vm_state.research_pqc_notes.note_count(), 5);
        assert_eq!(
            vm_state
                .research_pqc_notes
                .reservation(&sec_res_id)
                .unwrap()
                .head
                .sequence,
            1
        );
        assert_eq!(
            vm_state
                .research_pqc_notes
                .reservation(&cash_res_id)
                .unwrap()
                .head
                .sequence,
            1
        );
    }
}
