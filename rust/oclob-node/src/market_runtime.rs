//! Scenario-independent native market pipeline. Inputs are certified encrypted
//! orders; all matching and cryptographic work uses the existing node/DeFMI APIs.
use crate::PrivateStateFinality;
use crate::corporate_api::request_claim_authorizations;
use crate::edge_client::{
    AgreedRoundExecution, collect_order_certificate, collect_threshold_capability_release,
    execute_agreed_round, finalize_agreed_private_state,
};
use crate::executor::RoundPlan;
use crate::market_journal::{MarketBookEntry, MarketCompletedRound, MarketJournal};
use crate::market_network::MarketServiceConfig;
use crate::native_finality::{NativeFinalityRecord, NativeFinalityRequest, aggregate_finality};
use crate::network::{
    ClientIdentityConfig, ClusterPublicConfig, client_tls_context, load_application_signing_seed,
};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use defmi::application_reservation::ApplicationReserveScope;
use defmi::application_settlement::ApplicationNoteFillBatch;
use defmi::avalanche::{AvalancheClient, AvalancheNoteBridge};
use defmi::facility::QuorumAuthorizer;
use oclob_core::application_crypto::SigningKey;
use oclob_ordering::OrderCertificate;
use oclob_settlement::collaborative::{
    CollaborativeFillRequest, collaborative_job_id, load_fill, prove_fill,
};
use oclob_settlement::native::{
    NativeFillAuthorizationRequest, NativeFillClaimAuthorizations, NativeReservationAuthority,
    certify_native_fill, native_batch_binding, native_claim_authorization_issue,
    prepare_native_fill, project_pending_native_head,
};
use oclob_settlement::pretrade::PrivateAdmissionClient;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use zkpi_committee::node_service::client_ssl_context;
use zkpi_committee::proof_client::ProofPartyTlsClient;
use zkpi_proofs::price_limit::PriceLimitDirection;

#[derive(Clone, Deserialize, Serialize)]
struct Settled {
    transaction_id: String,
    block_id: String,
    before_root: [u8; 32],
    after_root: [u8; 32],
    height: u64,
    statement: [u8; 32],
}
pub struct NativeMarketRuntime {
    pub cluster: ClusterPublicConfig,
    pub coordinator: ClientIdentityConfig,
    pub settlement: ClientIdentityConfig,
    pub config: MarketServiceConfig,
    pub journal: Arc<MarketJournal>,
    pub committee: Vec<u8>,
    pub issuer: Vec<u8>,
}
impl NativeMarketRuntime {
    pub fn pump(&self) -> Result<bool, String> {
        let lifecycle = self.journal.next_lifecycle()?;
        let Some(input) = self.journal.next()? else {
            return match lifecycle {
                Some((id, record)) => self.confirm_lifecycle(&id, &record),
                None => Ok(false),
            };
        };
        let id = input.receipt.commitment().hex();
        let certificate_key = format!("certificate:{id}");
        let plan_key = format!("plan:{id}");
        let saved_plan: Option<RoundPlan> = self.journal.get(&plan_key)?;
        if saved_plan.is_none() {
            if let Some((key, record)) = lifecycle {
                return self.confirm_lifecycle(&key, &record);
            }
        }
        let book = self.journal.active_book()?;
        // Only an issued plan could already have executed at a party. Quorum
        // votes alone do not authorize running a round over a full legacy book.
        if saved_plan.is_none() && book.len() >= oclob_core::MAX_MATCH_SLOTS {
            return Ok(false);
        }
        let saved_certificate: Option<OrderCertificate> = self.journal.get(&certificate_key)?;
        let tls = client_tls_context(
            &self.coordinator.tls_certificate,
            &self.coordinator.tls_private_key,
            &self.coordinator.tls_ca,
        )
        .map_err(err)?;
        let certificate: OrderCertificate = match saved_certificate {
            Some(saved) => saved,
            None => {
                input.verify(&self.cluster, now()?)?;
                let cert = collect_order_certificate(
                    &self.cluster,
                    &tls,
                    self.journal.ordering_head()?.as_ref(),
                    input.receipt.commitment(),
                    input.receipt.manifest.retention_deadline,
                    Duration::from_secs(30),
                )
                .map_err(err)?;
                self.journal
                    .put(&format!("certificate:{id}"), &cert, now()?, u64::MAX)?
            }
        };
        let plan: RoundPlan = match saved_plan {
            Some(saved) => saved,
            None => {
                let key = SigningKey::from_bytes(
                    &load_application_signing_seed(&self.coordinator.application_signing_key)
                        .map_err(err)?,
                );
                let at = now()?;
                let expiry = book.iter().try_fold(
                    input.receipt.manifest.retention_deadline.min(at + 300),
                    |deadline, entry| {
                        Ok::<_, String>(
                            deadline.min(
                                self.journal
                                    .ingress(entry.commitment)?
                                    .receipt
                                    .manifest
                                    .retention_deadline,
                            ),
                        )
                    },
                )?;
                let plan = RoundPlan::sign(
                    certificate.clone(),
                    book.iter().map(|e| e.commitment).collect(),
                    at,
                    expiry,
                    &key,
                )
                .map_err(err)?;
                self.journal.save_plan(&plan)?
            }
        };
        let execution: AgreedRoundExecution = match self.journal.get(&format!("execution:{id}"))? {
            Some(saved) => saved,
            None => {
                let result =
                    execute_agreed_round(&self.cluster, &tls, &plan, Duration::from_secs(300))
                        .map_err(err)?;
                self.journal
                    .put(&format!("execution:{id}"), &result, now()?, u64::MAX)?
            }
        };
        let slots = execution
            .result
            .slots
            .iter()
            .enumerate()
            .filter_map(|(slot, fill)| fill.matched.then_some(slot))
            .collect::<Vec<_>>();
        let settled = if slots.is_empty() {
            None
        } else {
            Some(self.settle(&id, &plan, &execution, &slots)?)
        };
        let mut next = Vec::new();
        for (slot, entry) in book.iter().enumerate() {
            let spent = execution
                .result
                .slots
                .get(slot)
                .ok_or("market result omitted a resting slot")?
                .trade_quantity;
            let remaining = entry
                .remaining
                .checked_sub(spent)
                .ok_or("market result exceeds resting quantity")?;
            if remaining > 0 {
                next.push(MarketBookEntry {
                    commitment: entry.commitment,
                    remaining,
                });
            }
        }
        if execution.result.arriving_remaining > 0 {
            next.push(MarketBookEntry {
                commitment: input.receipt.commitment(),
                remaining: execution.result.arriving_remaining,
            });
        }
        let finality_receipts = if settled.is_some() {
            self.journal
                .get(&format!("depth-finality:{id}"))?
                .ok_or("depth finality not durable")?
        } else {
            Vec::new()
        };
        let public_snapshot = Some(crate::public_depth::FinalizedPublicBook::from_execution(
            &self.cluster,
            &plan,
            &execution,
            finality_receipts,
        )?);
        let done = MarketCompletedRound {
            certificate,
            result: execution.result,
            book: next,
            transaction_id: settled.as_ref().map(|s| s.transaction_id.clone()),
            canonical_root: settled.as_ref().map(|s| s.after_root),
            finality_observations: slots.len() * 7,
            public_snapshot,
        };
        self.journal
            .put::<MarketCompletedRound>(&format!("done:{id}"), &done, now()?, u64::MAX)?;
        Ok(true)
    }

    fn confirm_lifecycle(
        &self,
        id: &str,
        lifecycle: &crate::market_journal::MarketLifecycleRecord,
    ) -> Result<bool, String> {
        let command = lifecycle.ingress.command.digest()?;
        let tls = client_tls_context(
            &self.coordinator.tls_certificate,
            &self.coordinator.tls_private_key,
            &self.coordinator.tls_ca,
        )
        .map_err(err)?;
        for (index, node) in self
            .cluster
            .nodes
            .iter()
            .enumerate()
            .skip(lifecycle.finalities.len())
        {
            let rpc = crate::network::NodeRpcClient::new(
                node.endpoint(),
                tls.clone(),
                Duration::from_secs(30),
            )
            .map_err(err)?;
            let Some(finality) = rpc.lifecycle_finality(command).map_err(err)? else {
                return Ok(false);
            };
            if finality.target != lifecycle.ingress.command.target {
                return Err("node confirmed a different lifecycle target".into());
            }
            if index == 0 {
                self.verify_lifecycle_transaction(&finality)?;
            }
            self.journal
                .save_lifecycle_finality(id, index, &finality, now()?)?;
        }
        Ok(true)
    }

    fn verify_lifecycle_transaction(
        &self,
        finality: &crate::native_lifecycle::LifecycleFinality,
    ) -> Result<(), String> {
        let tls = client_ssl_context(
            &self.coordinator.tls_certificate,
            &self.coordinator.tls_private_key,
            &self.coordinator.tls_ca,
        )?;
        let private = PrivateAdmissionClient::new(
            "oclob-defmi",
            9443,
            "oclob-defmi",
            tls,
            Duration::from_secs(120),
        )?;
        let accepted = private.chain()?.wait_accepted(
            &finality.transaction_id,
            Duration::from_secs(10),
            Duration::from_millis(100),
        )?;
        crate::native_finality::validate_accepted(
            &finality.transaction_id,
            finality.statement,
            finality.before_root,
            &accepted,
        )?;
        if accepted.block_id != finality.block_id
            || accepted.height != finality.height
            || accepted.after_root != finality.after_root
        {
            return Err("node finality differs from the accepted DeFMI release".into());
        }
        Ok(())
    }

    /// Verify a post-quantum single-circuit match settlement proof against this
    /// market runtime's deployment policy and canonical match commitments.
    pub fn verify_pqc_match_settlement(
        &self,
        binding: &crate::pqc_settlement::MatchSettlementBinding,
        proof: &crate::pqc_settlement::PqcMatchSettlementProof,
    ) -> Result<(), String> {
        crate::deployment_policy::require_same(
            &self.cluster.deployment_crypto_policy,
            &self.config.deployment_crypto_policy,
        )?;
        proof.verify(&self.config.deployment_crypto_policy, binding)
    }

    /// Produce, verify, and durably persist `pqc-settlement:{id}` into `self.journal`
    /// from an agreed `PqcMode::On` matching round so `settle_pqc` can submit it to DeFMI.
    #[allow(clippy::too_many_arguments)]
    pub fn produce_pqc_settlement_bundle(
        &self,
        id: &str,
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
        venue_nodes: &[defmi::pqc_notes::venue::Node],
        slot_inputs: &[crate::pqc_producer::PqcMatchedSlotInput<'_>],
        action_authorizer: &mut impl crate::pqc_producer::PqcActionAuthorizer,
    ) -> Result<crate::pqc_producer::PqcProducedRound, String> {
        crate::deployment_policy::require_same(
            &self.cluster.deployment_crypto_policy,
            &self.config.deployment_crypto_policy,
        )?;
        let produced = crate::pqc_producer::produce_pqc_round_settlement_bundle(
            &self.config.deployment_crypto_policy,
            self.config.base_asset,
            self.config.quote_asset,
            plan,
            execution,
            slots,
            venue_nodes,
            slot_inputs,
            action_authorizer,
        )?;
        let output = execution
            .receipts
            .first()
            .ok_or("market execution has no node receipts")?
            .public_output_sha256;
        let market_id = crate::pqc_settlement::canonical_market_id(
            &self.config.base_asset,
            &self.config.quote_asset,
        );
        self.journal.save_pqc_settlement_bundle(
            id,
            &produced.bundle,
            &self.config.deployment_crypto_policy,
            market_id,
            plan.round_id,
            output,
            slots,
            now()?,
        )?;
        Ok(produced)
    }

    /// End-to-end `PqcMode::On` settlement path: verifies every matched slot's single-circuit
    /// VOLE-in-the-head settlement proof against canonical `(policy, market_id, round_id, slot,
    /// output)`, submits the real DeFMI PQC note lifecycle RPCs
    /// (`defmivm.issuePqcNoteBegin` -> `ProofChunk` -> `Commit`), confirms canonical proof
    /// acceptance via `defmivm.pqcNoteReceipt`, and finalizes agreed private state.
    fn settle_pqc(
        &self,
        id: &str,
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
    ) -> Result<Settled, String> {
        let settlement_tls = client_tls_context(
            &self.settlement.tls_certificate,
            &self.settlement.tls_private_key,
            &self.settlement.tls_ca,
        )
        .map_err(err)?;
        let proof_tls = client_ssl_context(
            &self.coordinator.tls_certificate,
            &self.coordinator.tls_private_key,
            &self.coordinator.tls_ca,
        )?;
        let private = PrivateAdmissionClient::new(
            "oclob-defmi",
            9443,
            "oclob-defmi",
            proof_tls,
            Duration::from_secs(120),
        )?;
        let client = private.chain()?;
        let output = execution
            .receipts
            .first()
            .ok_or("market execution has no node receipts")?
            .public_output_sha256;
        let market_id = crate::pqc_settlement::canonical_market_id(
            &self.config.base_asset,
            &self.config.quote_asset,
        );
        let bundle: crate::pqc_settlement::PqcRoundSettlementBundle = self
            .journal
            .get(&format!("pqc-settlement:{id}"))?
            .ok_or(
                "PqcMode::On settlement requires a verified PqcRoundSettlementBundle in market journal",
            )?;
        bundle.verify_all(
            &self.config.deployment_crypto_policy,
            market_id,
            plan.round_id,
            output,
            slots,
        )?;
        let settled: Settled = match self.journal.get(&format!("settled:{id}"))? {
            Some(saved) => saved,
            None => {
                let mut last_tx_id = String::new();
                let mut last_block_id = String::new();
                let mut last_height = 0u64;
                let mut first_before_root = [0u8; 32];
                let mut last_after_root = [0u8; 32];
                let mut combined_stmt = Sha256::new();
                combined_stmt.update(b"OCLOB:PQC-SETTLED-ROUND:v1");
                combined_stmt.update(plan.round_id);
                combined_stmt.update(output);

                let poll_accepted = |tx_id: &str| -> Result<serde_json::Value, String> {
                    for _ in 0..120 {
                        let status = client.call("defmivm.txStatus", json!({ "txID": tx_id }))?;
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
                    Err(format!("timed out waiting for DeFMI PQC tx {tx_id} acceptance"))
                };

                for (idx, slot_tx) in bundle.slots.iter().enumerate() {
                    let begin_resp =
                        client.call("defmivm.issuePqcNoteBegin", slot_tx.begin_params.clone())?;
                    let begin_tx_id = begin_resp
                        .get("txID")
                        .and_then(|v| v.as_str())
                        .ok_or("defmivm.issuePqcNoteBegin missing txID")?;
                    let begin_status = poll_accepted(begin_tx_id)?;
                    if idx == 0 {
                        if let Some(hex_root) =
                            begin_status.get("beforeRoot").and_then(|v| v.as_str())
                        {
                            let bytes = hex::decode(hex_root).map_err(err)?;
                            if bytes.len() == 32 {
                                first_before_root.copy_from_slice(&bytes);
                            }
                        }
                    }
                    for chunk in &slot_tx.chunk_params {
                        let chunk_resp =
                            client.call("defmivm.issuePqcNoteProofChunk", chunk.clone())?;
                        let chunk_tx_id = chunk_resp
                            .get("txID")
                            .and_then(|v| v.as_str())
                            .ok_or("defmivm.issuePqcNoteProofChunk missing txID")?;
                        poll_accepted(chunk_tx_id)?;
                    }
                    let commit_resp =
                        client.call("defmivm.issuePqcNoteCommit", slot_tx.commit_params.clone())?;
                    let commit_tx_id = commit_resp
                        .get("txID")
                        .and_then(|v| v.as_str())
                        .ok_or("defmivm.issuePqcNoteCommit missing txID")?;
                    let commit_status = poll_accepted(commit_tx_id)?;
                    // Confirm canonical proof verification succeeded via `pqcNoteReceipt`
                    // and bind its `statementDigest` to `slot_tx.statement_digest`.
                    let receipt_resp = client.call(
                        "defmivm.pqcNoteReceipt",
                        json!({ "operationId": slot_tx.operation_id_hex }),
                    )?;
                    let receipt_obj = receipt_resp
                        .get("receipt")
                        .filter(|r| r.is_object())
                        .ok_or_else(|| {
                            format!(
                                "DeFMI PQC note commit did not produce a verified receipt for operation {}",
                                slot_tx.operation_id_hex
                            )
                        })?;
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
                    last_tx_id = commit_tx_id.to_owned();
                    last_block_id = commit_status
                        .get("blockID")
                        .and_then(|v| v.as_str())
                        .ok_or("accepted txStatus missing blockID")?
                        .to_owned();
                    last_height = commit_status
                        .get("height")
                        .and_then(|v| v.as_u64())
                        .ok_or("accepted txStatus missing height")?;
                    let after_hex = commit_status
                        .get("afterRoot")
                        .and_then(|v| v.as_str())
                        .ok_or("accepted txStatus missing afterRoot")?;
                    let after_bytes = hex::decode(after_hex).map_err(err)?;
                    if after_bytes.len() != 32 {
                        return Err("accepted txStatus afterRoot is not 32 bytes".into());
                    }
                    last_after_root.copy_from_slice(&after_bytes);
                    combined_stmt.update(slot_tx.statement_digest()?.as_bytes());
                }
                let record = Settled {
                    transaction_id: last_tx_id,
                    block_id: last_block_id,
                    before_root: first_before_root,
                    after_root: last_after_root,
                    height: last_height,
                    statement: combined_stmt.finalize().into(),
                };
                self.journal
                    .put(&format!("settled:{id}"), &record, now()?, u64::MAX)?
            }
        };
        let finality = PrivateStateFinality {
            round_id: plan.round_id,
            public_output_sha256: output,
            transition_digest: settled.statement,
            canonical_receipt_digest: settled.statement,
            canonical_height: settled.height,
        };
        let receipts = finalize_agreed_private_state(
            &self.cluster,
            &settlement_tls,
            plan,
            execution,
            finality,
            Duration::from_secs(30),
        )
        .map_err(err)?;
        self.journal
            .put::<Vec<crate::network::NodePrivateStateReceipt>>(
                &format!("depth-finality:{id}"),
                &receipts,
                now()?,
                u64::MAX,
            )?;
        Ok(settled)
    }

    fn settle(
        &self,
        id: &str,
        plan: &RoundPlan,
        execution: &AgreedRoundExecution,
        slots: &[usize],
    ) -> Result<Settled, String> {
        crate::deployment_policy::require_same(
            &self.cluster.deployment_crypto_policy,
            &self.config.deployment_crypto_policy,
        )?;
        if self.config.deployment_crypto_policy.mode == zkfmi_crypto::mode::PqcMode::On {
            return self.settle_pqc(id, plan, execution, slots);
        }
        let settlement_tls = client_tls_context(
            &self.settlement.tls_certificate,
            &self.settlement.tls_private_key,
            &self.settlement.tls_ca,
        )
        .map_err(err)?;
        let proof_tls = client_ssl_context(
            &self.coordinator.tls_certificate,
            &self.coordinator.tls_private_key,
            &self.coordinator.tls_ca,
        )?;
        let private = PrivateAdmissionClient::new(
            "oclob-defmi",
            9443,
            "oclob-defmi",
            proof_tls.clone(),
            Duration::from_secs(120),
        )?;
        let scope: ApplicationReserveScope =
            serde_json::from_value(private.call("scope", json!({}))?).map_err(err)?;
        let public =
            zkpi::frost::keys::PublicKeyPackage::deserialize(&self.committee).map_err(err)?;
        if scope.committee_key_digest
            != <[u8; 32]>::from(Sha256::digest(public.serialize().map_err(err)?))
        {
            return Err("market native scope differs from pinned committee".into());
        }
        let issuer = &self.issuer;
        if issuer.len() != 1984 {
            return Err("legacy issuer requires PQC re-enrollment".into());
        }
        let client = private.chain()?;
        let readonly = QuorumAuthorizer::read_only();
        let bridge = AvalancheNoteBridge::new(&readonly, &client);
        let mut parties = self
            .cluster
            .nodes
            .iter()
            .map(|n| {
                ProofPartyTlsClient::new(
                    &n.host,
                    n.proof_port,
                    proof_tls.clone(),
                    &n.server_name,
                    Duration::from_secs(120),
                )
            })
            .collect::<Vec<_>>();
        let output = execution
            .receipts
            .first()
            .ok_or("market execution has no node receipts")?
            .public_output_sha256;
        let requests: Vec<NativeFillAuthorizationRequest> =
            match self.journal.get(&format!("signed:{id}"))? {
                Some(saved) => saved,
                None => {
                    let open = |commitment| -> Result<NativeReservationAuthority, String> {
                        let input = self.journal.ingress(commitment)?;
                        let release = collect_threshold_capability_release(
                            &self.cluster,
                            &settlement_tls,
                            plan,
                            execution,
                            &input.receipt.manifest,
                            commitment,
                            Duration::from_secs(30),
                        )
                        .map_err(err)?;
                        let opened = release
                            .open_reservation(
                                &input.authority,
                                &input.receipt.manifest,
                                scope.venue_id,
                                scope.defmi_id,
                                issuer,
                                now()?,
                            )
                            .map_err(err)?;
                        Ok(NativeReservationAuthority::from(&opened))
                    };
                    let taker = open(plan.arriving)?;
                    let arriving = self.journal.ingress(plan.arriving)?;
                    let direction = if taker.permit.asset_id == self.config.quote_asset {
                        PriceLimitDirection::MaximumBuyPrice
                    } else if taker.permit.asset_id == self.config.base_asset {
                        PriceLimitDirection::MinimumSellPrice
                    } else {
                        return Err("arrival reservation is outside this market pair".into());
                    };
                    let mut taker_head =
                        client.application_reservation_snapshot(taker.permit.reservation_id)?;
                    let mut requests = Vec::new();
                    for (position, slot) in slots.iter().enumerate() {
                        let maker_commitment = *plan
                            .resting
                            .get(*slot)
                            .ok_or("matched slot has no original order")?;
                        let maker = open(maker_commitment)?;
                        let maker_input = self.journal.ingress(maker_commitment)?;
                        let maker_head =
                            client.application_reservation_snapshot(maker.permit.reservation_id)?;
                        let job = collaborative_job_id(plan.round_id, *slot, output)?;
                        load_fill(&mut parties, plan.round_id, *slot, job, output)?;
                        let proof = prove_fill(
                            &mut parties,
                            public.clone(),
                            CollaborativeFillRequest {
                                job_id: job,
                                market_proof_digest: output,
                                limit_direction: direction,
                                limit_commitment: point(
                                    arriving.receipt.manifest.field_commitments[1][0],
                                )?,
                                limit_context: Sha256::new()
                                    .chain_update(b"OCLOB:SIGNED-TAKER-LIMIT:v1")
                                    .chain_update(plan.arriving.0)
                                    .chain_update(plan.ordering_certificate.digest())
                                    .chain_update(output)
                                    .finalize()
                                    .into(),
                                taker_handle: point(taker.permit.participant_handle)?,
                                asset_id: self.config.base_asset,
                                deadline: maker_input
                                    .receipt
                                    .manifest
                                    .retention_deadline
                                    .min(arriving.receipt.manifest.retention_deadline),
                                now: now()?,
                            },
                        )?;
                        for (index, party) in parties.iter_mut().enumerate() {
                            party.call(
                                if [0, 3, 6].contains(&index) {
                                    "complete"
                                } else {
                                    "complete_observer"
                                },
                                json!({"job_id":hex::encode(job)}),
                            )?;
                        }
                        let claim_issue = native_claim_authorization_issue(
                            &proof,
                            &maker,
                            &taker,
                            &maker_head,
                            &taker_head,
                        )?;
                        let prior_fills = requests
                            .iter()
                            .map(|request: &NativeFillAuthorizationRequest| request.fill.clone())
                            .collect::<Vec<_>>();
                        let payer_authority =
                            if maker.permit.reservation_id == claim_issue.payer.reservation_id {
                                &maker
                            } else {
                                &taker
                            };
                        let payee_authority =
                            if maker.permit.reservation_id == claim_issue.payee.reservation_id {
                                &maker
                            } else {
                                &taker
                            };
                        let claim_authorizations = NativeFillClaimAuthorizations {
                            payer: request_claim_authorizations(
                                &payer_authority.claim_authorization_endpoint,
                                &self.coordinator,
                                claim_issue.payer.reservation_id,
                                &claim_issue,
                                &prior_fills,
                                payer_authority.order_signer,
                            )?,
                            payee: request_claim_authorizations(
                                &payee_authority.claim_authorization_endpoint,
                                &self.coordinator,
                                claim_issue.payee.reservation_id,
                                &claim_issue,
                                &prior_fills,
                                payee_authority.order_signer,
                            )?,
                        };
                        let mut fill = prepare_native_fill(
                            &proof,
                            scope.clone(),
                            &maker,
                            &taker,
                            &maker_head,
                            &taker_head,
                            &claim_authorizations,
                            position + 1 == slots.len() && execution.result.arriving_remaining == 0,
                        )?;
                        fill.batch = native_batch_binding(
                            &scope,
                            fill.before_root,
                            plan.round_id,
                            output,
                            slots,
                            *slot,
                        )?;
                        let mut request = NativeFillAuthorizationRequest {
                            round_id: plan.round_id,
                            slot: *slot,
                            fill,
                            maker,
                            taker: taker.clone(),
                            claim_authorizations,
                        };
                        request.fill = certify_native_fill(&mut parties, &request)?;
                        if position + 1 < slots.len() {
                            taker_head =
                                project_pending_native_head(&taker_head, &request.fill, now()?)?;
                        }
                        requests.push(request);
                    }
                    self.journal
                        .put(&format!("signed:{id}"), &requests, now()?, u64::MAX)?
                }
            };
        if requests.len() != slots.len()
            || requests.iter().zip(slots).any(|(r, s)| {
                r.slot != *s || r.round_id != plan.round_id || r.fill.mpc_result_digest != output
            })
        {
            return Err("durable native fill set differs from actual matching".into());
        }
        let batch = (requests.len() > 1).then(|| ApplicationNoteFillBatch {
            version: 1,
            fills: requests.iter().map(|r| r.fill.clone()).collect(),
        });
        let statement = match &batch {
            Some(b) => b.statement()?,
            None => requests[0].fill.signing_message()?,
        };
        let settled: Settled = match self.journal.get(&format!("settled:{id}"))? {
            Some(saved) => saved,
            None => {
                let accepted = match &batch {
                    Some(b) => bridge.settle_application_batch(b)?,
                    None => bridge.settle_application(&requests[0].fill)?,
                };
                let settled = Settled {
                    transaction_id: accepted.tx_id,
                    block_id: accepted.block_id,
                    before_root: accepted.before_root,
                    after_root: accepted.after_root,
                    height: accepted.height,
                    statement: accepted.statement,
                };
                if std::env::var("OCLOB_MARKET_CRASH_AFTER_CANONICAL")
                    .ok()
                    .as_deref()
                    == Some("1")
                {
                    // Test observation only; recovery MUST resubmit the saved
                    // signed request, never use this record to advance state.
                    self.journal.put::<Settled>(
                        &format!("fault-observation:{id}"),
                        &settled,
                        now()?,
                        u64::MAX,
                    )?;
                    eprintln!(
                        "market recovery test stopped after canonical settlement; exact signed request retained"
                    );
                    std::process::exit(75);
                }
                self.journal
                    .put(&format!("settled:{id}"), &settled, now()?, u64::MAX)?
            }
        };
        let finality = PrivateStateFinality {
            round_id: plan.round_id,
            public_output_sha256: output,
            transition_digest: statement,
            canonical_receipt_digest: settled.statement,
            canonical_height: settled.height,
        };
        for request in &requests {
            let confirm = NativeFinalityRequest {
                authorization: request.clone(),
                transaction_id: settled.transaction_id.clone(),
                batch: batch.clone(),
            };
            for party in &mut parties {
                let record: NativeFinalityRecord = serde_json::from_value(party.call(
                    "confirm_oclob_native_finality",
                    serde_json::to_value(&confirm).map_err(err)?,
                )?)
                .map_err(err)?;
                if record.transaction_id != settled.transaction_id
                    || record.before_root != settled.before_root
                    || record.after_root != settled.after_root
                    || record.block_id != settled.block_id
                    || aggregate_finality(&BTreeMap::from([(record.slot, record.clone())]))?
                        != finality
                {
                    return Err(
                        "market node canonical observation differs from committed transaction"
                            .into(),
                    );
                }
            }
        }
        let receipts = finalize_agreed_private_state(
            &self.cluster,
            &settlement_tls,
            plan,
            execution,
            finality,
            Duration::from_secs(30),
        )
        .map_err(err)?;
        self.journal
            .put::<Vec<crate::network::NodePrivateStateReceipt>>(
                &format!("depth-finality:{id}"),
                &receipts,
                now()?,
                u64::MAX,
            )?;
        Ok(settled)
    }
}
pub fn now() -> Result<u64, String> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|t| t.as_secs())
        .map_err(err)
}
fn point(bytes: [u8; 32]) -> Result<RistrettoPoint, String> {
    CompressedRistretto(bytes)
        .decompress()
        .ok_or("invalid public commitment".into())
}
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}
