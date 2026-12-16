//! Resident market progress uses the pinned crash-atomic encrypted outbox.
//! No participant signing key, credential or plaintext order belongs here.

use crate::executor::RoundPlan;
use crate::market_network::{MarketIngress, MarketLifecycleIngress, MarketServiceConfig};
use crate::network::ClusterPublicConfig;
use defmi::application_settlement::ApplicationReleaseReason;
use oclob_core::application_crypto::VerifyingKey;
use oclob_core::OrderCommitment;
use oclob_ordering::{CommitteePolicy, OrderCertificate};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use zkpi_defmi_sdk::corporate::CorporateOutbox;

#[derive(Clone, Deserialize, Serialize)]
pub struct MarketBookEntry {
    pub commitment: OrderCommitment,
    /// Intentionally disclosed only by the certified MPC result.
    pub remaining: u64,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct MarketCompletedRound {
    pub certificate: OrderCertificate,
    pub result: oclob_core::MpcBatchResult,
    pub book: Vec<MarketBookEntry>,
    pub transaction_id: Option<String>,
    pub canonical_root: Option<[u8; 32]>,
    pub finality_observations: usize,
    #[serde(default)]
    pub public_snapshot: Option<crate::public_depth::FinalizedPublicBook>,
}

#[derive(Clone, Deserialize, Serialize)]
pub struct MarketLifecycleRecord {
    #[serde(deserialize_with = "read_local_lifecycle")]
    pub ingress: MarketLifecycleIngress,
    /// Results are appended after each node independently confirms the
    /// accepted release. A partial vector means received, not retired.
    pub finalities: Vec<crate::native_lifecycle::LifecycleFinality>,
}

fn read_local_lifecycle<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<MarketLifecycleIngress, D::Error> {
    Ok(crate::market_network::LocalLifecycleReceipt::deserialize(deserializer)?.input)
}

impl MarketLifecycleRecord {
    fn finalized_target(&self) -> Result<Option<OrderCommitment>, String> {
        if self.finalities.len() < 7 {
            return Ok(None);
        }
        if self.finalities.len() != 7 {
            return Err("market lifecycle has excess node finality receipts".into());
        }
        let first = &self.finalities[0];
        let command = self.ingress.command.digest()?;
        if self.finalities.iter().any(|f| f != first)
            || first.command != command
            || first.target != self.ingress.command.target
            || first.transaction_id.is_empty()
            || first.block_id.is_empty()
            || first.height == 0
            || first.statement == [0; 32]
            || first.before_root == [0; 32]
            || first.after_root == [0; 32]
            || first.after_root == first.before_root
            || first.released_sequence == 0
        {
            return Err("market lifecycle node finalities do not bind the exact release".into());
        }
        Ok(Some(first.target))
    }
}

#[derive(Deserialize, Serialize)]
struct Bound<T> {
    context: [u8; 32],
    body: T,
}

pub struct MarketJournal {
    path: PathBuf,
    context: [u8; 32],
    outbox: CorporateOutbox,
}

impl MarketJournal {
    /// Policy-only preflight used before the journal key is read.
    pub fn preflight(
        path: &Path,
        config: &MarketServiceConfig,
        cluster: &ClusterPublicConfig,
        initialize: bool,
    ) -> Result<(), String> {
        config.require_deployment_policy(cluster)?;
        if path != config.journal.as_path() {
            return Err("market journal path differs from its policy-bound configuration".into());
        }
        let marker = crate::deployment_policy::marker_next_to(path)?;
        if initialize {
            crate::deployment_policy::initialize_fresh_state(
                &marker,
                &config.deployment_crypto_policy,
                &[path],
            )
        } else {
            crate::deployment_policy::require_existing_state(
                &marker,
                &config.deployment_crypto_policy,
            )
        }
    }

    pub fn open(
        path: &Path,
        secret: &[u8; 32],
        config: &MarketServiceConfig,
        cluster: &ClusterPublicConfig,
        initialize: bool,
    ) -> Result<Self, String> {
        Self::preflight(path, config, cluster, initialize)?;
        if *secret == [0; 32] {
            return Err("empty market journal key".into());
        }
        let context = Sha256::new()
            .chain_update(b"OCLOB:MARKET-JOURNAL:v1")
            .chain_update(serde_json::to_vec(cluster).map_err(err)?)
            .finalize()
            .into();
        let outbox = CorporateOutbox::new(path, secret, 8192, 8 * 1024 * 1024)?;
        if initialize {
            outbox.initialize()?;
        } else {
            outbox.summaries()?;
        }
        let result = Self {
            path: path.to_owned(),
            context,
            outbox,
        };
        let stored: [u8; 32] = result.put("context", &context, 1, u64::MAX)?;
        if stored != context {
            return Err("market journal belongs to another deployment".into());
        }
        Ok(result)
    }
    pub fn acquire_worker(&self) -> Result<File, String> {
        crate::corporate_dispatch::acquire_corporate_lock(
            &self.path.with_extension("worker.lock"),
            false,
        )
    }
    fn lock_ordering(&self) -> Result<File, String> {
        crate::corporate_dispatch::acquire_corporate_lock(
            &self.path.with_extension("ordering.lock"),
            true,
        )
    }

    pub fn save_plan(&self, plan: &RoundPlan) -> Result<RoundPlan, String> {
        let _lock = self.lock_ordering()?;
        let key = format!("plan:{}", plan.arriving.hex());
        if let Some(saved) = self.get(&key)? {
            return Ok(saved);
        }
        if self.next_lifecycle()?.is_some() {
            return Err("an earlier lifecycle release is awaiting node confirmation".into());
        }
        let now = crate::market_runtime::now()?;
        plan.verify(now).map_err(err)?;
        self.require_next_certificate(&plan.ordering_certificate)?;
        self.put(&key, plan, now, u64::MAX)
    }

    /// Verify and durably persist a `PqcMode::On` settlement bundle across content-addressed
    /// (digest-keyed) per-chunk and per-slot entries, committing the lightweight manifest last
    /// at `pqc-settlement:{id}`. Because staging keys include `bundle_digest`, a crash prior to
    /// manifest commit can never contaminate a subsequent retry's chunks under `enqueue_first_seen`.
    #[allow(clippy::too_many_arguments)]
    pub fn save_pqc_settlement_bundle(
        &self,
        id: &str,
        bundle: &crate::pqc_settlement::PqcRoundSettlementBundle,
        expected_policy: &zkfmi_crypto::mode::DeploymentCryptoPolicy,
        market_id: [u8; 32],
        round_id: [u8; 32],
        output: [u8; 32],
        slots: &[usize],
        execution: &crate::edge_client::AgreedRoundExecution,
        at: u64,
    ) -> Result<crate::pqc_settlement::PqcRoundSettlementBundle, String> {
        bundle.verify_all(
            expected_policy,
            market_id,
            round_id,
            output,
            slots,
            execution,
        )?;
        let bundle_digest = bundle.canonical_digest_hex()?;
        let mut slot_indices = Vec::with_capacity(bundle.slots.len());
        for entry in &bundle.slots {
            for (idx, chunk) in entry.chunk_params.iter().enumerate() {
                let chunk_key =
                    format!("pqc-settlement-chunk:{bundle_digest}:{}:{idx}", entry.slot);
                self.put(&chunk_key, chunk, at, u64::MAX)?;
            }
            let header = crate::pqc_settlement::PqcSlotJournalHeader {
                slot: entry.slot,
                operation_id_hex: entry.operation_id_hex.clone(),
                statement_digest_hex: entry.statement_digest_hex.clone(),
                proof_sha512_hex: entry.proof_sha512_hex.clone(),
                proof: entry.proof.clone(),
                begin_params: entry.begin_params.clone(),
                chunk_count: entry.chunk_params.len(),
                commit_params: entry.commit_params.clone(),
            };
            let slot_key = format!("pqc-settlement-slot:{bundle_digest}:{}", entry.slot);
            self.put(&slot_key, &header, at, u64::MAX)?;
            slot_indices.push(entry.slot);
        }
        let manifest = crate::pqc_settlement::PqcRoundSettlementManifest {
            bundle_digest,
            round_id: bundle.round_id,
            public_output_sha256: bundle.public_output_sha256,
            slots: slot_indices,
        };
        self.put(&format!("pqc-settlement:{id}"), &manifest, at, u64::MAX)?;
        self.load_pqc_settlement_bundle(id)?
            .ok_or_else(|| "persisted PQC settlement bundle disappeared".to_owned())
    }

    /// Reassemble a previously persisted `PqcRoundSettlementBundle` from its manifest,
    /// digest-keyed per-slot headers, and per-chunk payloads, verifying the full bundle digest.
    pub fn load_pqc_settlement_bundle(
        &self,
        id: &str,
    ) -> Result<Option<crate::pqc_settlement::PqcRoundSettlementBundle>, String> {
        let Some(manifest): Option<crate::pqc_settlement::PqcRoundSettlementManifest> =
            self.get(&format!("pqc-settlement:{id}"))?
        else {
            return Ok(None);
        };
        if manifest.bundle_digest.len() != 64 || hex::decode(&manifest.bundle_digest).is_err() {
            return Err("corrupted durable PQC settlement manifest digest".into());
        }
        let mut slots = Vec::with_capacity(manifest.slots.len());
        for slot in &manifest.slots {
            let slot_key = format!("pqc-settlement-slot:{}:{slot}", manifest.bundle_digest);
            let header: crate::pqc_settlement::PqcSlotJournalHeader = self
                .get(&slot_key)?
                .ok_or_else(|| format!("missing durable PQC settlement slot header {slot_key}"))?;
            if header.slot != *slot || header.chunk_count == 0 {
                return Err("corrupted durable PQC settlement slot header".into());
            }
            let mut chunk_params = Vec::with_capacity(header.chunk_count);
            for idx in 0..header.chunk_count {
                let chunk_key = format!(
                    "pqc-settlement-chunk:{}:{slot}:{idx}",
                    manifest.bundle_digest
                );
                let chunk: serde_json::Value = self
                    .get(&chunk_key)?
                    .ok_or_else(|| format!("missing durable PQC settlement chunk {chunk_key}"))?;
                chunk_params.push(chunk);
            }
            slots.push(crate::pqc_settlement::PqcSlotSettlement {
                slot: header.slot,
                operation_id_hex: header.operation_id_hex,
                statement_digest_hex: header.statement_digest_hex,
                proof_sha512_hex: header.proof_sha512_hex,
                proof: header.proof,
                begin_params: header.begin_params,
                chunk_params,
                commit_params: header.commit_params,
            });
        }
        let bundle = crate::pqc_settlement::PqcRoundSettlementBundle {
            round_id: manifest.round_id,
            public_output_sha256: manifest.public_output_sha256,
            slots,
        };
        if bundle.canonical_digest_hex()? != manifest.bundle_digest {
            return Err("reassembled durable PQC settlement bundle digest mismatch".into());
        }
        Ok(Some(bundle))
    }
    pub fn put<T: Serialize + DeserializeOwned>(
        &self,
        id: &str,
        value: &T,
        at: u64,
        expires: u64,
    ) -> Result<T, String> {
        let body = serde_json::to_vec(&Bound {
            context: self.context,
            body: value,
        })
        .map_err(err)?;
        let outcome = self.outbox.enqueue_first_seen(id, &body, at, expires);
        if let Some(saved) = self.get(id)? {
            return Ok(saved);
        }
        outcome?;
        Err("market journal insertion was not durable".into())
    }
    pub fn get<T: DeserializeOwned>(&self, id: &str) -> Result<Option<T>, String> {
        let Some(entry) = self
            .outbox
            .summaries()?
            .into_iter()
            .find(|e| e.request_id == id)
        else {
            return Ok(None);
        };
        let wire = self.outbox.signed_request(id, entry.request_digest)?;
        let value: Bound<T> = serde_json::from_slice(&wire).map_err(err)?;
        if value.context != self.context {
            return Err("market record belongs to another deployment".into());
        }
        Ok(Some(value.body))
    }
    pub fn accept(
        &self,
        input: &MarketIngress,
        cluster: &ClusterPublicConfig,
        now: u64,
    ) -> Result<u64, String> {
        let id = format!("input:{}", input.receipt.commitment().hex());
        if let Some(entry) = self
            .outbox
            .summaries()?
            .into_iter()
            .find(|e| e.request_id == id)
        {
            let saved: MarketIngress = self.get(&id)?.ok_or("market input disappeared")?;
            if saved.digest()? != input.digest()? {
                return Err("market commitment already has another envelope".into());
            }
            return Ok(entry.sequence);
        }
        input.verify(cluster, now)?;
        let saved: MarketIngress = self.put(&id, input, now, u64::MAX)?;
        if saved.digest()? != input.digest()? {
            return Err("market commitment already has another envelope".into());
        }
        self.outbox
            .summaries()?
            .into_iter()
            .find(|e| e.request_id == id)
            .map(|e| e.sequence)
            .ok_or("market input disappeared".into())
    }

    pub fn accept_lifecycle(
        &self,
        input: &MarketLifecycleIngress,
        cluster: &ClusterPublicConfig,
        now: u64,
    ) -> Result<u64, String> {
        let _lock = self.lock_ordering()?;
        let command_digest = input.command.digest()?;
        let id = format!("lifecycle:{}", hex::encode(command_digest));
        let digest = input.digest()?;
        if let Some(entry) = self
            .outbox
            .summaries()?
            .into_iter()
            .find(|e| e.request_id == id)
        {
            let saved: MarketLifecycleRecord =
                self.get(&id)?.ok_or("market lifecycle disappeared")?;
            if saved.ingress.digest()? != digest {
                return Err("lifecycle command already has another envelope".into());
            }
            return Ok(entry.sequence);
        }
        if self
            .lifecycle_records()?
            .iter()
            .any(|(_, record)| record.finalities.len() != cluster.nodes.len())
        {
            return Err("an earlier lifecycle release is still awaiting node confirmation".into());
        }
        let ingress = self.ingress(input.command.target)?;
        input
            .command
            .verify(&ingress.receipt.manifest, input.command.issued_at)?;
        if input.version != 2
            || input.command.market_id != cluster.market_id
            || input.certificate.market_id != input.command.market_id
            || input.certificate.commitment.0 != command_digest
            || input.certificate.expires_at < input.command.issued_at
        {
            return Err("market lifecycle request does not bind the admitted order".into());
        }
        if !matches!(
            input.command.reason,
            ApplicationReleaseReason::Cancelled | ApplicationReleaseReason::Expired
        ) {
            return Err("market lifecycle request has an unsupported release reason".into());
        }
        let keys = cluster
            .nodes
            .iter()
            .map(|node| {
                Ok((
                    node.party + 1,
                    VerifyingKey::from_bytes(&node.receipt_verifying_key).map_err(err)?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>, String>>()?;
        input
            .certificate
            .verify(
                CommitteePolicy::seven_node(),
                &keys,
                input.certificate.expires_at,
            )
            .map_err(err)?;
        if let Some(pending) = self.next()? {
            let key = pending.receipt.commitment().hex();
            if let Some(votes) = self.get::<OrderCertificate>(&format!("certificate:{key}"))? {
                if self.get::<RoundPlan>(&format!("plan:{key}"))?.is_none()
                    && !is_expiry_of_unplanned_order(&votes, &input.command, &input.certificate)
                {
                    return Err("an order already holds the next vote until its own expiry".into());
                }
            }
        }
        self.require_next_certificate(&input.certificate)?;
        let record = MarketLifecycleRecord {
            ingress: input.clone(),
            finalities: Vec::new(),
        };
        self.put(&id, &record, now, u64::MAX)?;
        self.outbox
            .summaries()?
            .into_iter()
            .find(|e| e.request_id == id)
            .map(|e| e.sequence)
            .ok_or("market lifecycle receipt disappeared".into())
    }

    pub fn lifecycle_records(&self) -> Result<Vec<(String, MarketLifecycleRecord)>, String> {
        let mut entries = self.outbox.summaries()?;
        entries.sort_by_key(|e| e.sequence);
        entries
            .into_iter()
            .filter(|e| is_lifecycle_receipt_id(&e.request_id))
            .map(|e| {
                let mut record: MarketLifecycleRecord = self
                    .get(&e.request_id)?
                    .ok_or("market lifecycle disappeared")?;
                record.finalities.clear();
                for index in 0..7 {
                    let Some(finality) = self.get::<crate::native_lifecycle::LifecycleFinality>(
                        &format!("{}:finality:{index}", e.request_id),
                    )?
                    else {
                        break;
                    };
                    record.finalities.push(finality);
                }
                Ok((e.request_id.clone(), record))
            })
            .collect()
    }

    pub fn save_lifecycle_finality(
        &self,
        id: &str,
        party_index: usize,
        finality: &crate::native_lifecycle::LifecycleFinality,
        now: u64,
    ) -> Result<(), String> {
        let record: MarketLifecycleRecord = self.get(id)?.ok_or("market lifecycle disappeared")?;
        let finalized = self
            .lifecycle_records()?
            .into_iter()
            .find(|(key, _)| key == id)
            .map(|(_, current)| current.finalities)
            .ok_or("market lifecycle disappeared")?;
        let command = record.ingress.command.digest()?;
        if party_index >= 7
            || party_index > finalized.len()
            || finality.command != command
            || finality.target != record.ingress.command.target
            || finalized
                .first()
                .is_some_and(|expected| expected != finality)
        {
            return Err("node lifecycle finality differs from the admitted release".into());
        }
        let key = format!("{id}:finality:{party_index}");
        if let Some(saved) = self.get::<crate::native_lifecycle::LifecycleFinality>(&key)? {
            return if &saved == finality {
                Ok(())
            } else {
                Err("node lifecycle finality changed on replay".into())
            };
        }
        let saved = self.put(&key, finality, now, u64::MAX)?;
        if &saved != finality {
            return Err("market lifecycle journal did not retain node finality".into());
        }
        Ok(())
    }

    fn require_next_certificate(&self, certificate: &OrderCertificate) -> Result<(), String> {
        let (sequence, parent) = match self.ordering_head()? {
            Some(head) => (
                head.sequence
                    .checked_add(1)
                    .ok_or("market certificate sequence exhausted")?,
                head.digest(),
            ),
            None => (1, [0; 32]),
        };
        if certificate.sequence != sequence || certificate.previous_certificate != parent {
            return Err("certificate does not extend the durable market ordering head".into());
        }
        Ok(())
    }

    pub fn ordering_head(&self) -> Result<Option<OrderCertificate>, String> {
        let mut certificates = self
            .completed()?
            .into_iter()
            .map(|r| r.certificate)
            .collect::<Vec<_>>();
        for entry in self.outbox.summaries()? {
            if entry.request_id.starts_with("plan:") {
                // Nodes advance their ordering head on Execute, after the
                // coordinator durably saves the signed plan. Collecting votes
                // alone does not advance any node, even if quorum was reached.
                let plan: RoundPlan = self
                    .get(&entry.request_id)?
                    .ok_or("market plan disappeared")?;
                certificates.push(plan.ordering_certificate);
            } else if is_lifecycle_receipt_id(&entry.request_id) {
                let record: MarketLifecycleRecord = self
                    .get(&entry.request_id)?
                    .ok_or("market lifecycle disappeared")?;
                certificates.push(record.ingress.certificate);
            }
        }
        certificates.sort_by_key(|c| c.sequence);
        let mut head: Option<OrderCertificate> = None;
        for cert in certificates {
            if let Some(previous) = &head {
                if cert.sequence == previous.sequence && cert.digest() == previous.digest() {
                    continue;
                }
                if cert.sequence
                    != previous
                        .sequence
                        .checked_add(1)
                        .ok_or("market certificate sequence exhausted")?
                    || cert.previous_certificate != previous.digest()
                {
                    return Err("durable ordering certificates contain a fork or gap".into());
                }
            } else if cert.sequence != 1 || cert.previous_certificate != [0; 32] {
                return Err("durable ordering history is missing its genesis".into());
            }
            head = Some(cert);
        }
        Ok(head)
    }

    pub fn active_book(&self) -> Result<Vec<MarketBookEntry>, String> {
        let completed = self.completed()?;
        let latest_done_sequence = completed
            .last()
            .map(|r| r.certificate.sequence)
            .unwrap_or(0);
        let mut book = completed.last().map(|r| r.book.clone()).unwrap_or_default();
        for (_, record) in self.lifecycle_records()? {
            if let Some(target) = record.finalized_target()? {
                if record.ingress.certificate.sequence > latest_done_sequence {
                    let matches = book
                        .iter()
                        .filter(|entry| entry.commitment == target)
                        .count();
                    if matches > 1 {
                        return Err(
                            "canonical lifecycle target is duplicated in the active book".into(),
                        );
                    }
                    if matches == 0
                        && self
                            .get::<MarketCompletedRound>(&format!("done:{}", target.hex()))?
                            .is_some()
                    {
                        return Err(
                            "canonical lifecycle target is absent from its completed book".into(),
                        );
                    }
                    // Unordered FIFO entries have no active book row, but
                    // their exact canonical release still retires the intake.
                    book.retain(|entry| entry.commitment != target);
                }
            }
        }
        Ok(book)
    }

    pub fn next_lifecycle(&self) -> Result<Option<(String, MarketLifecycleRecord)>, String> {
        for (id, record) in self.lifecycle_records()? {
            if record.finalized_target()?.is_none() {
                return Ok(Some((id, record)));
            }
        }
        Ok(None)
    }

    pub fn latest_retirement_sequence(&self) -> Result<u64, String> {
        let mut sequence = 0;
        for (_, record) in self.lifecycle_records()? {
            if record.finalized_target()?.is_some() {
                sequence = sequence.max(record.ingress.certificate.sequence);
            }
        }
        Ok(sequence)
    }

    pub fn latest_lifecycle_sequence(&self) -> Result<u64, String> {
        Ok(self
            .lifecycle_records()?
            .into_iter()
            .map(|(_, record)| record.ingress.certificate.sequence)
            .max()
            .unwrap_or(0))
    }
    pub fn ingress(&self, commitment: OrderCommitment) -> Result<MarketIngress, String> {
        self.get(&format!("input:{}", commitment.hex()))?
            .ok_or("market order has no durable intake".into())
    }
    pub fn next(&self) -> Result<Option<MarketIngress>, String> {
        let mut entries = self.outbox.summaries()?;
        entries.sort_by_key(|e| e.sequence);
        let mut retired = BTreeMap::new();
        for (_, record) in self.lifecycle_records()? {
            if let Some(target) = record.finalized_target()? {
                retired.insert(target.hex(), ());
            }
        }
        for entry in entries {
            if let Some(id) = entry.request_id.strip_prefix("input:") {
                if self
                    .get::<MarketCompletedRound>(&format!("done:{id}"))?
                    .is_none()
                    && !retired.contains_key(id)
                {
                    return self.get(&entry.request_id);
                }
            }
        }
        Ok(None)
    }
    pub fn completed(&self) -> Result<Vec<MarketCompletedRound>, String> {
        let mut entries = self.outbox.summaries()?;
        entries.sort_by_key(|e| e.sequence);
        entries
            .into_iter()
            .filter(|e| e.request_id.starts_with("done:"))
            .map(|e| {
                self.get(&e.request_id)?
                    .ok_or("market completion disappeared".into())
            })
            .collect()
    }
}
fn is_expiry_of_unplanned_order(
    votes: &OrderCertificate,
    command: &crate::native_lifecycle::LifecycleCommand,
    expiry: &OrderCertificate,
) -> bool {
    command.reason == ApplicationReleaseReason::Expired
        && command.target == votes.commitment
        && command.issued_at > votes.expires_at
        && expiry.sequence == votes.sequence
        && expiry.previous_certificate == votes.previous_certificate
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn is_lifecycle_receipt_id(id: &str) -> bool {
    id.strip_prefix("lifecycle:")
        .is_some_and(|suffix| !suffix.contains(':'))
}

#[cfg(test)]
mod unplanned_order_tests {
    use super::*;
    use crate::native_lifecycle::LifecycleCommand;
    #[test]
    fn only_the_expired_reservation_can_replace_its_unissued_plan() {
        let votes = OrderCertificate {
            market_id: "market".into(),
            sequence: 10,
            commitment: OrderCommitment([1; 32]),
            previous_certificate: [2; 32],
            expires_at: 100,
            votes: vec![],
        };
        let mut command = LifecycleCommand {
            version: 2,
            market_id: votes.market_id.clone(),
            target: votes.commitment,
            reason: ApplicationReleaseReason::Expired,
            issued_at: 101,
            expires_at: 200,
            nonce: [0; 32],
            signature: vec![],
        };
        let mut expiry = OrderCertificate {
            commitment: OrderCommitment(command.digest().unwrap()),
            expires_at: 200,
            ..votes.clone()
        };
        assert!(is_expiry_of_unplanned_order(&votes, &command, &expiry));
        command.issued_at = 100;
        assert!(!is_expiry_of_unplanned_order(&votes, &command, &expiry));
        command.issued_at = 101;
        command.target = OrderCommitment([3; 32]);
        assert!(!is_expiry_of_unplanned_order(&votes, &command, &expiry));
        command.target = votes.commitment;
        expiry.sequence += 1;
        assert!(!is_expiry_of_unplanned_order(&votes, &command, &expiry));
    }
}
