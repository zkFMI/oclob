//! Resident market progress uses the pinned crash-atomic encrypted outbox.
//! No participant signing key, credential or plaintext order belongs here.

use crate::market_network::{MarketIngress, MarketLifecycleIngress, MarketServiceConfig};
use crate::network::ClusterPublicConfig;
use defmi::application_settlement::ApplicationReleaseReason;
use oclob_core::OrderCommitment;
use oclob_core::application_crypto::VerifyingKey;
use oclob_ordering::{CommitteePolicy, OrderCertificate};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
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
    pub ingress: MarketLifecycleIngress,
    /// Results are appended after each node independently confirms the
    /// accepted release. A partial vector means received, not retired.
    pub finalities: Vec<crate::native_lifecycle::LifecycleFinality>,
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
        let release = &self.ingress.confirmation.authorization.release;
        let released_sequence = release
            .sequence
            .checked_add(1)
            .ok_or("release sequence overflow")?;
        if self.finalities.iter().any(|f| f != first)
            || first.command != command
            || first.target != self.ingress.command.target
            || first.transaction_id != self.ingress.confirmation.transaction_id
            || first.statement != release.signing_message()?
            || first.before_root != release.before_root
            || first.after_root == [0; 32]
            || first.after_root == first.before_root
            || first.released_sequence != released_sequence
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
        if input.version != 1
            || input.command.market_id != cluster.market_id
            || input.confirmation.authorization.command != command_digest
            || input.confirmation.authorization.release.operation_id != command_digest
            || input.confirmation.authorization.release.reason != input.command.reason
            || input.confirmation.authorization.release.hold_id
                != input
                    .confirmation
                    .authorization
                    .authority
                    .permit
                    .reservation_id
            || input
                .confirmation
                .authorization
                .authority
                .permit
                .order_commitment
                != input.command.target.0
            || input
                .confirmation
                .authorization
                .authority
                .admission
                .order_commitment
                != input.command.target.0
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
        if let Some(head) = self.ordering_head()? {
            if input.certificate.sequence
                != head
                    .sequence
                    .checked_add(1)
                    .ok_or("market certificate sequence exhausted")?
                || input.certificate.previous_certificate != head.digest()
            {
                return Err(
                    "lifecycle certificate does not extend the durable market ordering head".into(),
                );
            }
        } else if input.certificate.sequence != 1
            || input.certificate.previous_certificate != [0; 32]
        {
            return Err("first lifecycle certificate is not at the market genesis".into());
        }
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
            .map(|(_, current)| current.finalities.len())
            .ok_or("market lifecycle disappeared")?;
        let command = record.ingress.command.digest()?;
        if party_index >= 7
            || party_index > finalized
            || finality.command != command
            || finality.target != record.ingress.command.target
            || finality.transaction_id != record.ingress.confirmation.transaction_id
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

    pub fn ordering_head(&self) -> Result<Option<OrderCertificate>, String> {
        let mut certificates = self
            .completed()?
            .into_iter()
            .map(|r| r.certificate)
            .collect::<Vec<_>>();
        for entry in self.outbox.summaries()? {
            if entry.request_id.starts_with("certificate:") {
                if let Some(cert) = self.get::<OrderCertificate>(&entry.request_id)? {
                    certificates.push(cert);
                }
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
fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn is_lifecycle_receipt_id(id: &str) -> bool {
    id.strip_prefix("lifecycle:")
        .is_some_and(|suffix| !suffix.contains(':'))
}
