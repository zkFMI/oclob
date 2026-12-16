//! Node-local OCLOB share custody and MP-SPDZ input preparation.
//!
//! Each instance is permanently assigned one party index and one X25519 key.
//! Its durable file contains only public manifests plus ciphertext addressed to
//! that node. Clear shares exist in memory only while verifying admission or
//! preparing one MP-SPDZ input file.

#![forbid(unsafe_code)]

pub mod corporate;
pub mod corporate_api;
pub mod corporate_authorization;
pub mod corporate_dispatch;
pub mod corporate_expiry;
pub mod corporate_journal;
pub mod corporate_submission;
pub mod deployment_policy;
pub mod market_journal;
pub mod market_network;
pub mod market_runtime;
#[cfg(test)]
mod market_tests;
pub mod native_admission;
pub mod native_finality;
pub mod native_lifecycle;
pub mod native_wallet;
pub mod pqc_distributed_service;
pub mod pqc_producer;
pub mod pqc_producer_server;
pub mod pqc_rpc;
pub mod pqc_settlement;
pub mod public_depth;
pub mod public_depth_http;
pub mod public_depth_network;

pub mod edge_client;
pub mod executor;
pub mod network;
pub mod proof_network;

use oclob_core::{Digest32, OrderCommitment, MAX_MATCH_SLOTS};
use oclob_edge::{
    CapabilityKeyShare, EdgeOrderManifest, NodeDecryptionKey, SealedCapabilityKeyShare,
    SealedPartyShare, MPC_PARTIES,
};
use oclob_mpc::{public_output_digest, PERSISTENCE_WIRES, PRIVATE_BOOK_WIRES, PRIVATE_ORDER_WIRES};
use oclob_ordering::{vote_digest, CommitteePolicy, OrderCertificate};
use qomm_mpc::persistence::{from_montgomery, read as read_persistence};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zkfmi_crypto::mode::DeploymentCryptoPolicy;

const STORE_MAGIC: &[u8; 8] = b"OCLOBN01";
const STORE_VERSION: u16 = 13;
const MAX_STORE_BYTES: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct StoredRecord {
    manifest: EdgeOrderManifest,
    sealed: SealedPartyShare,
    #[serde(default)]
    sealed_capability_key_share: Option<SealedCapabilityKeyShare>,
    admitted_at: u64,
    /// Exact randomized receipt returned after durable admission.
    admission_receipt: Option<network::NodeAdmissionReceipt>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct StoredOrderVote {
    statement_digest: Digest32,
    expires_at: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct StoreState {
    version: u16,
    /// Exact canonical policy bytes, included in every state digest and
    /// compared before any stored share can be opened.
    deployment_crypto_policy: Vec<u8>,
    party: u16,
    generation: u64,
    records: BTreeMap<String, StoredRecord>,
    completed_rounds: BTreeMap<String, executor::NodeExecutionReceipt>,
    ordering_sequence: u64,
    ordering_head: Digest32,
    ordering_votes: BTreeMap<u64, StoredOrderVote>,
    ordered_commitments: BTreeSet<String>,
    /// Issuer-keyed hold tags, not public ledger identifiers. Keep spent tags
    /// after pruning encrypted shares so restart or reissuance cannot admit
    /// another order against the same reservation.
    #[serde(default)]
    reservation_claims: BTreeMap<String, OrderCommitment>,
    /// Public pointers into this node's own private Persistence files. Values
    /// and shares never enter the JSON store.
    #[serde(default)]
    private_heads: BTreeMap<String, PrivateBookStateRef>,
    #[serde(default)]
    finalized_private_rounds: BTreeMap<String, PrivateRoundFinalization>,
    #[serde(default)]
    native_finalities: BTreeMap<String, BTreeMap<u16, native_finality::NativeFinalityRecord>>,
    /// Required in V9; a missing terminal history must never resurrect orders.
    lifecycle: BTreeMap<String, native_lifecycle::StoredLifecycle>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PrivateBookStateRef {
    round_id: Digest32,
    private_state_sha256: Digest32,
    wire_offset: u16,
    transition_digest: Digest32,
    canonical_receipt_digest: Digest32,
    canonical_height: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
struct PrivateRoundFinalization {
    native_finality_required: bool,
    public_output_sha256: Digest32,
    transition_digest: Digest32,
    canonical_receipt_digest: Digest32,
    canonical_height: u64,
    /// Exact randomized response returned after this private head is durable.
    #[serde(deserialize_with = "deserialize_present_option")]
    private_state_receipt: Option<network::NodePrivateStateReceipt>,
}

fn deserialize_present_option<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    Option::<T>::deserialize(deserializer)
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeStoreStatus {
    pub party: u16,
    pub generation: u64,
    pub record_count: usize,
    pub completed_round_count: usize,
    pub private_head_count: usize,
    pub finalized_private_round_count: usize,
    pub ordering_sequence: u64,
    pub ordering_head: Digest32,
    pub state_digest: Digest32,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IngestOutcome {
    Stored { generation: u64 },
    AlreadyPresent { generation: u64 },
}

/// Public DeFMI finality binding required before a node advances its private
/// book head. The coordinator cannot use an MPC result speculatively and then
/// overwrite a later state: the exact parent and output are fixed in the
/// node's signed execution receipt.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PrivateStateFinality {
    pub round_id: Digest32,
    pub public_output_sha256: Digest32,
    pub transition_digest: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
}

impl PrivateStateFinality {
    fn validate(&self) -> Result<(), NodeError> {
        if self.round_id == [0; 32]
            || self.public_output_sha256 == [0; 32]
            || self.transition_digest == [0; 32]
            || self.canonical_receipt_digest == [0; 32]
            || self.canonical_height == 0
        {
            return Err(NodeError::PrivateState(
                "canonical finality binding is incomplete".into(),
            ));
        }
        Ok(())
    }
}

/// A node-owned input file. The material intentionally has no `Debug`,
/// serialization or clear-value accessor.
pub struct PreparedPartyInput {
    party: u16,
    generation: u64,
    round_commitment: Digest32,
    private_parent_digest: Digest32,
    contents: Vec<u8>,
    arriving_manifest: EdgeOrderManifest,
    resting_manifests: Vec<EdgeOrderManifest>,
}

impl PreparedPartyInput {
    pub const fn party(&self) -> u16 {
        self.party
    }

    pub const fn generation(&self) -> u64 {
        self.generation
    }

    pub const fn round_commitment(&self) -> Digest32 {
        self.round_commitment
    }

    pub const fn private_parent_digest(&self) -> Digest32 {
        self.private_parent_digest
    }

    /// Write the node-local MP-SPDZ input with owner-only permissions. The
    /// caller must delete the round directory after execution.
    pub fn write_exclusive(&self, path: impl AsRef<Path>) -> Result<(), NodeError> {
        let path = path.as_ref();
        if path.exists() {
            return Err(NodeError::UnsafePath(
                "party input destination already exists".into(),
            ));
        }
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)?;
        file.write_all(&self.contents)?;
        file.sync_all()?;
        Ok(())
    }
}

pub struct NodeShareStore {
    path: PathBuf,
    key: NodeDecryptionKey,
    state: StoreState,
    private_state_root: Option<PathBuf>,
    reservation_trust: Option<ReservationTrust>,
}

#[derive(Clone)]
struct ReservationTrust {
    venue_id: Digest32,
    defmi_id: Digest32,
    signer: Vec<u8>,
}

mod store;
mod store_rounds;

fn empty_state(party: u16, deployment_crypto_policy: Vec<u8>) -> StoreState {
    StoreState {
        version: STORE_VERSION,
        deployment_crypto_policy,
        party,
        generation: 0,
        records: BTreeMap::new(),
        completed_rounds: BTreeMap::new(),
        ordering_sequence: 0,
        ordering_head: [0; 32],
        ordering_votes: BTreeMap::new(),
        ordered_commitments: BTreeSet::new(),
        reservation_claims: BTreeMap::new(),
        private_heads: BTreeMap::new(),
        finalized_private_rounds: BTreeMap::new(),
        native_finalities: BTreeMap::new(),
        lifecycle: BTreeMap::new(),
    }
}

fn read_state(
    path: &Path,
    expected_party: u16,
    expected_policy: &[u8],
) -> Result<(StoreState, bool), NodeError> {
    reject_symlink(path)?;
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() as usize > MAX_STORE_BYTES + 48 {
        return Err(NodeError::State(
            "node share store has unsafe type or size".into(),
        ));
    }
    let mut encoded = Vec::with_capacity(metadata.len() as usize);
    File::open(path)?.read_to_end(&mut encoded)?;
    if encoded.len() < 48 || &encoded[..8] != STORE_MAGIC {
        return Err(NodeError::State(
            "node share store header is invalid".into(),
        ));
    }
    let length = u64::from_be_bytes(encoded[8..16].try_into().expect("eight-byte length"));
    let length = usize::try_from(length)
        .map_err(|_| NodeError::State("node share store length is invalid".into()))?;
    let end = 16_usize
        .checked_add(length)
        .filter(|end| end.checked_add(32) == Some(encoded.len()))
        .ok_or_else(|| NodeError::State("node share store length is invalid".into()))?;
    let expected: Digest32 = Sha256::digest(&encoded[16..end]).into();
    if encoded[end..] != expected {
        return Err(NodeError::State("node share store checksum failed".into()));
    }
    let value: serde_json::Value = serde_json::from_slice(&encoded[16..end])
        .map_err(|_| NodeError::State("node share store payload is invalid".into()))?;
    let version = value
        .get("version")
        .and_then(serde_json::Value::as_u64)
        .and_then(|value| u16::try_from(value).ok())
        .ok_or_else(|| NodeError::State("node share store version is invalid".into()))?;
    if version != STORE_VERSION {
        return Err(NodeError::State(
            "policy-less node store requires explicit authenticated migration; existing state is preserved"
                .into(),
        ));
    }
    let state: StoreState = serde_json::from_value(value)
        .map_err(|_| NodeError::State("node share store payload is invalid".into()))?;
    if state.deployment_crypto_policy.as_slice() != expected_policy {
        return Err(NodeError::State(
            "node share store belongs to another deployment cryptographic policy".into(),
        ));
    }
    if state.party != expected_party
        || (state.ordering_sequence == 0) != (state.ordering_head == [0; 32])
        || u64::try_from(state.ordered_commitments.len()).ok() != Some(state.ordering_sequence)
        || state.ordering_votes.len() > 1
        || state.ordering_votes.iter().any(|(sequence, vote)| {
            *sequence != state.ordering_sequence.saturating_add(1)
                || vote.statement_digest == [0; 32]
                || vote.expires_at == 0
        })
    {
        return Err(NodeError::State(
            "node share store has an invalid party or ordering chain".into(),
        ));
    }
    for (key, record) in &state.records {
        if key != &record.manifest.commitment.hex()
            || record.manifest.commitment != record.sealed.commitment
            || record.sealed.party != expected_party
            || record
                .sealed_capability_key_share
                .as_ref()
                .is_some_and(|share| {
                    share.order_commitment != record.manifest.commitment
                        || share.capability_commitment
                            != record.manifest.settlement_capability_commitment
                        || share.party != expected_party
                })
        {
            return Err(NodeError::State(
                "node share store contains a misbound record".into(),
            ));
        }
    }
    for (id, entry) in &state.lifecycle {
        entry
            .command
            .verify(&entry.manifest, entry.command.issued_at)
            .map_err(NodeError::State)?;
        let digest = entry.command.digest().map_err(NodeError::State)?;
        if *id != hex::encode(digest)
            || entry.certificate.is_some() != state.ordered_commitments.contains(id)
            || entry.certificate.as_ref().is_some_and(|certificate| {
                certificate.commitment.0 != digest
                    || certificate.market_id != entry.command.market_id
                    || certificate.sequence == 0
                    || certificate.sequence > state.ordering_sequence
                    || certificate.expires_at > entry.command.expires_at
            })
            || entry.finality.as_ref().is_some_and(|finality| {
                entry.certificate.is_none()
                    || finality.command != digest
                    || finality.target != entry.command.target
                    || finality.height == 0
                    || finality.released_sequence == 0
                    || finality.statement == [0; 32]
                    || finality.before_root == [0; 32]
                    || finality.after_root == [0; 32]
                    || finality.before_root == finality.after_root
                    || finality.transaction_id.is_empty()
                    || finality.block_id.is_empty()
                    || state.records.contains_key(&entry.command.target.hex())
                    || state
                        .private_heads
                        .contains_key(&entry.command.target.hex())
            })
        {
            return Err(NodeError::State(
                "native lifecycle history is inconsistent".into(),
            ));
        }
    }
    for (tag, order) in &state.reservation_claims {
        if tag.len() != 64
            || hex::decode(tag).is_err()
            || tag == &hex::encode([0; 32])
            || order.0 == [0; 32]
        {
            return Err(NodeError::State(
                "reservation claim index is malformed".into(),
            ));
        }
    }
    for (key, receipt) in &state.completed_rounds {
        if key != &hex::encode(receipt.round_id)
            || receipt.party != expected_party
            || receipt.round_id == [0; 32]
            || receipt.round_commitment == [0; 32]
            || receipt.program_sha256 == [0; 32]
            || receipt.artifact_sha256 == [0; 32]
            || receipt.private_parent_digest == [0; 32]
            || receipt.private_state_sha256 == [0; 32]
            || receipt.result.slots.len() != MAX_MATCH_SLOTS
            || receipt.public_output_sha256 != public_output_digest(&receipt.result)
            || receipt.signer == [0; 32]
            || !receipt.verify_stored_signature()
        {
            return Err(NodeError::State(
                "node share store contains a misbound completed round".into(),
            ));
        }
    }
    for (commitment, head) in &state.private_heads {
        let round_key = hex::encode(head.round_id);
        let receipt = state.completed_rounds.get(&round_key);
        let finalization = state.finalized_private_rounds.get(&round_key);
        if !state.records.contains_key(commitment)
            || head.round_id == [0; 32]
            || head.private_state_sha256 == [0; 32]
            || usize::from(head.wire_offset) > MAX_MATCH_SLOTS * PRIVATE_ORDER_WIRES
            || usize::from(head.wire_offset) % PRIVATE_ORDER_WIRES != 0
            || head.transition_digest == [0; 32]
            || head.canonical_receipt_digest == [0; 32]
            || head.canonical_height == 0
            || receipt
                .is_none_or(|receipt| receipt.private_state_sha256 != head.private_state_sha256)
            || finalization.is_none_or(|finalization| {
                finalization.transition_digest != head.transition_digest
                    || finalization.canonical_receipt_digest != head.canonical_receipt_digest
                    || finalization.canonical_height != head.canonical_height
            })
        {
            return Err(NodeError::State(
                "node share store contains a misbound private-state head".into(),
            ));
        }
    }
    for (round, records) in &state.native_finalities {
        let receipt = state
            .completed_rounds
            .get(round)
            .ok_or_else(|| NodeError::State("native finality has no completed round".into()))?;
        if records.is_empty() {
            return Err(NodeError::State("empty native observation set".into()));
        }
        for (slot, record) in records {
            if *slot != record.slot {
                return Err(NodeError::State("native slot index changed".into()));
            }
            record.validate(receipt).map_err(NodeError::State)?;
        }
    }
    for (round, finalization) in &state.finalized_private_rounds {
        let receipt = state.completed_rounds.get(round);
        if finalization.public_output_sha256 == [0; 32]
            || finalization.transition_digest == [0; 32]
            || finalization.canonical_receipt_digest == [0; 32]
            || finalization.canonical_height == 0
            || receipt.is_none_or(|receipt| {
                receipt.public_output_sha256 != finalization.public_output_sha256
            })
        {
            return Err(NodeError::State(
                "node share store contains a misbound private-state finalization".into(),
            ));
        }
        let receipt = receipt.expect("checked completed receipt");
        let signed = finalization.private_state_receipt.as_ref().ok_or_else(|| {
            NodeError::State(
                "node share store contains an unsigned private-state finalization".into(),
            )
        })?;
        let signer = oclob_core::application_crypto::VerifyingKey::from_bytes(&signed.signer)
            .map_err(|error| NodeError::State(error.to_string()))?;
        signed
            .verify(
                receipt,
                &PrivateStateFinality {
                    round_id: receipt.round_id,
                    public_output_sha256: finalization.public_output_sha256,
                    transition_digest: finalization.transition_digest,
                    canonical_receipt_digest: finalization.canonical_receipt_digest,
                    canonical_height: finalization.canonical_height,
                },
                expected_party,
                &signer,
            )
            .map_err(|error| NodeError::State(error.to_string()))?;
        if signed.generation > state.generation {
            return Err(NodeError::State(
                "node share store contains a future private-state receipt".into(),
            ));
        }
        if finalization.native_finality_required {
            let records = state.native_finalities.get(round).ok_or_else(|| {
                NodeError::State("native finalized round lacks independent observations".into())
            })?;
            native_finality::require_complete(
                receipt,
                records,
                &PrivateStateFinality {
                    round_id: receipt.round_id,
                    public_output_sha256: finalization.public_output_sha256,
                    transition_digest: finalization.transition_digest,
                    canonical_receipt_digest: finalization.canonical_receipt_digest,
                    canonical_height: finalization.canonical_height,
                },
            )?;
        }
    }
    Ok((state, false))
}

fn reject_symlink(path: &Path) -> Result<(), NodeError> {
    if let Ok(metadata) = fs::symlink_metadata(path) {
        if metadata.file_type().is_symlink() {
            return Err(NodeError::UnsafePath("symlink paths are rejected".into()));
        }
    }
    Ok(())
}

fn state_digest(state: &StoreState) -> Result<Digest32, NodeError> {
    // Receipt signatures attest this semantic state; exclude their cache to
    // avoid a self-referential digest and keep it stable after receipt persistence.
    let mut semantic = state.clone();
    for record in semantic.records.values_mut() {
        record.admission_receipt = None;
    }
    for finalization in semantic.finalized_private_rounds.values_mut() {
        finalization.private_state_receipt = None;
    }
    serde_json::to_vec(&semantic)
        .map(|payload| Sha256::digest(payload).into())
        .map_err(|error| NodeError::State(error.to_string()))
}

fn round_commitment(
    party: u16,
    generation: u64,
    resting: &[OrderCommitment],
    arriving: OrderCommitment,
    contents: &[u8],
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:NODE-ROUND:v1");
    hash.update(party.to_be_bytes());
    hash.update(generation.to_be_bytes());
    hash.update((resting.len() as u16).to_be_bytes());
    for commitment in resting {
        hash.update(commitment.0);
    }
    hash.update(arriving.0);
    hash.update(Sha256::digest(contents));
    hash.finalize().into()
}

fn randless_nonce(payload: &[u8]) -> u64 {
    u64::from_be_bytes(
        Sha256::digest(payload)[..8]
            .try_into()
            .expect("SHA-256 prefix is eight bytes"),
    )
}

#[derive(Debug, Error)]
pub enum NodeError {
    #[error("MPC party index is invalid")]
    Party,
    #[error("share admission failed: {0}")]
    Admission(String),
    #[error("another ciphertext already exists for the same order commitment")]
    Conflict,
    #[error("node share store generation overflowed")]
    Generation,
    #[error("round references an unknown order")]
    UnknownOrder,
    #[error("round plan is invalid: {0}")]
    Round(String),
    #[error("ordering state is invalid: {0}")]
    Ordering(String),
    #[error("settlement capability release rejected: {0}")]
    Release(String),
    #[error("party-local private book state is invalid: {0}")]
    PrivateState(String),
    #[error("node state is invalid: {0}")]
    State(String),
    #[error("unsafe node-store path: {0}")]
    UnsafePath(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

#[cfg(test)]
mod native_lifecycle_tests;

#[cfg(test)]
mod tests;
