//! Fixed-record mutual-TLS RPC for participant-to-party delivery.
//!
//! The transport shape is adapted from the MIT-licensed QOMM resident-node
//! service pinned by this workspace. OCLOB uses its own domain, messages and
//! authorization rules; no QOMM order data crosses this interface.

use crate::executor::{NodeExecutionReceipt, PartyExecutor, RoundPlan};
use crate::{NodeShareStore, NodeStoreStatus, PrivateStateFinality};
use oclob_core::application_crypto::{Signature, Signer, SigningKey, VerifyingKey};
use oclob_core::{Digest32, OrderCommitment};
use oclob_edge::{
    CapabilityKeyShare, EdgeOrderManifest, SealedCapabilityKeyShare, SealedPartyShare,
};
use oclob_ordering::OrderCertificate;
use oclob_ordering::{vote_digest, CommitteePolicy, OrderVote};
use openssl::pkey::{PKey, Private};
use openssl::ssl::{SslAcceptor, SslConnector, SslMethod, SslVerifyMode};
use rand::RngCore;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use thiserror::Error;

pub const REQUEST_RECORD_BYTES: usize = 512 * 1024;
pub const RESPONSE_RECORD_BYTES: usize = 256 * 1024;
const REQUEST_MAGIC: &[u8; 8] = b"OCLOBRQ2";
const RESPONSE_MAGIC: &[u8; 8] = b"OCLOBRS2";
const ADMISSION_RECEIPT_DOMAIN: &[u8] = b"OCLOB:NODE-ADMISSION-RECEIPT:v2";
const CAPABILITY_RELEASE_DOMAIN: &[u8] = b"OCLOB:NODE-CAPABILITY-RELEASE:v2";
const PRIVATE_STATE_RECEIPT_DOMAIN: &[u8] = b"OCLOB:NODE-PRIVATE-STATE-RECEIPT:v2";
const RECORD_VERSION: u16 = 4;
const RECORD_HEADER_BYTES: usize = 8 + 2 + 4 + 32;
const MAX_TLS_KEY_BYTES: u64 = 128 * 1024;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PeerRole {
    Participant,
    Coordinator,
    Settlement,
    Operator,
}

/// Governance-approved binding between one mTLS certificate and one
/// application signing identity. Certificate rotation creates a new binding;
/// it never silently transfers an application key to another certificate.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Principal {
    pub certificate_sha256: Digest32,
    pub role: PeerRole,
    pub application_key: Digest32,
}

impl Principal {
    pub fn validate(&self) -> Result<(), NetworkError> {
        if self.certificate_sha256 == [0; 32] || self.application_key == [0; 32] {
            return Err(NetworkError::Configuration);
        }
        VerifyingKey::from_bytes(&self.application_key)
            .map(|_| ())
            .map_err(|_| NetworkError::Configuration)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case")]
enum NodeRequest {
    Ingest {
        manifest: Box<EdgeOrderManifest>,
        sealed: SealedPartyShare,
        sealed_capability_key_share: SealedCapabilityKeyShare,
    },
    Vote {
        market_id: String,
        sequence: u64,
        commitment: OrderCommitment,
        previous_certificate: Digest32,
        expires_at: u64,
    },
    Execute {
        plan: RoundPlan,
    },
    Release {
        plan: Box<RoundPlan>,
        order_commitment: OrderCommitment,
    },
    FinalizePrivateState {
        plan: Box<RoundPlan>,
        finality: PrivateStateFinality,
    },
    StageLifecycle {
        command: crate::native_lifecycle::LifecycleCommand,
    },
    ReadLifecycleFinality {
        command: Digest32,
    },
    ApplyLifecycle {
        certificate: OrderCertificate,
    },
    Status,
    Health,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "outcome", rename_all = "snake_case")]
enum NodeResponse {
    LifecycleFinality {
        receipt: Option<crate::native_lifecycle::LifecycleFinality>,
    },
    Ingested {
        receipt: Box<NodeAdmissionReceipt>,
    },
    Voted {
        vote: OrderVote,
    },
    Executed {
        receipt: Box<NodeExecutionReceipt>,
    },
    Released {
        release: Box<NodeCapabilityRelease>,
    },
    PrivateStateFinalized {
        receipt: Box<NodePrivateStateReceipt>,
    },
    LifecycleStaged {
        digest: Digest32,
    },
    Status {
        status: NodeStoreStatus,
    },
    Healthy {
        party: u16,
    },
    Rejected {
        code: String,
    },
}

/// Durable proof that one authenticated node accepted one participant-signed
/// manifest into a specific persistent-store generation.  TLS authenticates
/// the live channel; this signature keeps the acknowledgement verifiable after
/// the connection and participant process have gone away.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeAdmissionReceipt {
    pub version: u16,
    pub party: u16,
    pub order_commitment: OrderCommitment,
    pub manifest_signer: Digest32,
    pub order_share_digest: Digest32,
    pub capability_key_share_digest: Digest32,
    pub generation: u64,
    pub state_digest: Digest32,
    pub signer: Digest32,
    pub signature: Vec<u8>,
}

impl NodeAdmissionReceipt {
    pub(crate) fn sign(
        party: u16,
        manifest: &EdgeOrderManifest,
        order_share_digest: Digest32,
        capability_key_share_digest: Digest32,
        generation: u64,
        state_digest: Digest32,
        key: &SigningKey,
    ) -> Result<Self, NetworkError> {
        if usize::from(party) >= oclob_edge::MPC_PARTIES
            || generation == 0
            || state_digest == [0; 32]
            || order_share_digest == [0; 32]
            || capability_key_share_digest == [0; 32]
        {
            return Err(NetworkError::State);
        }
        let mut receipt = Self {
            version: RECORD_VERSION,
            party,
            order_commitment: manifest.commitment,
            manifest_signer: manifest.signer,
            order_share_digest,
            capability_key_share_digest,
            generation,
            state_digest,
            signer: key.verifying_key().to_bytes(),
            signature: Vec::new(),
        };
        receipt.signature = key
            .try_sign(&receipt.signature_body())
            .map_err(|_| NetworkError::Protocol)?
            .to_bytes()
            .to_vec();
        Ok(receipt)
    }

    pub fn verify(
        &self,
        manifest: &EdgeOrderManifest,
        expected_party: u16,
        expected_order_share_digest: Digest32,
        expected_capability_key_share_digest: Digest32,
        expected_signer: &VerifyingKey,
    ) -> Result<(), NetworkError> {
        if self.version != RECORD_VERSION
            || self.party != expected_party
            || usize::from(self.party) >= oclob_edge::MPC_PARTIES
            || self.order_commitment != manifest.commitment
            || self.manifest_signer != manifest.signer
            || self.order_share_digest != expected_order_share_digest
            || self.capability_key_share_digest != expected_capability_key_share_digest
            || self.order_share_digest == [0; 32]
            || self.capability_key_share_digest == [0; 32]
            || self.generation == 0
            || self.state_digest == [0; 32]
            || self.signer != expected_signer.to_bytes()
        {
            return Err(NetworkError::Protocol);
        }
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| NetworkError::Protocol)?;
        expected_signer
            .verify_strict(&self.signature_body(), &signature)
            .map_err(|_| NetworkError::Protocol)
    }

    fn signature_body(&self) -> Vec<u8> {
        [
            ADMISSION_RECEIPT_DOMAIN,
            &self.version.to_be_bytes(),
            &self.party.to_be_bytes(),
            &self.order_commitment.0,
            &self.manifest_signer,
            &self.order_share_digest,
            &self.capability_key_share_digest,
            &self.generation.to_be_bytes(),
            &self.state_digest,
            &self.signer,
        ]
        .concat()
    }
}

/// Sensitive fixed-record response released by one node only after its local
/// durable MPC receipt authorizes this order. The key share is never included
/// in logs or public acceptance artifacts; `Debug` deliberately redacts it.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeCapabilityRelease {
    pub version: u16,
    pub party: u16,
    pub order_commitment: OrderCommitment,
    pub round_id: Digest32,
    pub public_output_sha256: Digest32,
    pub capability_key_share: CapabilityKeyShare,
    pub signer: Digest32,
    pub signature: Vec<u8>,
}

impl std::fmt::Debug for NodeCapabilityRelease {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("NodeCapabilityRelease")
            .field("party", &self.party)
            .field("order_commitment", &self.order_commitment.hex())
            .field("round_id", &hex::encode(self.round_id))
            .field("capability_key_share", &"[redacted]")
            .finish()
    }
}

impl NodeCapabilityRelease {
    pub(crate) fn sign(
        party: u16,
        order_commitment: OrderCommitment,
        plan: &RoundPlan,
        public_output_sha256: Digest32,
        capability_key_share: CapabilityKeyShare,
        key: &SigningKey,
    ) -> Result<Self, NetworkError> {
        Self::sign_context(
            party,
            order_commitment,
            plan.round_id,
            public_output_sha256,
            capability_key_share,
            key,
        )
    }

    fn sign_context(
        party: u16,
        order_commitment: OrderCommitment,
        context: Digest32,
        public_output_sha256: Digest32,
        capability_key_share: CapabilityKeyShare,
        key: &SigningKey,
    ) -> Result<Self, NetworkError> {
        if usize::from(party) >= oclob_edge::MPC_PARTIES
            || capability_key_share.party() != party
            || capability_key_share.order_commitment() != order_commitment
            || public_output_sha256 == [0; 32]
        {
            return Err(NetworkError::State);
        }
        let mut release = Self {
            version: RECORD_VERSION,
            party,
            order_commitment,
            round_id: context,
            public_output_sha256,
            capability_key_share,
            signer: key.verifying_key().to_bytes(),
            signature: Vec::new(),
        };
        release.signature = key
            .try_sign(&release.signature_body())
            .map_err(|_| NetworkError::Protocol)?
            .to_bytes()
            .to_vec();
        Ok(release)
    }

    pub fn verify(
        &self,
        manifest: &EdgeOrderManifest,
        plan: &RoundPlan,
        expected_output: Digest32,
        expected_party: u16,
        expected_signer: &VerifyingKey,
        now: u64,
    ) -> Result<(), NetworkError> {
        self.verify_context(
            manifest,
            plan.round_id,
            expected_output,
            expected_party,
            expected_signer,
            now,
        )
    }

    pub(crate) fn verify_context(
        &self,
        manifest: &EdgeOrderManifest,
        context: Digest32,
        expected_output: Digest32,
        expected_party: u16,
        expected_signer: &VerifyingKey,
        now: u64,
    ) -> Result<(), NetworkError> {
        if self.version != RECORD_VERSION
            || self.party != expected_party
            || self.order_commitment != manifest.commitment
            || self.round_id != context
            || self.public_output_sha256 != expected_output
            || self.public_output_sha256 == [0; 32]
            || self.signer != expected_signer.to_bytes()
        {
            return Err(NetworkError::Protocol);
        }
        self.capability_key_share
            .verify(manifest, expected_party, now)
            .map_err(|_| NetworkError::Protocol)?;
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| NetworkError::Protocol)?;
        expected_signer
            .verify_strict(&self.signature_body(), &signature)
            .map_err(|_| NetworkError::Protocol)
    }

    fn signature_body(&self) -> Vec<u8> {
        [
            CAPABILITY_RELEASE_DOMAIN,
            &self.version.to_be_bytes(),
            &self.party.to_be_bytes(),
            &self.order_commitment.0,
            &self.round_id,
            &self.public_output_sha256,
            &self.capability_key_share.wire_digest(),
            &self.signer,
        ]
        .concat()
    }
}

/// Signed evidence that one MPC node advanced its local secret-share head only
/// after the exact public match transition reached canonical DeFMI finality.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodePrivateStateReceipt {
    pub version: u16,
    pub party: u16,
    pub round_id: Digest32,
    pub private_state_sha256: Digest32,
    pub transition_digest: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
    pub generation: u64,
    pub state_digest: Digest32,
    pub signer: Digest32,
    pub signature: Vec<u8>,
}

impl NodePrivateStateReceipt {
    pub fn verify_public_signature(&self, key: &VerifyingKey) -> Result<(), NetworkError> {
        if self.version != RECORD_VERSION
            || self.party >= 7
            || self.round_id == [0; 32]
            || self.private_state_sha256 == [0; 32]
            || self.transition_digest == [0; 32]
            || self.canonical_receipt_digest == [0; 32]
            || self.canonical_height == 0
            || self.generation == 0
            || self.state_digest == [0; 32]
            || self.signer != key.to_bytes()
        {
            return Err(NetworkError::Protocol);
        }
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| NetworkError::Protocol)?;
        key.verify_strict(&self.signature_body(), &signature)
            .map_err(|_| NetworkError::Protocol)
    }
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn sign(
        party: u16,
        execution: &NodeExecutionReceipt,
        finality: &PrivateStateFinality,
        generation: u64,
        state_digest: Digest32,
        key: &SigningKey,
    ) -> Result<Self, NetworkError> {
        if execution.party != party
            || execution.round_id != finality.round_id
            || execution.public_output_sha256 != finality.public_output_sha256
            || execution.private_state_sha256 == [0; 32]
            || finality.transition_digest == [0; 32]
            || finality.canonical_receipt_digest == [0; 32]
            || finality.canonical_height == 0
            || generation == 0
            || state_digest == [0; 32]
        {
            return Err(NetworkError::State);
        }
        let mut receipt = Self {
            version: RECORD_VERSION,
            party,
            round_id: finality.round_id,
            private_state_sha256: execution.private_state_sha256,
            transition_digest: finality.transition_digest,
            canonical_receipt_digest: finality.canonical_receipt_digest,
            canonical_height: finality.canonical_height,
            generation,
            state_digest,
            signer: key.verifying_key().to_bytes(),
            signature: Vec::new(),
        };
        receipt.signature = key
            .try_sign(&receipt.signature_body())
            .map_err(|_| NetworkError::Protocol)?
            .to_bytes()
            .to_vec();
        Ok(receipt)
    }

    pub fn verify(
        &self,
        execution: &NodeExecutionReceipt,
        finality: &PrivateStateFinality,
        expected_party: u16,
        expected_signer: &VerifyingKey,
    ) -> Result<(), NetworkError> {
        if self.version != RECORD_VERSION
            || self.party != expected_party
            || self.round_id != finality.round_id
            || self.round_id != execution.round_id
            || self.private_state_sha256 != execution.private_state_sha256
            || self.transition_digest != finality.transition_digest
            || self.canonical_receipt_digest != finality.canonical_receipt_digest
            || self.canonical_height != finality.canonical_height
            || execution.public_output_sha256 != finality.public_output_sha256
            || self.generation == 0
            || self.state_digest == [0; 32]
            || self.signer != expected_signer.to_bytes()
        {
            return Err(NetworkError::Protocol);
        }
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| NetworkError::Protocol)?;
        expected_signer
            .verify_strict(&self.signature_body(), &signature)
            .map_err(|_| NetworkError::Protocol)
    }

    fn signature_body(&self) -> Vec<u8> {
        [
            PRIVATE_STATE_RECEIPT_DOMAIN,
            &self.version.to_be_bytes(),
            &self.party.to_be_bytes(),
            &self.round_id,
            &self.private_state_sha256,
            &self.transition_digest,
            &self.canonical_receipt_digest,
            &self.canonical_height.to_be_bytes(),
            &self.generation.to_be_bytes(),
            &self.state_digest,
            &self.signer,
        ]
        .concat()
    }
}

#[derive(Clone)]
pub struct ServerTlsConfig {
    pub(crate) acceptor: Arc<SslAcceptor>,
}

mod client;
mod dispatch;
mod server;
#[cfg(test)]
mod tests;

pub use client::{
    ClientIdentityConfig, ClusterNodePublic, ClusterPublicConfig, NodeEndpoint, NodeRpcClient,
};
pub(crate) use dispatch::load_owner_private_key;
#[cfg(test)]
use dispatch::unix_seconds;
use dispatch::{decode_record, encode_record, serve_connection};
pub use dispatch::{load_application_signing_seed, load_hybrid_kem_seed, load_secret_32};
use server::NodeRuntime;
pub use server::{
    certificate_fingerprint, client_tls_context, server_tls_context, ClientTlsConfig, NodeRpcServer,
};

#[derive(Debug, Error)]
pub enum NetworkError {
    #[error("OCLOB node configuration is invalid")]
    Configuration,
    #[error("TLS private key is not a bounded owner-only regular file")]
    UnsafeKey,
    #[error("mutual TLS handshake failed")]
    TlsHandshake,
    #[error("mutual TLS peer identity is missing or unpinned")]
    TlsPeer,
    #[error("peer is not authorized for this operation")]
    Unauthorized,
    #[error("fixed transport record is invalid")]
    Protocol,
    #[error("message exceeds the fixed transport record")]
    RecordSize,
    #[error("order share admission failed")]
    Admission,
    #[error("round plan is invalid")]
    Plan,
    #[error("ordering vote or certificate was rejected")]
    Ordering,
    #[error("round input is not available")]
    RoundInput,
    #[error("party execution is disabled")]
    RuntimeDisabled,
    #[error("party execution failed")]
    Execution,
    #[error("settlement capability release is not authorized")]
    Release,
    #[error("node state is unavailable")]
    State,
    #[error("system clock is invalid")]
    Clock,
    #[error("remote node rejected the request: {0}")]
    Remote(String),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    OpenSsl(#[from] openssl::error::ErrorStack),
}

impl NetworkError {
    fn public_code(&self) -> &'static str {
        match self {
            Self::Unauthorized | Self::TlsPeer | Self::TlsHandshake => "unauthorized",
            Self::Admission => "admission_rejected",
            Self::Plan => "plan_rejected",
            Self::Ordering => "ordering_rejected",
            Self::RoundInput => "round_input_unavailable",
            Self::RuntimeDisabled => "runtime_disabled",
            Self::Execution => "execution_failed",
            Self::Release => "capability_release_rejected",
            Self::State => "state_unavailable",
            Self::Clock => "clock_unavailable",
            Self::RecordSize | Self::Protocol => "invalid_request",
            Self::Configuration
            | Self::UnsafeKey
            | Self::Remote(_)
            | Self::Io(_)
            | Self::OpenSsl(_) => "internal_error",
        }
    }
}
