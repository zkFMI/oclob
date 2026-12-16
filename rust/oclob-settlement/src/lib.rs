//! OCLOB fill settlement through the production zkPI and DeFMI verifiers.

#![forbid(unsafe_code)]

pub mod avalanche;
pub mod collaborative;
pub mod native;
pub mod pretrade;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use defmi::ledger::Ledger;
use defmi::settlement::{
    account_of, build_package, Defmi, Holdings, InstructionOpenings, CASH_RAIL, SECURITIES_RAIL,
};
use oclob_core::{Digest32, OrderCommitment, PublicFill, SecretOrder, Side, TimeInForce};
use oclob_edge::VerifiedSettlementCapability;
use oclob_ordering::{CommitteePolicy, OrderCertificate, OrderingCommittee};
use oclob_proofs::committee_trust_root;
use oclob_proofs::optimistic::TransitionAuthorization;
use rand::rngs::OsRng;
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use thiserror::Error;
use zkfmi_zk::pedersen::Pedersen;
use zkpi::handles::{Handle, Identity};
use zkpi::{
    distributed_key_generation, frost, Bounds, PartialInstruction, Venue, AMOUNT_RANGE_CONTEXT,
    PRICE_RANGE_CONTEXT,
};
use zkpi_defmi_sdk::application::oclob_manifest_v1;
use zkpi_defmi_sdk::finality::{
    accept_canonical_transition, CanonicalReadback, CanonicalTransition, ReadbackKind,
};
use zkpi_proofs::threshold_range::{deal_bits, joint_prove_range_from_contributions, ValueShares};
use zkpi_proofs::threshold_sigma::PartyId;

pub const RANGE_BITS: usize = 32;
pub const PROOF_PARTIES: [PartyId; 7] = [1, 2, 3, 4, 5, 6, 7];
pub const PROOF_QUORUM: [PartyId; 3] = [1, 2, 3];
pub const PROOF_THRESHOLD: usize = 2;
const VENUE_DOMAIN: &[u8] = b"defmi:oclob:v1";
const ASSET_INDEX: u32 = 3;

mod engine;
mod helpers;
mod reservation;
mod settle;
#[cfg(test)]
mod tests;
mod types;

pub use engine::SettlementEngine;
use helpers::{
    canonical_account_deltas, canonical_binding_digest, checked_credit, checked_debit,
    combined_root, digest, digest_member_field, ledgers_from_participants, prove_range,
    reservation_kind_tag, reservation_receipt_digest, reservation_status_tag, resource_id,
    settlement_batch_digest, sign_threshold, time_in_force_tag,
};
pub use helpers::{
    canonical_cash_asset_id, canonical_reservation_state_asset_id,
    canonical_reservation_state_handle, canonical_securities_asset_id, SettlementError,
};
use reservation::{ConfidentialBalance, ParticipantBalances, ReservationBook};
pub use reservation::{
    ParticipantPortfolio, ReservationBatchReleaseReceipt, ReservationKind, ReservationReceipt,
    ReservationReleaseReceipt, ReservationStatus, SettlementStateSnapshot,
};
pub use types::{
    AppliedCanonicalTransition, CanonicalAccountDelta, CanonicalAccountOpening,
    CanonicalAdmissionBatch, CanonicalSettlementAcceptance, CollaborativeCanonicalAdmissionBatch,
    OclobSettlementMemberReceipt, OclobSettlementReceipt, PreparedCanonicalBatch,
    PreparedCanonicalReservation, PreparedCanonicalTransition, SettlementOrderView,
};
