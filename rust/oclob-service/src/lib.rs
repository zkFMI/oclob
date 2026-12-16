//! One fail-closed application seam from confidential order admission to
//! canonical settlement.  No cleartext matcher or local-settlement fallback is
//! present: unavailable MPC or proof services leave the order unexecuted.

#![forbid(unsafe_code)]

pub mod optimistic;

use oclob_core::{
    expiry_commitment, BookTransition, CancellationTransition, Digest32, ExpiryTransition,
    OrderAuthority, PrivateBook, PublicBookSnapshot, SecretCancellation, SecretOrder,
};
use oclob_dekyx::{AnonymousPresentation, OclobEligibilityVerifier, VerifiedOrderEligibility};
use oclob_mpc::{MpcBatchReceipt, MpcRunner};
use oclob_ordering::{OrderCertificate, OrderingCommittee};
use oclob_proofs::{
    CancellationProof, CancellationStatement, ExpiryProof, ExpiryStatement, TransitionProof,
    TransitionStatement, VerifiedTransitionProof,
};
use oclob_settlement::{
    AppliedCanonicalTransition, CanonicalAdmissionBatch, CanonicalSettlementAcceptance,
    OclobSettlementReceipt, ParticipantPortfolio, PreparedCanonicalTransition,
    ReservationBatchReleaseReceipt, ReservationReceipt, ReservationReleaseReceipt,
    SettlementEngine, SettlementStateSnapshot,
};
use rand::rngs::OsRng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use thiserror::Error;
use zkpi_defmi_sdk::corporate::{
    CanonicalReceipt, CorporateOutbox, CoverAction, EnqueueOutcome, OutboxEntrySummary,
    OutboxMetrics, QueueAction,
};

const QUEUED_SUBMISSION_VERSION: u16 = 1;
const DEFAULT_MAX_QUEUED_SUBMISSION_BYTES: usize = 64 * 1024;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OclobExecutionReceipt<A = TransitionProof> {
    pub expired_before: Option<OclobExpiryReceipt>,
    pub certificate: OrderCertificate,
    pub reservation: ReservationReceipt,
    pub eligibility: VerifiedOrderEligibility,
    pub mpc: MpcBatchReceipt,
    pub book_transition: BookTransition,
    pub transition_proof: A,
    pub settlement: Option<OclobSettlementReceipt>,
    pub reservation_release: Option<ReservationReleaseReceipt>,
}

/// One complete private match whose public book and local settlement state
/// have not yet changed. The object cannot be serialized or cloned: it carries
/// the staged private book and can be consumed only after the exact DeFMI
/// transition reaches canonical finality.
pub struct PreparedOclobSubmission<A = TransitionProof> {
    base_book_root: Digest32,
    base_settlement: SettlementStateSnapshot,
    staged_book: PrivateBook,
    staged_ordering: OrderingCommittee,
    staged_settlement: SettlementEngine,
    staged_eligibility: OclobEligibilityVerifier,
    certificate: OrderCertificate,
    reservation: ReservationReceipt,
    eligibility: VerifiedOrderEligibility,
    mpc: MpcBatchReceipt,
    book_transition: BookTransition,
    transition_proof: A,
    canonical: PreparedCanonicalTransition,
}

impl<A> PreparedOclobSubmission<A> {
    pub fn certificate(&self) -> &OrderCertificate {
        &self.certificate
    }

    pub fn mpc(&self) -> &MpcBatchReceipt {
        &self.mpc
    }

    pub fn book_transition(&self) -> &BookTransition {
        &self.book_transition
    }

    pub fn transition_proof(&self) -> &A {
        &self.transition_proof
    }

    pub fn canonical_transition(&self) -> &PreparedCanonicalTransition {
        &self.canonical
    }

    /// Commit the private book, ordering log, DeKYX replay ledger and local
    /// confidential balances only after canonical DeFMI finality for the exact
    /// prepared zkPI/DvP batch has been verified.
    pub fn accept(
        self,
        service: &mut OclobService,
        acceptance: CanonicalSettlementAcceptance,
    ) -> Result<OclobExecutionReceipt<A>, ServiceError> {
        if service.book.public_snapshot().state_root != self.base_book_root
            || service.settlement.state_snapshot() != self.base_settlement
        {
            return Err(ServiceError::Settlement(
                "prepared OCLOB execution is stale against current service state".into(),
            ));
        }
        let Self {
            staged_book,
            staged_ordering,
            mut staged_settlement,
            staged_eligibility,
            certificate,
            reservation,
            eligibility,
            mpc,
            book_transition,
            transition_proof,
            canonical,
            ..
        } = self;
        let applied = canonical
            .accept(&mut staged_settlement, acceptance)
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        let (reservation, settlement) = match applied {
            AppliedCanonicalTransition::Reservation(reservation) => (reservation, None),
            AppliedCanonicalTransition::Settlement(settlement) => {
                let mut accepted_reservation = reservation;
                accepted_reservation.state_root = settlement.reservation_after_root;
                accepted_reservation.canonical_receipt_digest = settlement.canonical_receipt_digest;
                accepted_reservation.canonical_height = settlement.canonical_height;
                accepted_reservation.zkpi_digest = settlement.arriving_reservation_zkpi_digest;
                accepted_reservation.instruction_nullifier =
                    settlement.arriving_reservation_instruction_nullifier;
                accepted_reservation.proof_digest = settlement.arriving_reservation_proof_digest;
                accepted_reservation.avalanche_transaction_id =
                    settlement.avalanche_transaction_id.clone();
                accepted_reservation.avalanche_block_id = settlement.avalanche_block_id.clone();
                (accepted_reservation, Some(settlement))
            }
        };
        service.book = staged_book;
        service.ordering = staged_ordering;
        service.settlement = staged_settlement;
        service.eligibility = staged_eligibility;
        Ok(OclobExecutionReceipt {
            expired_before: None,
            certificate,
            reservation,
            eligibility,
            mpc,
            book_transition,
            transition_proof,
            settlement,
            reservation_release: None,
        })
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OclobExpiryReceipt {
    pub certificate: OrderCertificate,
    pub transition: ExpiryTransition,
    pub proof: ExpiryProof,
    pub reservation_release: ReservationBatchReleaseReceipt,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OclobCancellationReceipt {
    pub certificate: OrderCertificate,
    pub transition: CancellationTransition,
    pub proof: CancellationProof,
    pub reservation_release: ReservationReleaseReceipt,
}

/// Public acknowledgement of one private, encrypted queue entry. No order
/// direction, price, quantity, participant or credential appears here.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct QueuedSubmissionReceipt {
    pub request_id: String,
    pub request_digest: Digest32,
    pub sequence: u64,
    pub expires_at: u64,
    pub already_present: bool,
}

/// Result of one queue worker tick. A worker never bypasses MPC when the
/// committee is unavailable and never allows a later request to overtake the
/// oldest eligible entry.
#[derive(Clone, Debug)]
pub enum QueueWorkerResult<A = TransitionProof> {
    Idle,
    WaitingForMpc,
    DummyCover {
        slot: u64,
        due_at: u64,
    },
    Expired {
        request_id: String,
    },
    Executed {
        request_id: String,
        receipt: Box<OclobExecutionReceipt<A>>,
    },
    RetryableFailure {
        request_id: String,
        reason: String,
    },
    Rejected {
        request_id: String,
        reason: String,
    },
}

mod queue;
#[cfg(test)]
mod tests;
pub use queue::DurableOclobQueue;
#[allow(unused_imports)]
use queue::QueuedSubmissionEnvelope;

struct StagedSubmission<P = TransitionProof, V = VerifiedTransitionProof> {
    settlement_order: SecretOrder,
    staged_book: PrivateBook,
    staged_ordering: OrderingCommittee,
    staged_settlement: SettlementEngine,
    staged_eligibility: OclobEligibilityVerifier,
    certificate: OrderCertificate,
    reservation: ReservationReceipt,
    eligibility: VerifiedOrderEligibility,
    mpc: MpcBatchReceipt,
    book_transition: BookTransition,
    transition_proof: P,
    verified_transition: V,
}

pub struct OclobService {
    market_id: String,
    book: PrivateBook,
    ordering: OrderingCommittee,
    mpc: MpcRunner,
    settlement: SettlementEngine,
    eligibility: OclobEligibilityVerifier,
    demo_handles: (Digest32, Digest32),
}

impl OclobService {
    pub fn new(
        market_id: impl Into<String>,
        mp_spdz_root: impl AsRef<Path>,
        eligibility: OclobEligibilityVerifier,
    ) -> Result<Self, ServiceError> {
        let market_id = market_id.into();
        let mut rng = OsRng;
        let settlement = SettlementEngine::new(&mut rng)
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        let demo_handles = settlement.demo_participant_handles();
        Ok(Self {
            book: PrivateBook::new(market_id.clone())
                .map_err(|error| ServiceError::Order(error.to_string()))?,
            ordering: OrderingCommittee::deterministic_for_demo()
                .map_err(|error| ServiceError::Ordering(error.to_string()))?,
            mpc: MpcRunner::compile(mp_spdz_root)
                .map_err(|error| ServiceError::Mpc(error.to_string()))?,
            settlement,
            eligibility,
            demo_handles,
            market_id,
        })
    }

    pub const fn demo_participant_handles(&self) -> (Digest32, Digest32) {
        self.demo_handles
    }

    pub fn public_book(&self) -> PublicBookSnapshot {
        self.book.public_snapshot()
    }

    pub fn settlement_state(&self) -> SettlementStateSnapshot {
        self.settlement.state_snapshot()
    }

    /// Re-verify a wire-safe transition receipt against this service's frozen
    /// ordering committee before another component can use it as settlement
    /// authority. `VerifiedTransitionProof` cannot be deserialized, so this is
    /// the only hand-off from a public receipt into the canonical settlement
    /// path.
    pub fn verify_transition_for_settlement(
        &self,
        proof: TransitionProof,
    ) -> Result<VerifiedTransitionProof, ServiceError> {
        proof
            .into_verified(&self.ordering.verifying_keys(), self.ordering.policy())
            .map_err(|error| ServiceError::Proof(error.to_string()))
    }

    /// Corporate-module-only portfolio view. A public operator endpoint must
    /// never enumerate this method for arbitrary participant handles.
    pub fn participant_portfolio(
        &self,
        participant_handle: Digest32,
    ) -> Result<ParticipantPortfolio, ServiceError> {
        self.settlement
            .participant_portfolio(participant_handle)
            .map_err(|error| ServiceError::Settlement(error.to_string()))
    }

    pub fn submit(
        &mut self,
        order: SecretOrder,
        authority: OrderAuthority,
        eligibility_evidence: AnonymousPresentation,
        now: u64,
    ) -> Result<OclobExecutionReceipt, ServiceError> {
        let expired_before = self.expire_due(now)?;
        let staged = self.stage_submission(order, authority, eligibility_evidence, now)?;
        let StagedSubmission {
            settlement_order,
            staged_book,
            staged_ordering,
            mut staged_settlement,
            staged_eligibility,
            certificate,
            reservation,
            eligibility,
            mpc,
            book_transition,
            transition_proof,
            verified_transition,
        } = staged;
        let (settlement, reservation_release) = if book_transition.fills.is_empty() {
            let release =
                if settlement_order.time_in_force() == oclob_core::TimeInForce::ImmediateOrCancel {
                    Some(
                        staged_settlement
                            .release_order(settlement_order.commitment().0)
                            .map_err(|error| ServiceError::Settlement(error.to_string()))?,
                    )
                } else {
                    None
                };
            (None, release)
        } else {
            let settled = staged_settlement
                .settle_batch(
                    &book_transition.fills,
                    &verified_transition,
                    &settlement_order,
                    book_transition.arriving_remaining,
                    now,
                )
                .map_err(|error| ServiceError::Settlement(error.to_string()))?;
            (Some(settled), None)
        };
        self.book = staged_book;
        self.ordering = staged_ordering;
        self.settlement = staged_settlement;
        self.eligibility = staged_eligibility;
        Ok(OclobExecutionReceipt {
            expired_before,
            certificate,
            reservation,
            eligibility,
            mpc,
            book_transition,
            transition_proof,
            settlement,
            reservation_release,
        })
    }

    /// Prepare one admission without changing any live OCLOB state. This path
    /// is for a canonical DeFMI adapter: the caller submits
    /// `canonical_transition()` and
    /// consumes the returned acceptance through `PreparedOclobSubmission::accept`.
    pub fn prepare_canonical_submit(
        &mut self,
        order: SecretOrder,
        authority: OrderAuthority,
        eligibility_evidence: AnonymousPresentation,
        now: u64,
    ) -> Result<PreparedOclobSubmission, ServiceError> {
        if !self.book.expired_commitments(now).is_empty() {
            return Err(ServiceError::Settlement(
                "expired reservations must reach canonical finality before a new execution".into(),
            ));
        }
        let staged = self.stage_submission(order, authority, eligibility_evidence, now)?;
        self.prepare_staged(staged, now)
    }

    fn prepare_staged<P, V: oclob_proofs::optimistic::TransitionAuthorization>(
        &self,
        staged: StagedSubmission<P, V>,
        now: u64,
    ) -> Result<PreparedOclobSubmission<P>, ServiceError> {
        let base_book_root = self.book.public_snapshot().state_root;
        let base_settlement = self.settlement.state_snapshot();
        if staged.book_transition.fills.is_empty()
            && staged.settlement_order.time_in_force() == oclob_core::TimeInForce::ImmediateOrCancel
        {
            return Err(ServiceError::Settlement(
                "a no-fill immediate-or-cancel order needs one atomic reserve-release transition"
                    .into(),
            ));
        }
        let canonical = if staged.book_transition.fills.is_empty() {
            self.settlement
                .prepare_canonical_reservation(
                    staged.staged_settlement.clone(),
                    staged.reservation.clone(),
                    &staged.settlement_order,
                    &staged.certificate,
                    &staged.verified_transition,
                    now,
                )
                .map_err(|error| ServiceError::Settlement(error.to_string()))?
        } else {
            self.settlement
                .prepare_canonical_admission_batch(CanonicalAdmissionBatch {
                    reserved_candidate: staged.staged_settlement.clone(),
                    reservation_receipt: &staged.reservation,
                    fills: &staged.book_transition.fills,
                    transition: &staged.verified_transition,
                    certificate: &staged.certificate,
                    arriving: &staged.settlement_order,
                    arriving_remaining: staged.book_transition.arriving_remaining,
                    now,
                })
                .map_err(|error| ServiceError::Settlement(error.to_string()))?
        };
        Ok(PreparedOclobSubmission {
            base_book_root,
            base_settlement,
            staged_book: staged.staged_book,
            staged_ordering: staged.staged_ordering,
            // The opaque canonical plan owns the candidate. Acceptance must
            // begin from the live finalized base, never from the locally staged
            // reservation that has not reached DeFMI yet.
            staged_settlement: self.settlement.clone(),
            staged_eligibility: staged.staged_eligibility,
            certificate: staged.certificate,
            reservation: staged.reservation,
            eligibility: staged.eligibility,
            mpc: staged.mpc,
            book_transition: staged.book_transition,
            transition_proof: staged.transition_proof,
            canonical,
        })
    }

    fn stage_submission(
        &mut self,
        order: SecretOrder,
        authority: OrderAuthority,
        eligibility_evidence: AnonymousPresentation,
        now: u64,
    ) -> Result<StagedSubmission, ServiceError> {
        self.stage_with_assurance(
            order,
            authority,
            eligibility_evidence,
            now,
            |statement, ordering| {
                let transition_proof = TransitionProof::attest(
                    statement,
                    &ordering.transition_signers(),
                    ordering.policy(),
                )
                .map_err(|error| ServiceError::Proof(error.to_string()))?;
                transition_proof
                    .verify(&ordering.verifying_keys(), ordering.policy())
                    .map_err(|error| ServiceError::Proof(error.to_string()))?;
                let verified_transition = transition_proof
                    .clone()
                    .into_verified(&ordering.verifying_keys(), ordering.policy())
                    .map_err(|error| ServiceError::Proof(error.to_string()))?;
                Ok((transition_proof, verified_transition))
            },
        )
    }

    fn stage_with_assurance<P, V>(
        &mut self,
        order: SecretOrder,
        authority: OrderAuthority,
        eligibility_evidence: AnonymousPresentation,
        now: u64,
        assure: impl FnOnce(TransitionStatement, &OrderingCommittee) -> Result<(P, V), ServiceError>,
    ) -> Result<StagedSubmission<P, V>, ServiceError> {
        self.check_eligibility(&order)?;
        authority
            .verify(&order, now)
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        order
            .validate_market_rules(oclob_core::MarketRules::p1())
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        if self.book.exceeds_fixed_match_capacity(&order, now) {
            return Err(ServiceError::Order(format!(
                "one order may match at most {} resting orders in the fixed circuit",
                oclob_core::MAX_MATCH_SLOTS
            )));
        }
        let mut staged_eligibility = self.eligibility.clone();
        let verified_eligibility = staged_eligibility
            .verify_order(
                order.commitment().0,
                order.dekyx_nullifier(),
                order.expires_at(),
                &eligibility_evidence,
                now,
            )
            .map_err(|error| ServiceError::Eligibility(error.to_string()))?;
        let mut staged_settlement = self.settlement.clone();
        staged_settlement
            .bind_eligible_participant(
                order.participant_handle(),
                verified_eligibility.subject_nullifier,
            )
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        let reservation = staged_settlement
            .reserve_order(&order)
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        let mut staged_ordering = self.ordering.clone();
        // This certificate is intentionally fixed before the private frame is
        // handed to the matcher.  No log or receipt below includes order fields.
        let certificate = staged_ordering
            .certify(
                &self.market_id,
                authority.commitment,
                order.expires_at(),
                now,
            )
            .map_err(|error| ServiceError::Ordering(error.to_string()))?;
        let private_input = self
            .book
            .private_match_batch(&order, now)
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        let mpc = self
            .mpc
            .execute_batch(&private_input)
            .map_err(|error| ServiceError::Mpc(error.to_string()))?;
        // Build the transition on a private staged copy.  If proof generation
        // or settlement fails, the public and private books remain unchanged.
        let settlement_order = order.clone();
        let mut staged_book = self.book.clone();
        let book_transition = staged_book
            .apply_mpc_batch_result(
                order,
                authority,
                certificate.sequence,
                now,
                mpc.result.clone(),
            )
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        let statement = TransitionStatement::from_batch_execution(
            &certificate,
            &book_transition,
            &mpc,
            verified_eligibility.proof_digest,
        )
        .map_err(|error| ServiceError::Proof(error.to_string()))?;
        let (transition_proof, verified_transition) = assure(statement, &staged_ordering)?;
        Ok(StagedSubmission {
            settlement_order,
            staged_book,
            staged_ordering,
            staged_settlement,
            staged_eligibility,
            certificate,
            reservation,
            eligibility: verified_eligibility,
            mpc,
            book_transition,
            transition_proof,
            verified_transition,
        })
    }

    pub fn cancel(
        &mut self,
        cancellation: SecretCancellation,
        now: u64,
    ) -> Result<OclobCancellationReceipt, ServiceError> {
        let mut staged_ordering = self.ordering.clone();
        let certificate = staged_ordering
            .certify(
                &self.market_id,
                cancellation.commitment(),
                now.saturating_add(60),
                now,
            )
            .map_err(|error| ServiceError::Ordering(error.to_string()))?;
        let mut staged_book = self.book.clone();
        let transition = staged_book
            .apply_cancellation(&cancellation, certificate.sequence)
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        let statement = CancellationStatement::from_transition(&certificate, &transition)
            .map_err(|error| ServiceError::Proof(error.to_string()))?;
        let proof = CancellationProof::attest(
            statement,
            &staged_ordering.transition_signers(),
            staged_ordering.policy(),
        )
        .map_err(|error| ServiceError::Proof(error.to_string()))?;
        proof
            .verify(&staged_ordering.verifying_keys(), staged_ordering.policy())
            .map_err(|error| ServiceError::Proof(error.to_string()))?;
        let mut staged_settlement = self.settlement.clone();
        let reservation_release = staged_settlement
            .release_order(cancellation.target().0)
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        self.book = staged_book;
        self.ordering = staged_ordering;
        self.settlement = staged_settlement;
        Ok(OclobCancellationReceipt {
            certificate,
            transition,
            proof,
            reservation_release,
        })
    }

    pub fn expire_due(&mut self, now: u64) -> Result<Option<OclobExpiryReceipt>, ServiceError> {
        let expired_orders = self.book.expired_commitments(now);
        if expired_orders.is_empty() {
            return Ok(None);
        }
        let commitment = expiry_commitment(&self.market_id, now, &expired_orders);
        let mut staged_ordering = self.ordering.clone();
        let certificate = staged_ordering
            .certify(&self.market_id, commitment, now.saturating_add(60), now)
            .map_err(|error| ServiceError::Ordering(error.to_string()))?;
        let mut staged_book = self.book.clone();
        let transition = staged_book
            .apply_expiry(now, commitment, certificate.sequence)
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        let statement = ExpiryStatement::from_transition(&certificate, &transition)
            .map_err(|error| ServiceError::Proof(error.to_string()))?;
        let proof = ExpiryProof::attest(
            statement,
            &staged_ordering.transition_signers(),
            staged_ordering.policy(),
        )
        .map_err(|error| ServiceError::Proof(error.to_string()))?;
        proof
            .verify(&staged_ordering.verifying_keys(), staged_ordering.policy())
            .map_err(|error| ServiceError::Proof(error.to_string()))?;
        let commitments = expired_orders
            .iter()
            .map(|commitment| commitment.0)
            .collect::<Vec<_>>();
        let mut staged_settlement = self.settlement.clone();
        let reservation_release = staged_settlement
            .release_orders_atomic(&commitments)
            .map_err(|error| ServiceError::Settlement(error.to_string()))?;
        self.book = staged_book;
        self.ordering = staged_ordering;
        self.settlement = staged_settlement;
        Ok(Some(OclobExpiryReceipt {
            certificate,
            transition,
            proof,
            reservation_release,
        }))
    }

    fn check_eligibility(&self, order: &SecretOrder) -> Result<(), ServiceError> {
        if order.market_id() != self.market_id {
            return Err(ServiceError::Order("order is for another market".into()));
        }
        Ok(())
    }
}

fn canonical_result<A>(receipt: &OclobExecutionReceipt<A>) -> (Digest32, u64) {
    if let Some(settlement) = &receipt.settlement {
        return (
            settlement.canonical_receipt_digest,
            settlement.canonical_height,
        );
    }
    if let Some(release) = &receipt.reservation_release {
        return (release.canonical_receipt_digest, release.canonical_height);
    }
    (
        receipt.reservation.canonical_receipt_digest,
        receipt.reservation.canonical_height,
    )
}

#[derive(Debug, Error)]
pub enum ServiceError {
    #[error("order admission failed: {0}")]
    Order(String),
    #[error("DeKYX eligibility failed: {0}")]
    Eligibility(String),
    #[error("order sequencing failed: {0}")]
    Ordering(String),
    #[error("private matching failed closed: {0}")]
    Mpc(String),
    #[error("book-transition proof failed: {0}")]
    Proof(String),
    #[error("zkPI/DeFMI settlement failed: {0}")]
    Settlement(String),
    #[error("native settlement requires canonical reconciliation: {0}")]
    CanonicalUncertain(String),
    #[error("durable OCLOB queue failed: {0}")]
    Queue(String),
}

impl ServiceError {
    fn retryable(&self) -> bool {
        matches!(
            self,
            Self::Ordering(_) | Self::Mpc(_) | Self::Proof(_) | Self::Settlement(_)
        )
    }
}
