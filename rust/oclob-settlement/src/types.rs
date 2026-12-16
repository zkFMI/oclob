use super::*;

/// Minimal private order view required by reservation and DvP.  The ordinary
/// service implements it with `SecretOrder`; the participant-edge path uses a
/// verified settlement capability whose public identity is the VSS manifest
/// commitment rather than the inner secret-order commitment.
pub trait SettlementOrderView {
    fn settlement_market_id(&self) -> &str;
    fn settlement_side(&self) -> Side;
    fn settlement_limit_price(&self) -> u64;
    fn settlement_quantity(&self) -> u64;
    fn settlement_time_in_force(&self) -> TimeInForce;
    fn settlement_expires_at(&self) -> u64;
    fn settlement_participant_handle(&self) -> Digest32;
    fn settlement_dekyx_nullifier(&self) -> Digest32;
    fn settlement_reservation_id(&self) -> Digest32;
    fn settlement_reservation_limit(&self) -> u64;
    fn settlement_max_fee(&self) -> u64;
    fn settlement_commitment(&self) -> OrderCommitment;
}

impl SettlementOrderView for SecretOrder {
    fn settlement_market_id(&self) -> &str {
        self.market_id()
    }

    fn settlement_side(&self) -> Side {
        self.side()
    }

    fn settlement_limit_price(&self) -> u64 {
        self.limit_price()
    }

    fn settlement_quantity(&self) -> u64 {
        self.quantity()
    }

    fn settlement_time_in_force(&self) -> TimeInForce {
        self.time_in_force()
    }

    fn settlement_expires_at(&self) -> u64 {
        self.expires_at()
    }

    fn settlement_participant_handle(&self) -> Digest32 {
        self.participant_handle()
    }

    fn settlement_dekyx_nullifier(&self) -> Digest32 {
        self.dekyx_nullifier()
    }

    fn settlement_reservation_id(&self) -> Digest32 {
        self.reservation_id()
    }

    fn settlement_reservation_limit(&self) -> u64 {
        self.reservation_limit()
    }

    fn settlement_max_fee(&self) -> u64 {
        self.max_fee()
    }

    fn settlement_commitment(&self) -> OrderCommitment {
        self.commitment()
    }
}

impl SettlementOrderView for VerifiedSettlementCapability {
    fn settlement_market_id(&self) -> &str {
        self.order().market_id()
    }

    fn settlement_side(&self) -> Side {
        self.order().side()
    }

    fn settlement_limit_price(&self) -> u64 {
        self.order().limit_price()
    }

    fn settlement_quantity(&self) -> u64 {
        self.order().quantity()
    }

    fn settlement_time_in_force(&self) -> TimeInForce {
        self.order().time_in_force()
    }

    fn settlement_expires_at(&self) -> u64 {
        self.order().expires_at()
    }

    fn settlement_participant_handle(&self) -> Digest32 {
        self.order().participant_handle()
    }

    fn settlement_dekyx_nullifier(&self) -> Digest32 {
        self.order().dekyx_nullifier()
    }

    fn settlement_reservation_id(&self) -> Digest32 {
        self.order().reservation_id()
    }

    fn settlement_reservation_limit(&self) -> u64 {
        self.order().reservation_limit()
    }

    fn settlement_max_fee(&self) -> u64 {
        self.order().max_fee()
    }

    fn settlement_commitment(&self) -> OrderCommitment {
        self.order_commitment()
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OclobSettlementReceipt {
    pub batch_digest: Digest32,
    pub members: Vec<OclobSettlementMemberReceipt>,
    pub amount_range_is_threshold: bool,
    pub price_range_is_threshold: bool,
    pub settlement_authorization_quorum: usize,
    pub post_match_participant_signatures: usize,
    pub securities_before_root: Digest32,
    pub securities_after_root: Digest32,
    pub cash_before_root: Digest32,
    pub cash_after_root: Digest32,
    pub reservation_before_root: Digest32,
    pub reservation_after_root: Digest32,
    /// Threshold zkPI evidence for the arriving order's pre-trade maximum.
    /// On the canonical admission path this reservation and all resulting DvP
    /// fills are one compare-and-swap; the compatibility path leaves these
    /// fields empty.
    pub arriving_reservation_zkpi_digest: Option<Digest32>,
    pub arriving_reservation_instruction_nullifier: Option<Digest32>,
    pub arriving_reservation_proof_digest: Option<Digest32>,
    pub canonical_state_root: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
    /// Present only when the transition was accepted by Avalanche consensus.
    /// The legacy in-process demonstrator deliberately leaves these fields
    /// empty and therefore cannot be mistaken for live L1 finality.
    pub avalanche_transaction_id: Option<String>,
    pub avalanche_block_id: Option<String>,
    pub replay_rejected: bool,
    pub solvent: bool,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct OclobSettlementMemberReceipt {
    pub instruction_nullifier: Digest32,
    pub zkpi_digest: Digest32,
    pub package_digest: Digest32,
    pub maker_order: Digest32,
    pub taker_order: Digest32,
    pub maker_reservation_remaining: u64,
    pub taker_reservation_remaining: u64,
}

/// One confidential-ledger account that must exist in canonical DeFMI state
/// before a prepared OCLOB settlement can be submitted.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CanonicalAccountOpening {
    pub handle: Digest32,
    pub asset_id: Digest32,
    pub commitment: Digest32,
}

/// One net account change for an atomic OCLOB batch. Multiple fills touching
/// the same participant are collapsed into one compare-and-swap leg.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CanonicalAccountDelta {
    pub handle: Digest32,
    pub asset_id: Digest32,
    pub before_commitment: Digest32,
    pub after_commitment: Digest32,
}

/// Consensus evidence returned by the canonical settlement adapter.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CanonicalSettlementAcceptance {
    pub(super) transaction_id: String,
    pub(super) block_id: String,
    pub(super) height: u64,
    pub(super) statement: Digest32,
    pub(super) before_state_root: Digest32,
    pub(super) after_state_root: Digest32,
    pub(super) receipt_digest: Digest32,
    pub(super) application_binding: Digest32,
    pub(super) binding_digest: Digest32,
}

impl CanonicalSettlementAcceptance {
    pub fn transaction_id(&self) -> &str {
        &self.transaction_id
    }

    pub fn block_id(&self) -> &str {
        &self.block_id
    }

    pub const fn height(&self) -> u64 {
        self.height
    }

    pub const fn statement(&self) -> Digest32 {
        self.statement
    }

    pub const fn before_state_root(&self) -> Digest32 {
        self.before_state_root
    }

    pub const fn after_state_root(&self) -> Digest32 {
        self.after_state_root
    }

    pub const fn receipt_digest(&self) -> Digest32 {
        self.receipt_digest
    }

    pub const fn application_binding(&self) -> Digest32 {
        self.application_binding
    }

    pub const fn binding_digest(&self) -> Digest32 {
        self.binding_digest
    }
}

/// Opaque, locally verified state candidate. It is intentionally neither
/// serializable nor clonable: callers may inspect only public commitments and
/// can apply it exactly once after canonical finality is proven.
pub struct PreparedCanonicalBatch {
    pub(super) optimistic: Option<defmi::application_settlement::OptimisticSettlementReference>,
    pub(super) candidate: SettlementEngine,
    pub(super) base_snapshot: SettlementStateSnapshot,
    pub(super) receipt: OclobSettlementReceipt,
    pub(super) market_id: String,
    pub(super) transition_digest: Digest32,
    pub(super) payment_instruction_digest: Digest32,
    pub(super) proof_digest: Digest32,
    pub(super) application_binding: Digest32,
    pub(super) binding_digest: Digest32,
    pub(super) account_openings: Vec<CanonicalAccountOpening>,
    pub(super) account_deltas: Vec<CanonicalAccountDelta>,
    pub(super) deadline: u64,
}

impl PreparedCanonicalBatch {
    pub fn receipt(&self) -> &OclobSettlementReceipt {
        &self.receipt
    }

    pub fn market_id(&self) -> &str {
        &self.market_id
    }

    pub const fn transition_digest(&self) -> Digest32 {
        self.transition_digest
    }

    pub const fn payment_instruction_digest(&self) -> Digest32 {
        self.payment_instruction_digest
    }

    pub const fn proof_digest(&self) -> Digest32 {
        self.proof_digest
    }

    pub const fn application_binding(&self) -> Digest32 {
        self.application_binding
    }

    pub const fn binding_digest(&self) -> Digest32 {
        self.binding_digest
    }

    pub fn account_openings(&self) -> &[CanonicalAccountOpening] {
        &self.account_openings
    }

    pub fn account_deltas(&self) -> &[CanonicalAccountDelta] {
        &self.account_deltas
    }

    pub const fn deadline(&self) -> u64 {
        self.deadline
    }

    /// Apply the already-verified candidate only after the canonical adapter
    /// proves that the exact application binding reached finality.
    pub fn accept(
        mut self,
        engine: &mut SettlementEngine,
        acceptance: CanonicalSettlementAcceptance,
    ) -> Result<OclobSettlementReceipt, SettlementError> {
        if engine.state_snapshot() != self.base_snapshot {
            return Err(SettlementError::CanonicalDivergence);
        }
        verify_acceptance(&acceptance, self.application_binding, self.binding_digest)?;
        self.candidate.height = acceptance.height;
        self.receipt.canonical_state_root = acceptance.after_state_root;
        self.receipt.canonical_receipt_digest = acceptance.receipt_digest;
        self.receipt.canonical_height = acceptance.height;
        self.receipt.avalanche_transaction_id = Some(acceptance.transaction_id);
        self.receipt.avalanche_block_id = Some(acceptance.block_id);
        *engine = self.candidate;
        Ok(self.receipt)
    }
}

/// A pre-trade reserve that has been proved as a threshold zkPI but has not
/// yet changed either the local reservation ledger or the order book. The
/// canonical DeFMI transition advances a dedicated reservation-state account,
/// so concurrent admissions are serialized by the same compare-and-swap rule
/// as cash and securities settlement.
pub struct PreparedCanonicalReservation {
    pub(super) optimistic: Option<defmi::application_settlement::OptimisticSettlementReference>,
    pub(super) candidate: SettlementEngine,
    pub(super) base_snapshot: SettlementStateSnapshot,
    pub(super) receipt: ReservationReceipt,
    pub(super) market_id: String,
    pub(super) transition_digest: Digest32,
    pub(super) payment_instruction_digest: Digest32,
    pub(super) proof_digest: Digest32,
    pub(super) instruction_nullifier: Digest32,
    pub(super) application_binding: Digest32,
    pub(super) binding_digest: Digest32,
    pub(super) account_openings: Vec<CanonicalAccountOpening>,
    pub(super) account_deltas: Vec<CanonicalAccountDelta>,
    pub(super) deadline: u64,
}

impl PreparedCanonicalReservation {
    pub(super) fn accept(
        mut self,
        engine: &mut SettlementEngine,
        acceptance: CanonicalSettlementAcceptance,
    ) -> Result<ReservationReceipt, SettlementError> {
        if engine.state_snapshot() != self.base_snapshot {
            return Err(SettlementError::CanonicalDivergence);
        }
        verify_acceptance(&acceptance, self.application_binding, self.binding_digest)?;
        self.candidate.height = acceptance.height;
        self.receipt.canonical_receipt_digest = acceptance.receipt_digest;
        self.receipt.canonical_height = acceptance.height;
        self.receipt.avalanche_transaction_id = Some(acceptance.transaction_id);
        self.receipt.avalanche_block_id = Some(acceptance.block_id);
        *engine = self.candidate;
        Ok(self.receipt)
    }
}

/// The only two canonical state changes an admitted order may request. Keeping
/// one opaque enum lets the service follow the same two-phase protocol for a
/// resting reservation and for an immediately matched DvP batch.
pub enum PreparedCanonicalTransition {
    Reservation(PreparedCanonicalReservation),
    Settlement(PreparedCanonicalBatch),
}

pub enum AppliedCanonicalTransition {
    Reservation(ReservationReceipt),
    Settlement(OclobSettlementReceipt),
}

/// Inputs already checked by the OCLOB admission pipeline and consumed while
/// constructing one atomic taker-reservation plus DvP transition.
pub struct CanonicalAdmissionBatch<'a, O: SettlementOrderView + ?Sized> {
    pub reserved_candidate: SettlementEngine,
    pub reservation_receipt: &'a ReservationReceipt,
    pub fills: &'a [PublicFill],
    pub transition: &'a dyn TransitionAuthorization,
    pub certificate: &'a OrderCertificate,
    pub arriving: &'a O,
    pub arriving_remaining: u64,
    pub now: u64,
}

/// Production admission input. The arriving capability is used only for its
/// already-authorized pre-trade reservation; every post-match zkPI and DvP
/// statement comes from the resident MPC proof committee.
pub struct CollaborativeCanonicalAdmissionBatch<'a, O: SettlementOrderView + ?Sized> {
    pub reserved_candidate: SettlementEngine,
    pub reservation_receipt: &'a ReservationReceipt,
    pub fills: &'a [PublicFill],
    pub proofs: &'a [collaborative::CollaborativeFillProof],
    pub round_id: Digest32,
    pub transition: &'a dyn TransitionAuthorization,
    pub certificate: &'a OrderCertificate,
    pub arriving: &'a O,
    pub arriving_remaining: u64,
    pub now: u64,
}

impl PreparedCanonicalTransition {
    pub fn optimistic_reference(
        &self,
    ) -> Option<&defmi::application_settlement::OptimisticSettlementReference> {
        match self {
            Self::Reservation(v) => v.optimistic.as_ref(),
            Self::Settlement(v) => v.optimistic.as_ref(),
        }
    }
    pub fn market_id(&self) -> &str {
        match self {
            Self::Reservation(value) => &value.market_id,
            Self::Settlement(value) => &value.market_id,
        }
    }

    pub fn transition_digest(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.transition_digest,
            Self::Settlement(value) => value.transition_digest,
        }
    }

    pub fn payment_instruction_digest(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.payment_instruction_digest,
            Self::Settlement(value) => value.payment_instruction_digest,
        }
    }

    pub fn proof_digest(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.proof_digest,
            Self::Settlement(value) => value.proof_digest,
        }
    }

    pub fn application_binding(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.application_binding,
            Self::Settlement(value) => value.application_binding,
        }
    }

    pub fn binding_digest(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.binding_digest,
            Self::Settlement(value) => value.binding_digest,
        }
    }

    pub fn account_openings(&self) -> &[CanonicalAccountOpening] {
        match self {
            Self::Reservation(value) => &value.account_openings,
            Self::Settlement(value) => &value.account_openings,
        }
    }

    pub fn account_deltas(&self) -> &[CanonicalAccountDelta] {
        match self {
            Self::Reservation(value) => &value.account_deltas,
            Self::Settlement(value) => &value.account_deltas,
        }
    }

    pub fn deadline(&self) -> u64 {
        match self {
            Self::Reservation(value) => value.deadline,
            Self::Settlement(value) => value.deadline,
        }
    }

    pub fn operation_id(&self) -> Digest32 {
        digest(
            b"OCLOB:DEFMI:CANONICAL-OPERATION:v1",
            &self.binding_digest(),
        )
    }

    pub fn nullifier(&self) -> Digest32 {
        match self {
            Self::Reservation(value) => value.instruction_nullifier,
            Self::Settlement(value) => digest(
                b"OCLOB:DEFMI:SETTLEMENT-NULLIFIER:v1",
                &value.receipt.batch_digest,
            ),
        }
    }

    pub fn accept(
        self,
        engine: &mut SettlementEngine,
        acceptance: CanonicalSettlementAcceptance,
    ) -> Result<AppliedCanonicalTransition, SettlementError> {
        match self {
            Self::Reservation(value) => value
                .accept(engine, acceptance)
                .map(AppliedCanonicalTransition::Reservation),
            Self::Settlement(value) => value
                .accept(engine, acceptance)
                .map(AppliedCanonicalTransition::Settlement),
        }
    }
}

pub(super) fn verify_acceptance(
    acceptance: &CanonicalSettlementAcceptance,
    application_binding: Digest32,
    binding_digest: Digest32,
) -> Result<(), SettlementError> {
    if acceptance.transaction_id.is_empty()
        || acceptance.block_id.is_empty()
        || acceptance.height == 0
        || acceptance.statement == [0; 32]
        || acceptance.receipt_digest == [0; 32]
        || acceptance.before_state_root == acceptance.after_state_root
        || acceptance.application_binding != application_binding
        || acceptance.binding_digest != binding_digest
    {
        return Err(SettlementError::Finality(
            "canonical settlement acceptance is incomplete".into(),
        ));
    }
    Ok(())
}
