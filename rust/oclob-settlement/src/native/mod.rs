//! Application-note settlement, with no reconstructed order or account ledger.
//! The node listener supplies locally authenticated execution bindings; a
//! coordinator cannot provide those bindings through the signing request.

use crate::collaborative::{collaborative_job_id, CollaborativeFillProof, SIGNING_QUORUM};
use curve25519_dalek::scalar::Scalar;

use defmi::application_reservation::ApplicationReserveScope;
use defmi::application_settlement::{
    application_fill_group, point, ApplicationFillBatchBinding, ApplicationNoteFill,
    ApplicationOpening, ApplicationSpendHead,
};
use defmi::avalanche::CanonicalApplicationReservation;
use defmi::note_chain::{
    note_claim_recipient_commitment, ClaimAuthorizationCommitment, NoteClaimKind,
};
use oclob_core::application_crypto::{
    Signature as ApplicationSignature, Signer as _, SigningKey as ApplicationSigningKey,
    VerifyingKey as ApplicationVerifyingKey,
};
use oclob_edge::{ClaimAuthorizationEndpoint, EdgeOrderManifest, VerifiedReservationAuthority};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use zkfmi_zk::pedersen::Pedersen;
use zkpi_committee::frost_coordinator::distributed_hybrid_sign;
use zkpi_committee::proof_client::ProofPartyRpc;
use zkpi_committee::proof_codec::encode_dvp_proofs;
use zkpi_committee::proof_party::{
    ApplicationStatementAuthorization, ApplicationStatementVerifier, CompletedApplicationProof,
};
use zkpi_defmi_sdk::admission::ReservationAdmission;
use zkpi_defmi_sdk::application::oclob_manifest_v1;
use zkpi_defmi_sdk::reservation::{ReservationPermit, ReservationRole};

/// Only authenticated commitment terms, copied by the local executor from
/// the same admitted manifest that supplied the MPC input. No ledger lookup
/// identifiers, raw order, private scalar or original note opening is here.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ExecutedReservationBinding {
    pub order_commitment: [u8; 32],
    pub source_order_commitment: [u8; 32],
    pub admission_digest: [u8; 32],
    pub participant_handle: [u8; 32],
    pub amount_commitment: [u8; 32],
    pub side_commitment: [u8; 32],
    pub order_signer: [u8; 32],
    pub valid_until: u64,
}

impl ExecutedReservationBinding {
    pub fn from_manifest(manifest: &EdgeOrderManifest) -> Option<Self> {
        manifest.uses_pretrade_reservation().then(|| Self {
            order_commitment: manifest.commitment.0,
            source_order_commitment: manifest.source_order_commitment,
            admission_digest: manifest.reservation_admission_digest,
            participant_handle: manifest.settlement_field_commitments[0][0],
            amount_commitment: manifest.settlement_field_commitments[1][0],
            side_commitment: manifest.field_commitments[0][0],
            order_signer: manifest.signer,
            valid_until: manifest.retention_deadline,
        })
    }
}

/// Stored and signed ONLY by the node after its matching execution succeeds.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFillExecution {
    pub maker: ExecutedReservationBinding,
    pub taker: ExecutedReservationBinding,
    /// Closure is allowed only for the last fill of a fully consumed arriving
    /// order. Resting remainders stay locked; expiry/cancel releases them.
    pub taker_may_close: bool,
}

impl NativeFillExecution {
    pub fn digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new().chain_update(b"OCLOB:NATIVE-EXECUTED-RESERVES:v2");
        for binding in [&self.maker, &self.taker] {
            for value in [
                binding.order_commitment,
                binding.source_order_commitment,
                binding.admission_digest,
                binding.participant_handle,
                binding.amount_commitment,
                binding.side_commitment,
                binding.order_signer,
            ] {
                hash.update(value);
            }
            hash.update(binding.valid_until.to_be_bytes());
        }
        hash.update([u8::from(self.taker_may_close)]);
        hash.finalize().into()
    }
}

/// The encrypted authority is opened only for this already-matched pair.
/// This wire deliberately cannot contain an order or any amount opening.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeReservationAuthority {
    pub admission: ReservationAdmission,
    pub permit: ReservationPermit,
    pub reserve_reblinding: [u8; 32],
    pub claim_authorization_endpoint: ClaimAuthorizationEndpoint,
    pub order_signer: [u8; 32],
}

impl From<&VerifiedReservationAuthority> for NativeReservationAuthority {
    fn from(value: &VerifiedReservationAuthority) -> Self {
        Self {
            admission: value.admission.clone(),
            permit: value.permit.clone(),
            reserve_reblinding: value.reserve_reblinding.to_bytes(),
            claim_authorization_endpoint: value.claim_authorization_endpoint.clone(),
            order_signer: value.order_signer,
        }
    }
}

pub const CLAIM_AUTHORIZATION_ISSUE_VERSION: u16 = 1;

/// The four public claim positions in the canonical DvP opening array.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeClaimLeg {
    SecuritiesDelivery,
    SecuritiesRefund,
    CashDelivery,
    CashRefund,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClaimReservation {
    pub reservation_id: [u8; 32],
    pub participant_handle: [u8; 32],
    pub asset_id: [u8; 32],
    pub sequence: u64,
}

/// Public context sent over the operation-scoped corporate mTLS endpoint.
/// It contains no order, scalar opening, signing seed, or wallet secret.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClaimAuthorizationIssue {
    pub version: u16,
    pub instruction_nullifier: [u8; 32],
    pub payer: NativeClaimReservation,
    pub payee: NativeClaimReservation,
}

#[derive(Serialize)]
struct NativeParticipantClaimIssueView {
    version: u16,
    instruction_nullifier: [u8; 32],
    payer_reservation_id: [u8; 32],
    payer_asset_id: [u8; 32],
    payer_sequence: u64,
    payee_reservation_id: [u8; 32],
    payee_asset_id: [u8; 32],
    payee_sequence: u64,
    participant_handle: [u8; 32],
}

impl NativeClaimAuthorizationIssue {
    pub fn validate(&self) -> Result<(), String> {
        let payer = &self.payer;
        let payee = &self.payee;
        if self.version != CLAIM_AUTHORIZATION_ISSUE_VERSION
            || self.instruction_nullifier == [0; 32]
            || payer.reservation_id == [0; 32]
            || payee.reservation_id == [0; 32]
            || payer.reservation_id == payee.reservation_id
            || payer.participant_handle == [0; 32]
            || payee.participant_handle == [0; 32]
            || payer.participant_handle == payee.participant_handle
            || payer.asset_id == [0; 32]
            || payee.asset_id == [0; 32]
            || payer.asset_id == payee.asset_id
            || payer.sequence == u64::MAX
            || payee.sequence == u64::MAX
        {
            return Err("native claim authorization context is invalid".into());
        }
        Ok(())
    }

    pub fn expected_for(
        &self,
        reservation_id: [u8; 32],
    ) -> Result<[(NativeClaimLeg, [u8; 32]); 2], String> {
        self.validate()?;
        let payer = &self.payer;
        let payee = &self.payee;
        let (handle, claims) = if reservation_id == payer.reservation_id {
            (
                payer.participant_handle,
                [
                    (
                        NativeClaimLeg::SecuritiesDelivery,
                        payee.asset_id,
                        payee.reservation_id,
                        NoteClaimKind::Delivery,
                    ),
                    (
                        NativeClaimLeg::CashRefund,
                        payer.asset_id,
                        payer.reservation_id,
                        NoteClaimKind::Refund,
                    ),
                ],
            )
        } else if reservation_id == payee.reservation_id {
            (
                payee.participant_handle,
                [
                    (
                        NativeClaimLeg::SecuritiesRefund,
                        payee.asset_id,
                        payee.reservation_id,
                        NoteClaimKind::Refund,
                    ),
                    (
                        NativeClaimLeg::CashDelivery,
                        payer.asset_id,
                        payer.reservation_id,
                        NoteClaimKind::Delivery,
                    ),
                ],
            )
        } else {
            return Err("claim authorization requested from a non-participant".into());
        };
        claims
            .map(|(leg, asset, hold, kind)| {
                Ok((
                    leg,
                    note_claim_recipient_commitment(
                        handle,
                        self.instruction_nullifier,
                        asset,
                        hold,
                        kind,
                    )?,
                ))
            })
            .into_iter()
            .collect::<Result<Vec<_>, String>>()?
            .try_into()
            .map_err(|_| "claim authorization did not produce two claim bindings".into())
    }

    pub fn sequence_for(&self, reservation_id: [u8; 32]) -> Result<u64, String> {
        if reservation_id == self.payer.reservation_id {
            Ok(self.payer.sequence)
        } else if reservation_id == self.payee.reservation_id {
            Ok(self.payee.sequence)
        } else {
            Err("claim authorization sequence belongs to another reservation".into())
        }
    }

    fn participant_view(
        &self,
        reservation_id: [u8; 32],
    ) -> Result<NativeParticipantClaimIssueView, String> {
        self.validate()?;
        let participant_handle = if reservation_id == self.payer.reservation_id {
            self.payer.participant_handle
        } else if reservation_id == self.payee.reservation_id {
            self.payee.participant_handle
        } else {
            return Err("claim authorization participant view names another reservation".into());
        };
        Ok(NativeParticipantClaimIssueView {
            version: self.version,
            instruction_nullifier: self.instruction_nullifier,
            payer_reservation_id: self.payer.reservation_id,
            payer_asset_id: self.payer.asset_id,
            payer_sequence: self.payer.sequence,
            payee_reservation_id: self.payee.reservation_id,
            payee_asset_id: self.payee.asset_id,
            payee_sequence: self.payee.sequence,
            participant_handle,
        })
    }

    pub fn participant_view_digest(&self, reservation_id: [u8; 32]) -> Result<[u8; 32], String> {
        Ok(Sha256::new()
            .chain_update(b"OCLOB:NATIVE-CLAIM-AUTHORIZATION-ISSUE-VIEW:v1")
            .chain_update(
                serde_json::to_vec(&self.participant_view(reservation_id)?)
                    .map_err(|error| error.to_string())?,
            )
            .finalize()
            .into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeClaimAuthorizationCommitment {
    pub leg: NativeClaimLeg,
    pub recipient_commitment: [u8; 32],
    pub authorization: ClaimAuthorizationCommitment,
}

/// Exact public response from one participant. The corresponding two seed
/// pairs remain only in that participant's encrypted corporate journal.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeParticipantClaimAuthorizations {
    pub version: u16,
    pub reservation_id: [u8; 32],
    pub sequence: u64,
    pub claims: [NativeClaimAuthorizationCommitment; 2],
    pub signature: Vec<u8>,
}

impl NativeParticipantClaimAuthorizations {
    pub fn validate_shape(&self) -> Result<(), String> {
        let legs = [self.claims[0].leg, self.claims[1].leg];
        if self.version != CLAIM_AUTHORIZATION_ISSUE_VERSION
            || self.reservation_id == [0; 32]
            || self.sequence == u64::MAX
            || self.claims[0].recipient_commitment == [0; 32]
            || self.claims[1].recipient_commitment == [0; 32]
            || self.claims[0].recipient_commitment == self.claims[1].recipient_commitment
            || !matches!(
                legs,
                [
                    NativeClaimLeg::SecuritiesDelivery,
                    NativeClaimLeg::CashRefund
                ] | [
                    NativeClaimLeg::SecuritiesRefund,
                    NativeClaimLeg::CashDelivery
                ]
            )
            || self.claims[0].authorization.key_fingerprint
                == self.claims[1].authorization.key_fingerprint
        {
            return Err("participant claim authorization shape is invalid".into());
        }
        for claim in &self.claims {
            claim.authorization.validate()?;
        }
        Ok(())
    }

    pub fn validate(&self, issue: &NativeClaimAuthorizationIssue) -> Result<(), String> {
        self.validate_shape()?;
        let expected = issue.expected_for(self.reservation_id)?;
        if self.sequence != issue.sequence_for(self.reservation_id)?
            || self.claims[0].leg != expected[0].0
            || self.claims[0].recipient_commitment != expected[0].1
            || self.claims[1].leg != expected[1].0
            || self.claims[1].recipient_commitment != expected[1].1
        {
            return Err("participant claim authorizations differ from the requested claims".into());
        }
        Ok(())
    }

    fn signing_message_for_view(&self, issue_view: [u8; 32]) -> Result<[u8; 32], String> {
        self.validate_shape()?;
        if issue_view == [0; 32] {
            return Err("claim authorization participant view is empty".into());
        }
        Ok(Sha256::new()
            .chain_update(b"OCLOB:NATIVE-CLAIM-AUTHORIZATIONS:v1")
            .chain_update(
                serde_json::to_vec(&(
                    issue_view,
                    self.version,
                    self.reservation_id,
                    self.sequence,
                    self.claims,
                ))
                .map_err(|error| error.to_string())?,
            )
            .finalize()
            .into())
    }

    pub fn signing_message(
        &self,
        issue: &NativeClaimAuthorizationIssue,
    ) -> Result<[u8; 32], String> {
        self.validate(issue)?;
        self.signing_message_for_view(issue.participant_view_digest(self.reservation_id)?)
    }

    pub fn sign(
        mut self,
        issue: &NativeClaimAuthorizationIssue,
        signer: &ApplicationSigningKey,
    ) -> Result<Self, String> {
        if !self.signature.is_empty() {
            return Err("claim authorization response is already signed".into());
        }
        self.signature = signer
            .try_sign(&self.signing_message(issue)?)
            .map_err(|error| error.to_string())?
            .to_bytes();
        Ok(self)
    }

    pub fn verify(
        &self,
        issue: &NativeClaimAuthorizationIssue,
        expected_signer: [u8; 32],
    ) -> Result<(), String> {
        self.validate(issue)?;
        self.verify_participant_view(
            issue.participant_view_digest(self.reservation_id)?,
            expected_signer,
        )
    }

    pub fn verify_participant_view(
        &self,
        issue_view: [u8; 32],
        expected_signer: [u8; 32],
    ) -> Result<(), String> {
        let signature = ApplicationSignature::try_from(self.signature.as_slice())
            .map_err(|error| error.to_string())?;
        ApplicationVerifyingKey::from_bytes(&expected_signer)
            .map_err(|error| error.to_string())?
            .verify_strict(&self.signing_message_for_view(issue_view)?, &signature)
            .map_err(|error| error.to_string())
    }

    fn authorization(&self, leg: NativeClaimLeg) -> Option<ClaimAuthorizationCommitment> {
        self.claims
            .iter()
            .find(|claim| claim.leg == leg)
            .map(|claim| claim.authorization)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFillClaimAuthorizations {
    pub payer: NativeParticipantClaimAuthorizations,
    pub payee: NativeParticipantClaimAuthorizations,
}

impl NativeFillClaimAuthorizations {
    pub fn validate(&self, issue: &NativeClaimAuthorizationIssue) -> Result<(), String> {
        if self.payer.reservation_id != issue.payer.reservation_id
            || self.payee.reservation_id != issue.payee.reservation_id
        {
            return Err(
                "claim authorization responses were substituted between participants".into(),
            );
        }
        self.payer.validate(issue)?;
        self.payee.validate(issue)?;
        let claims = self
            .payer
            .claims
            .iter()
            .chain(&self.payee.claims)
            .collect::<Vec<_>>();
        if claims.iter().enumerate().any(|(index, claim)| {
            claims[..index].iter().any(|prior| {
                prior.authorization.key_fingerprint == claim.authorization.key_fingerprint
            })
        }) {
            return Err("native fill reuses a claim authorization key".into());
        }
        Ok(())
    }

    pub fn verify(
        &self,
        issue: &NativeClaimAuthorizationIssue,
        payer_signer: [u8; 32],
        payee_signer: [u8; 32],
    ) -> Result<(), String> {
        self.validate(issue)?;
        self.payer.verify(issue, payer_signer)?;
        self.payee.verify(issue, payee_signer)
    }

    fn verify_openings(&self, openings: &[ApplicationOpening; 4]) -> Result<(), String> {
        for (opening, leg) in openings.iter().zip([
            NativeClaimLeg::SecuritiesDelivery,
            NativeClaimLeg::SecuritiesRefund,
            NativeClaimLeg::CashDelivery,
            NativeClaimLeg::CashRefund,
        ]) {
            if opening.claim_authorization != self.authorization(leg)? {
                return Err("native fill substituted a participant claim authorization".into());
            }
        }
        Ok(())
    }

    fn authorization(&self, leg: NativeClaimLeg) -> Result<ClaimAuthorizationCommitment, String> {
        self.payer
            .authorization(leg)
            .or_else(|| self.payee.authorization(leg))
            .ok_or_else(|| "native fill is missing a claim authorization".into())
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NativeFillAuthorizationRequest {
    pub round_id: [u8; 32],
    pub slot: usize,
    pub fill: ApplicationNoteFill,
    pub maker: NativeReservationAuthority,
    pub taker: NativeReservationAuthority,
    pub claim_authorizations: NativeFillClaimAuthorizations,
}

/// Return the participant-response count and sorted one-time claim-key
/// fingerprints present in the exact fill requests signed by the proof nodes.
/// This keeps financial approvals separate from post-match custody responses
/// and lets multi-round observers reject cross-round key reuse.
pub fn claim_authorization_evidence(
    requests: &[NativeFillAuthorizationRequest],
) -> Result<(usize, Vec<[u8; 32]>), String> {
    if requests.is_empty() {
        return Err("claim authorization evidence has no fill requests".into());
    }
    let mut responses = 0usize;
    let mut keys = std::collections::BTreeSet::new();
    for request in requests {
        for participant in [
            &request.claim_authorizations.payer,
            &request.claim_authorizations.payee,
        ] {
            participant.validate_shape()?;
            ApplicationSignature::try_from(participant.signature.as_slice())
                .map_err(|error| error.to_string())?;
            responses = responses
                .checked_add(1)
                .ok_or("claim authorization response count overflow")?;
            for claim in &participant.claims {
                if !keys.insert(claim.authorization.key_fingerprint) {
                    return Err("claim authorization key was reused across fill requests".into());
                }
            }
        }
    }
    let expected_responses = requests
        .len()
        .checked_mul(2)
        .ok_or("claim authorization response count overflow")?;
    let expected_keys = requests
        .len()
        .checked_mul(4)
        .ok_or("claim authorization key count overflow")?;
    if responses != expected_responses || keys.len() != expected_keys {
        return Err("claim authorization evidence count is incomplete".into());
    }
    Ok((responses, keys.into_iter().collect()))
}

mod verifier;
pub use verifier::{
    bind_optimistic_finality, certify_native_fill, native_batch_binding,
    native_claim_authorization_issue, native_fill_operation, prepare_native_fill,
    project_pending_native_head, NativeFillVerifier, NativeReservationTrust,
};

#[cfg(test)]
use verifier::native_claim_authorization_issue_from_sequences;

#[cfg(test)]
mod tests;
