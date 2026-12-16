//! Corporate-only recovery journal, backed by the pinned encrypted and
//! crash-atomic CorporateOutbox. Its immutable records are protocol stages,
//! not substitute settlement receipts. No project-owned encryption core.

use crate::corporate::{CorporateNativeConfig, FacilityWitness, PreparedCorporateReserve};
use crate::edge_client::{EdgeAdmissionReceipt, PreparedEdgeDelivery};
use crate::network::ClusterPublicConfig;
use defmi::claim_redemption::NoteClaimAuthorization;
use defmi::note_chain::NoteClaim;
use oclob_core::application_crypto::SigningKey;
use oclob_edge::SealedReservationAuthority;
use oclob_settlement::native::{
    NativeClaimAuthorizationCommitment, NativeClaimAuthorizationIssue, NativeClaimLeg,
    NativeParticipantClaimAuthorizations, CLAIM_AUTHORIZATION_ISSUE_VERSION,
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use zkpi_defmi_sdk::corporate::CorporateOutbox;

const RECORD_BYTES: usize = 4 * 1024 * 1024;

/// Only the participant's encrypted journal may serialize this value.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCorporateIntent {
    pub input_digest: [u8; 32],
    pub order_wire: Vec<u8>,
    #[serde(with = "oclob_core::application_crypto::secret_serde")]
    pub signing_key: [u8; 64],
    pub eligibility_commitment: [u8; 32],
    pub accepted_at: u64,
    pub expires_at: u64,
    /// Old journals cannot prove that no untracked request was sent.
    #[serde(default)]
    pub reserve_send_tracking: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ReserveSendDecision {
    intent_digest: [u8; 32],
    reserve_digest: [u8; 32],
    may_send: bool,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StoredCorporateDelivery {
    pub reserve_digest: [u8; 32],
    pub delivery: PreparedEdgeDelivery,
    pub authority: SealedReservationAuthority,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredClaimAuthorizationKey {
    leg: NativeClaimLeg,
    recipient_commitment: [u8; 32],
    #[serde(with = "oclob_core::application_crypto::secret_serde")]
    signing_key: [u8; 64],
    authorization: defmi::note_chain::ClaimAuthorizationCommitment,
}

/// Private one-time claim signers. Only the encrypted CorporateOutbox may
/// serialize this record; public RPC responses are reconstructed separately.
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct StoredClaimAuthorizations {
    version: u16,
    issue_view: [u8; 32],
    reservation_id: [u8; 32],
    sequence: u64,
    not_before: u64,
    not_after: u64,
    order_signer: [u8; 32],
    response_wire: Vec<u8>,
    keys: [StoredClaimAuthorizationKey; 2],
}

impl StoredClaimAuthorizationKey {
    fn restore(&self, not_before: u64, not_after: u64) -> Result<NoteClaimAuthorization, String> {
        let authorization = NoteClaimAuthorization::from_signer(
            self.recipient_commitment,
            not_before,
            not_after,
            SigningKey::from_bytes(&self.signing_key).raw_hybrid_signer(),
        )?;
        if authorization.commitment()? != self.authorization {
            return Err("stored claim authorization key differs from its public commitment".into());
        }
        Ok(authorization)
    }
}

impl StoredClaimAuthorizations {
    fn generate(
        issue: &NativeClaimAuthorizationIssue,
        reservation_id: [u8; 32],
        now: u64,
        order_signer: &SigningKey,
    ) -> Result<Self, String> {
        if now == u64::MAX {
            return Err("claim authorization cannot start at the maximum timestamp".into());
        }
        let expected = issue.expected_for(reservation_id)?;
        let build = |(leg, recipient_commitment)| {
            let signing_key = SigningKey::generate(&mut rand::rngs::OsRng);
            let authorization = NoteClaimAuthorization::from_signer(
                recipient_commitment,
                now,
                u64::MAX,
                signing_key.raw_hybrid_signer(),
            )?
            .commitment()?;
            Ok::<_, String>(StoredClaimAuthorizationKey {
                leg,
                recipient_commitment,
                signing_key: signing_key.to_bytes(),
                authorization,
            })
        };
        let mut result = Self {
            version: CLAIM_AUTHORIZATION_ISSUE_VERSION,
            issue_view: issue.participant_view_digest(reservation_id)?,
            reservation_id,
            sequence: issue.sequence_for(reservation_id)?,
            not_before: now,
            not_after: u64::MAX,
            order_signer: order_signer.verifying_key().to_bytes(),
            response_wire: Vec::new(),
            keys: [build(expected[0])?, build(expected[1])?],
        };
        let response = result.public_unsigned(issue)?.sign(issue, order_signer)?;
        result.response_wire = serde_json::to_vec(&response).map_err(err)?;
        result.public(issue, result.order_signer)?;
        Ok(result)
    }

    fn retained_unsigned(&self) -> Result<NativeParticipantClaimAuthorizations, String> {
        if self.version != CLAIM_AUTHORIZATION_ISSUE_VERSION
            || self.issue_view == [0; 32]
            || self.reservation_id == [0; 32]
            || self.sequence == u64::MAX
            || self.not_before >= self.not_after
            || self.order_signer == [0; 32]
            || self.keys[0].leg == self.keys[1].leg
        {
            return Err("stored claim authorization context is inconsistent".into());
        }
        let mut claims = Vec::with_capacity(2);
        for key in &self.keys {
            key.restore(self.not_before, self.not_after)?;
            claims.push(NativeClaimAuthorizationCommitment {
                leg: key.leg,
                recipient_commitment: key.recipient_commitment,
                authorization: key.authorization,
            });
        }
        let response = NativeParticipantClaimAuthorizations {
            version: self.version,
            reservation_id: self.reservation_id,
            sequence: self.sequence,
            claims: claims
                .try_into()
                .map_err(|_| "stored claim authorization count is invalid")?,
            signature: Vec::new(),
        };
        response.validate_shape()?;
        Ok(response)
    }

    fn public_unsigned(
        &self,
        expected_issue: &NativeClaimAuthorizationIssue,
    ) -> Result<NativeParticipantClaimAuthorizations, String> {
        if self.issue_view != expected_issue.participant_view_digest(self.reservation_id)?
            || self.sequence != expected_issue.sequence_for(self.reservation_id)?
        {
            return Err("stored claim authorization participant view is inconsistent".into());
        }
        let response = self.retained_unsigned()?;
        response.validate(expected_issue)?;
        Ok(response)
    }

    fn retained_public(&self) -> Result<NativeParticipantClaimAuthorizations, String> {
        if self.response_wire.is_empty() || self.response_wire.len() > 64 * 1024 {
            return Err("stored claim authorization response wire is invalid".into());
        }
        let response: NativeParticipantClaimAuthorizations =
            serde_json::from_slice(&self.response_wire).map_err(err)?;
        if serde_json::to_vec(&response).map_err(err)? != self.response_wire {
            return Err("stored claim authorization response wire is not canonical".into());
        }
        let mut unsigned = response.clone();
        unsigned.signature.clear();
        if unsigned != self.retained_unsigned()? {
            return Err(
                "stored claim authorization response differs from its retained keys".into(),
            );
        }
        response.verify_participant_view(self.issue_view, self.order_signer)?;
        Ok(response)
    }

    fn public(
        &self,
        expected_issue: &NativeClaimAuthorizationIssue,
        expected_signer: [u8; 32],
    ) -> Result<NativeParticipantClaimAuthorizations, String> {
        if self.order_signer != expected_signer
            || self.issue_view != expected_issue.participant_view_digest(self.reservation_id)?
            || self.sequence != expected_issue.sequence_for(self.reservation_id)?
        {
            return Err("stored claim authorization signer is inconsistent".into());
        }
        let response = self.retained_public()?;
        let mut unsigned = response.clone();
        unsigned.signature.clear();
        if self.public_unsigned(expected_issue)? != unsigned {
            return Err(
                "stored claim authorization response differs from the requested claims".into(),
            );
        }
        response.verify(expected_issue, expected_signer)?;
        Ok(response)
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct BoundRecord<T> {
    version: u16,
    context: [u8; 32],
    body: T,
}

/// No Debug/Clone: this object owns an encryption secret. Each insertion is
/// independently locked and fsynced by CorporateOutbox. Competing writers use
/// the first persisted record; no writer may replace an in-flight request.
pub struct NativeCorporateJournal {
    outbox: CorporateOutbox,
    context: [u8; 32],
    path: PathBuf,
}

#[derive(Clone, Copy, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthorizationEndReason {
    Expired,
    InsufficientFunding,
}

#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct EndedCorporateAuthorization {
    pub request_id: String,
    pub authorization_digest: [u8; 32],
    pub ended_at: u64,
    pub reason: AuthorizationEndReason,
}

mod journal;
#[cfg(test)]
mod tests;

fn record_id(stage: &str, id: &str) -> Result<String, String> {
    if id.is_empty()
        || id.len() > 64
        || !id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
        || !matches!(
            stage,
            "intent"
                | "reserve"
                | "admission"
                | "delivery"
                | "receipt"
                | "cancel"
                | "expiry"
                | "resolved"
                | "reserve-send"
                | "authorization"
                | "authorization-end"
                | "market-input"
                | "market"
                | "market-lifecycle-input"
                | "market-lifecycle"
        )
    {
        return Err("corporate request ID or stage is invalid".into());
    }
    Ok(format!("{stage}:{id}"))
}

fn claim_authorization_record_id(reservation_id: [u8; 32], sequence: u64) -> String {
    format!(
        "claim-authorization:{}",
        hex::encode(
            Sha256::new()
                .chain_update(b"OCLOB:CLAIM-AUTHORIZATION-RECORD:v1")
                .chain_update(reservation_id)
                .chain_update(sequence.to_be_bytes())
                .finalize()
        )
    )
}

fn err(error: impl std::fmt::Display) -> String {
    error.to_string()
}
