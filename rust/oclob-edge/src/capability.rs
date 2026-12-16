use super::*;

/// One hash-committed Shamir evaluation of the random capability key polynomial.
/// It is encrypted at rest on one MPC node and may cross the wire in clear only
/// inside a fixed-size mutually authenticated response after that node has
/// durably recorded an authorized MPC result.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct CapabilityKeyShare {
    pub(super) version: u16,
    pub(super) party: u16,
    pub(super) order_commitment: OrderCommitment,
    pub(super) capability_commitment: Digest32,
    pub(super) value: [u8; 32],
    pub(super) share_salt: [u8; 32],
    pub(super) key_salt: [u8; 32],
    pub(super) signer: Digest32,
    pub(super) signature: Vec<u8>,
}

impl fmt::Debug for CapabilityKeyShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CapabilityKeyShare")
            .field("party", &self.party)
            .field("order_commitment", &self.order_commitment.hex())
            .field("value", &"[redacted]")
            .field("signature_bytes", &self.signature.len())
            .finish()
    }
}

impl Drop for CapabilityKeyShare {
    fn drop(&mut self) {
        self.value.fill(0);
        self.share_salt.fill(0);
        self.key_salt.fill(0);
    }
}

impl CapabilityKeyShare {
    pub const fn party(&self) -> u16 {
        self.party
    }

    pub const fn order_commitment(&self) -> OrderCommitment {
        self.order_commitment
    }

    pub const fn capability_commitment(&self) -> Digest32 {
        self.capability_commitment
    }

    pub fn wire_digest(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(CAPABILITY_KEY_SHARE_DIGEST_DOMAIN);
        hash.update(self.signature_body());
        hash.update((self.signature.len() as u64).to_be_bytes());
        hash.update(&self.signature);
        hash.finalize().into()
    }

    pub fn verify(
        &self,
        manifest: &EdgeOrderManifest,
        expected_party: u16,
        now: u64,
    ) -> Result<(), EdgeError> {
        manifest.verify(now)?;
        if self.version != VERSION
            || self.party != expected_party
            || usize::from(self.party) >= MPC_PARTIES
            || self.order_commitment != manifest.commitment
            || self.capability_commitment != manifest.settlement_capability_commitment
            || self.signer != manifest.signer
        {
            return Err(EdgeError::CapabilityKeyShare);
        }
        let _scalar = canonical_scalar(self.value).map_err(|_| EdgeError::CapabilityKeyShare)?;
        if self.share_salt == [0; 32]
            || self.key_salt == [0; 32]
            || settlement_key_share_commitment(self.party, &self.value, &self.share_salt)
                != manifest.settlement_key_share_commitments[usize::from(self.party)]
        {
            return Err(EdgeError::CapabilityKeyShare);
        }
        let key = VerifyingKey::from_bytes(&self.signer).map_err(|_| EdgeError::Signature)?;
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| EdgeError::Signature)?;
        key.verify_strict(&self.signature_body(), &signature)
            .map_err(|_| EdgeError::Signature)
    }

    pub(super) fn signature_body(&self) -> Vec<u8> {
        [
            CAPABILITY_KEY_SHARE_SIGNATURE_DOMAIN,
            &self.version.to_be_bytes(),
            &self.party.to_be_bytes(),
            &self.order_commitment.0,
            &self.capability_commitment,
            &self.value,
            &self.share_salt,
            &self.key_salt,
            &self.signer,
        ]
        .concat()
    }
}

/// Node-specific encryption of one capability-key share. No node can open a
/// different party's envelope, and two colluding nodes remain below threshold.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct SealedCapabilityKeyShare {
    pub version: u16,
    pub party: u16,
    pub order_commitment: OrderCommitment,
    pub capability_commitment: Digest32,
    pub recipient: Digest32,
    pub suite: Suite,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedCapabilityKeyShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedCapabilityKeyShare")
            .field("party", &self.party)
            .field("order_commitment", &self.order_commitment.hex())
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish()
    }
}

impl SealedCapabilityKeyShare {
    pub fn wire_digest(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(CAPABILITY_KEY_SHARE_ENVELOPE_DOMAIN);
        hash.update(self.version.to_be_bytes());
        hash.update(self.party.to_be_bytes());
        hash.update(self.order_commitment.0);
        hash.update(self.capability_commitment);
        hash.update(self.recipient);
        hash.update(self.suite.encode());
        hash.update(&self.kem_ciphertext);
        hash.update(self.nonce);
        hash.update((self.ciphertext.len() as u64).to_be_bytes());
        hash.update(&self.ciphertext);
        hash.finalize().into()
    }

    pub fn open(
        &self,
        key: &NodeDecryptionKey,
        manifest: &EdgeOrderManifest,
        expected_party: u16,
        now: u64,
    ) -> Result<CapabilityKeyShare, EdgeError> {
        if self.version != VERSION
            || self.party != expected_party
            || self.order_commitment != manifest.commitment
            || self.capability_commitment != manifest.settlement_capability_commitment
            || self.ciphertext.len() != SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES + 16
            || self.suite != Suite::new(SuiteId::X25519MlKem768)
            || key.public_key()?.fingerprint() != self.recipient
        {
            return Err(EdgeError::Envelope);
        }
        let shared = key
            .key
            .decapsulate(&self.kem_ciphertext)
            .map_err(|error| EdgeError::Crypto(error.to_string()))?;
        let derived = derive_capability_key_share_envelope_key(
            &shared,
            self.party,
            self.order_commitment,
            self.capability_commitment,
            self.recipient,
            &self.kem_ciphertext,
        );
        let mut clear = decrypt(
            &derived,
            &self.nonce,
            &self.ciphertext,
            &capability_key_share_envelope_aad(self),
        )?;
        let share = decode_capability_key_share_clear(&clear)?;
        clear.fill(0);
        share.verify(manifest, expected_party, now)?;
        Ok(share)
    }
}

/// Reconstructed only after three signed node releases. This type is neither
/// serializable nor printable and clears its key bytes on drop.
pub struct SettlementCapabilityKey {
    pub(super) key: [u8; 32],
    pub(super) salt: [u8; 32],
}

impl Drop for SettlementCapabilityKey {
    fn drop(&mut self) {
        self.key.fill(0);
        self.salt.fill(0);
    }
}

/// Fixed-size encrypted order authority. Its symmetric key is Shamir-shared
/// 3-of-7 across the MPC nodes; no settlement-wide private key exists.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct SealedSettlementCapability {
    pub version: u16,
    pub order_commitment: OrderCommitment,
    pub capability_commitment: Digest32,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedSettlementCapability {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedSettlementCapability")
            .field("order_commitment", &self.order_commitment.hex())
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish()
    }
}

/// Private, locally verified settlement authority.  It deliberately has no
/// serialization or `Debug` implementation.  Settlement code can consume its
/// typed getters only after the participant signature, capability commitment,
/// encrypted recipient, and all six VSS constant terms have been checked.
pub struct VerifiedSettlementCapability {
    pub(super) order: SecretOrder,
    pub(super) order_commitment: OrderCommitment,
    pub(super) eligibility_commitment: Digest32,
    pub(super) eligibility_evidence: Vec<u8>,
}

impl VerifiedSettlementCapability {
    pub fn order(&self) -> &SecretOrder {
        &self.order
    }

    pub const fn order_commitment(&self) -> OrderCommitment {
        self.order_commitment
    }

    pub const fn eligibility_commitment(&self) -> Digest32 {
        self.eligibility_commitment
    }

    pub fn eligibility_evidence(&self) -> &[u8] {
        &self.eligibility_evidence
    }
}

#[derive(Deserialize, Serialize)]
pub(super) struct SettlementCapabilityClear {
    pub(super) version: u16,
    pub(super) order_wire: Vec<u8>,
    pub(super) eligibility_commitment: Digest32,
    pub(super) eligibility_evidence: Vec<u8>,
    pub(super) constant_blindings: [[u8; 32]; MATCH_FIELD_COUNT],
    pub(super) signer: Digest32,
    pub(super) signature: Vec<u8>,
}

impl SealedSettlementCapability {
    pub fn open(
        &self,
        key: &SettlementCapabilityKey,
        manifest: &EdgeOrderManifest,
        now: u64,
    ) -> Result<VerifiedSettlementCapability, EdgeError> {
        manifest.verify(now)?;
        if self.version != VERSION
            || self.order_commitment != manifest.commitment
            || self.capability_commitment != manifest.settlement_capability_commitment
            || self.ciphertext.len() != SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES + 16
        {
            return Err(EdgeError::Envelope);
        }
        let _scalar = canonical_scalar(key.key).map_err(|_| EdgeError::CapabilityKeyShare)?;
        if settlement_key_digest(&key.key, &key.salt) != manifest.settlement_key_digest {
            return Err(EdgeError::CapabilityKeyShare);
        }
        let mut clear = decrypt(
            &key.key,
            &self.nonce,
            &self.ciphertext,
            &settlement_envelope_aad(self),
        )?;
        let capability = decode_settlement_clear(&clear)?;
        clear.fill(0);
        if capability.version != VERSION
            || capability.signer != manifest.signer
            || capability.eligibility_commitment != manifest.eligibility_commitment
            || capability.eligibility_evidence.is_empty()
        {
            return Err(EdgeError::Capability);
        }
        let order = SecretOrder::from_secret_wire(&capability.order_wire)
            .map_err(|_| EdgeError::Capability)?;
        if order.market_id() != manifest.market_id
            || order.expires_at() != manifest.retention_deadline
            || settlement_capability_commitment(&order, &capability.signer)
                != manifest.settlement_capability_commitment
        {
            return Err(EdgeError::Capability);
        }
        verify_constant_terms(&order, &capability.constant_blindings, manifest)?;
        let signature = Signature::try_from(capability.signature.as_slice())
            .map_err(|_| EdgeError::Signature)?;
        let signer =
            VerifyingKey::from_bytes(&capability.signer).map_err(|_| EdgeError::Signature)?;
        signer
            .verify_strict(
                &settlement_capability_signature_body(
                    manifest.commitment,
                    manifest.settlement_capability_commitment,
                    manifest.eligibility_commitment,
                    &capability.eligibility_evidence,
                    &capability.constant_blindings,
                ),
                &signature,
            )
            .map_err(|_| EdgeError::Signature)?;
        Ok(VerifiedSettlementCapability {
            order,
            order_commitment: manifest.commitment,
            eligibility_commitment: manifest.eligibility_commitment,
            eligibility_evidence: capability.eligibility_evidence,
        })
    }
}

/// Threshold-encrypted DeFMI authority. Its payload contains only the signed
/// admission and canonical note permit, never an order or its scalar openings.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(transparent)]
pub struct SealedReservationAuthority(pub(super) SealedSettlementCapability);

/// Pinned corporate endpoint that exposes only idempotent public claim-key
/// commitments to the authenticated market coordinator.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClaimAuthorizationEndpoint {
    pub host: String,
    pub port: u16,
    pub server_name: String,
    pub certificate_sha256: [u8; 32],
}

impl ClaimAuthorizationEndpoint {
    pub fn validate(&self) -> Result<(), EdgeError> {
        if self.host.is_empty()
            || self.host.len() > 253
            || !self.host.is_ascii()
            || self.port == 0
            || self.server_name.is_empty()
            || self.server_name.len() > 253
            || !self.server_name.is_ascii()
            || self.certificate_sha256 == [0; 32]
        {
            return Err(EdgeError::Envelope);
        }
        Ok(())
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ReservationAuthorityClear {
    pub(super) admission: ReservationAdmission,
    pub(super) permit: ReservationPermit,
    pub(super) reserve_reblinding: [u8; 32],
    pub(super) claim_authorization_endpoint: ClaimAuthorizationEndpoint,
}

pub struct VerifiedReservationAuthority {
    pub admission: ReservationAdmission,
    pub permit: ReservationPermit,
    pub reserve_reblinding: Scalar,
    pub claim_authorization_endpoint: ClaimAuthorizationEndpoint,
    pub order_signer: [u8; 32],
}

impl SealedReservationAuthority {
    /// Check only the public envelope; its encrypted contents still require
    /// threshold opening and native authority verification after matching.
    pub fn validate_envelope(&self, manifest: &EdgeOrderManifest) -> Result<(), EdgeError> {
        if !manifest.uses_pretrade_reservation()
            || self.0.version != VERSION
            || self.0.order_commitment != manifest.commitment
            || self.0.capability_commitment != manifest.settlement_capability_commitment
            || self.0.ciphertext.len() != SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES + 16
        {
            return Err(EdgeError::Envelope);
        }
        Ok(())
    }

    pub fn open(
        &self,
        key: &SettlementCapabilityKey,
        manifest: &EdgeOrderManifest,
        expected_venue: Digest32,
        expected_defmi: Digest32,
        trusted_signer: &[u8],
        now: u64,
    ) -> Result<VerifiedReservationAuthority, EdgeError> {
        manifest.verify(now)?;
        let envelope = &self.0;
        if !manifest.uses_pretrade_reservation()
            || envelope.version != VERSION
            || envelope.order_commitment != manifest.commitment
            || envelope.capability_commitment != manifest.settlement_capability_commitment
            || envelope.ciphertext.len() != SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES + 16
        {
            return Err(EdgeError::Envelope);
        }
        let _scalar = canonical_scalar(key.key).map_err(|_| EdgeError::CapabilityKeyShare)?;
        if settlement_key_digest(&key.key, &key.salt) != manifest.settlement_key_digest {
            return Err(EdgeError::CapabilityKeyShare);
        }
        let mut clear = decrypt(
            &key.key,
            &envelope.nonce,
            &envelope.ciphertext,
            &settlement_envelope_aad(envelope),
        )?;
        let decoded = (|| {
            let prefix = RESERVATION_AUTHORITY_CLEAR_DOMAIN.len();
            if clear.len() != SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES
                || &clear[..prefix] != RESERVATION_AUTHORITY_CLEAR_DOMAIN
            {
                return Err(EdgeError::Envelope);
            }
            let length = u32::from_be_bytes(clear[prefix..prefix + 4].try_into().unwrap()) as usize;
            let end = (prefix + 4)
                .checked_add(length)
                .filter(|end| *end <= clear.len())
                .ok_or(EdgeError::Envelope)?;
            serde_json::from_slice::<ReservationAuthorityClear>(&clear[prefix + 4..end])
                .map_err(|_| EdgeError::Envelope)
        })();
        clear.fill(0);
        let decoded = decoded?;
        decoded.claim_authorization_endpoint.validate()?;
        if decoded.admission.venue_id != expected_venue {
            return Err(EdgeError::ReservationPermit);
        }
        let application = oclob_manifest_v1()
            .digest()
            .map_err(|_| EdgeError::ReservationPermit)?;
        decoded
            .admission
            .verify(application, expected_defmi, trusted_signer, now)
            .map_err(|_| EdgeError::ReservationPermit)?;
        decoded
            .permit
            .verify(application, expected_defmi, trusted_signer, now)
            .map_err(|_| EdgeError::ReservationPermit)?;
        let reserve_reblinding = canonical_scalar(decoded.reserve_reblinding)?;
        decoded
            .admission
            .verify_authority(&decoded.permit, &reserve_reblinding)
            .map_err(|_| EdgeError::ReservationPermit)?;
        verify_admission_binding(&decoded.admission, manifest)?;
        Ok(VerifiedReservationAuthority {
            admission: decoded.admission,
            permit: decoded.permit,
            reserve_reblinding,
            claim_authorization_endpoint: decoded.claim_authorization_endpoint,
            order_signer: manifest.signer,
        })
    }
}
