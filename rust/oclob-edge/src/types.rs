use super::*;

/// Public information sent to the ordering coordinator. The field commitments
/// are hiding Pedersen commitments; they cannot be brute-forced like plain
/// `G * price` commitments.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct EdgeOrderManifest {
    pub version: u16,
    pub market_id: String,
    pub commitment: OrderCommitment,
    pub retention_deadline: u64,
    pub eligibility_commitment: Digest32,
    /// Commitment of the participant's salted private order, made before the
    /// VSS manifest is assembled. A DeFMI reservation permit names this value.
    #[serde(default)]
    pub source_order_commitment: Digest32,
    /// Digest of a redacted DeFMI admission delivered only inside each encrypted
    /// node share. Zero identifies the legacy post-match capability path.
    #[serde(default)]
    pub reservation_admission_digest: Digest32,
    pub settlement_capability_commitment: Digest32,
    /// Salted SHA-256 commitment to the threshold-shared settlement envelope key.
    /// Replaces discrete-log Feldman commitments so harvest-now-decrypt-later
    /// attackers cannot recover the ChaCha20-Poly1305 key from the public manifest.
    #[serde(default)]
    pub settlement_key_digest: Digest32,
    /// Per-party salted SHA-256 commitments to each Shamir evaluation of the
    /// settlement envelope key, verified by each MPC node upon share delivery.
    #[serde(default)]
    pub settlement_key_share_commitments: [Digest32; MPC_PARTIES],
    pub field_commitments: [[[u8; 32]; VSS_COEFFICIENTS]; MATCH_FIELD_COUNT],
    /// VSS commitments for the venue-handle scalar and pre-authorized reserve.
    /// They are populated only by the settlement-capable constructor.
    #[serde(default)]
    pub settlement_proof_enabled: bool,
    #[serde(default)]
    pub settlement_field_commitments: [[[u8; 32]; VSS_COEFFICIENTS]; SETTLEMENT_FIELD_COUNT],
    pub signer: Digest32,
    pub signature: Vec<u8>,
}

impl EdgeOrderManifest {
    pub fn verify(&self, now: u64) -> Result<(), EdgeError> {
        if self.version != VERSION
            || self.market_id.is_empty()
            || self.market_id.len() > 64
            || self.retention_deadline < now
            || self.eligibility_commitment == [0; 32]
            || self.source_order_commitment == [0; 32]
            || self.settlement_capability_commitment == [0; 32]
            || self.commitment != self.derived_commitment()
        {
            return Err(EdgeError::Manifest);
        }
        if self.reservation_admission_digest != [0; 32]
            && (!self.settlement_proof_enabled
                || self.settlement_capability_commitment
                    != preauthorized_settlement_commitment(self.reservation_admission_digest))
        {
            return Err(EdgeError::Manifest);
        }
        for field in &self.field_commitments {
            for commitment in field {
                CompressedRistretto(*commitment)
                    .decompress()
                    .ok_or(EdgeError::Manifest)?;
            }
        }
        if self.settlement_proof_enabled {
            for field in &self.settlement_field_commitments {
                for commitment in field {
                    CompressedRistretto(*commitment)
                        .decompress()
                        .ok_or(EdgeError::Manifest)?;
                }
            }
            if CompressedRistretto(self.settlement_field_commitments[0][0]).decompress()
                == Some(RistrettoPoint::default())
            {
                return Err(EdgeError::Manifest);
            }
        } else if self
            .settlement_field_commitments
            .iter()
            .flatten()
            .any(|commitment| *commitment != [0; 32])
        {
            return Err(EdgeError::Manifest);
        }
        if self.settlement_key_digest == [0; 32]
            || self.settlement_key_share_commitments.contains(&[0; 32])
        {
            return Err(EdgeError::Manifest);
        }
        let key = VerifyingKey::from_bytes(&self.signer).map_err(|_| EdgeError::Signature)?;
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| EdgeError::Signature)?;
        key.verify_strict(&manifest_signature_body(self.commitment), &signature)
            .map_err(|_| EdgeError::Signature)
    }

    pub(super) fn derived_commitment(&self) -> OrderCommitment {
        OrderCommitment(Sha256::digest(self.unsigned_body()).into())
    }

    pub(super) fn unsigned_body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(MANIFEST_DOMAIN.len() + self.market_id.len() + 768);
        body.extend_from_slice(MANIFEST_DOMAIN);
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&(self.market_id.len() as u16).to_be_bytes());
        body.extend_from_slice(self.market_id.as_bytes());
        body.extend_from_slice(&self.retention_deadline.to_be_bytes());
        body.extend_from_slice(&self.eligibility_commitment);
        body.extend_from_slice(&self.source_order_commitment);
        body.extend_from_slice(&self.reservation_admission_digest);
        body.extend_from_slice(&self.settlement_capability_commitment);
        body.extend_from_slice(&self.settlement_key_digest);
        for commitment in &self.settlement_key_share_commitments {
            body.extend_from_slice(commitment);
        }
        for field in &self.field_commitments {
            for commitment in field {
                body.extend_from_slice(commitment);
            }
        }
        body.push(u8::from(self.settlement_proof_enabled));
        for field in &self.settlement_field_commitments {
            for commitment in field {
                body.extend_from_slice(commitment);
            }
        }
        body.extend_from_slice(&self.signer);
        body
    }

    pub fn uses_pretrade_reservation(&self) -> bool {
        self.reservation_admission_digest != [0; 32]
    }
}

/// One node's VSS evaluation. Serialization exists only for the encrypted
/// node envelope. Debug output is deliberately redacted.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct PartyOrderShare {
    pub(super) version: u16,
    pub(super) party: u16,
    pub(super) commitment: OrderCommitment,
    pub(super) value_shares: [[u8; 32]; MATCH_FIELD_COUNT],
    pub(super) blinding_shares: [[u8; 32]; MATCH_FIELD_COUNT],
    #[serde(default)]
    pub(super) settlement_value_shares: [[u8; 32]; SETTLEMENT_FIELD_COUNT],
    #[serde(default)]
    pub(super) settlement_blinding_shares: [[u8; 32]; SETTLEMENT_FIELD_COUNT],
    /// Signed DeFMI authority is encrypted separately to each node. It binds
    /// the VSS constant terms without revealing the side to the coordinator.
    #[serde(default)]
    pub(super) reservation_admission: String,
    pub(super) signer: Digest32,
    pub(super) signature: Vec<u8>,
}

impl fmt::Debug for PartyOrderShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("PartyOrderShare")
            .field("party", &self.party)
            .field("commitment", &self.commitment.hex())
            .field("values", &"[redacted]")
            .field("signature_bytes", &self.signature.len())
            .finish()
    }
}

impl PartyOrderShare {
    pub const fn party(&self) -> u16 {
        self.party
    }

    pub const fn commitment(&self) -> OrderCommitment {
        self.commitment
    }

    /// Canonical scalar bytes consumed only by one MPC-node adapter.
    pub const fn value_share_bytes(&self) -> &[[u8; 32]; MATCH_FIELD_COUNT] {
        &self.value_shares
    }

    /// Decimal MP-SPDZ field inputs. Call this only inside the node that owns
    /// the share; returning all parties' values to a coordinator would undo
    /// the participant-edge trust boundary.
    pub fn value_share_decimals(&self) -> [String; MATCH_FIELD_COUNT] {
        self.value_shares.map(scalar_le_bytes_to_decimal)
    }

    pub fn blinding_share_decimals(&self) -> [String; MATCH_FIELD_COUNT] {
        self.blinding_shares.map(scalar_le_bytes_to_decimal)
    }

    pub fn settlement_value_share_decimals(&self) -> [String; SETTLEMENT_FIELD_COUNT] {
        self.settlement_value_shares.map(scalar_le_bytes_to_decimal)
    }

    pub fn settlement_blinding_share_decimals(&self) -> [String; SETTLEMENT_FIELD_COUNT] {
        self.settlement_blinding_shares
            .map(scalar_le_bytes_to_decimal)
    }

    /// Verify the redacted DeFMI admission against the public VSS constant
    /// terms and the independently configured venue. Only the receiving node
    /// calls this; the full canonical-note permit is not present in this share.
    pub fn verified_reservation_admission(
        &self,
        manifest: &EdgeOrderManifest,
        expected_venue: Digest32,
        expected_defmi: Digest32,
        trusted_signer: &[u8],
        now: u64,
    ) -> Result<ReservationAdmission, EdgeError> {
        if !manifest.uses_pretrade_reservation() || self.reservation_admission.is_empty() {
            return Err(EdgeError::ReservationPermit);
        }
        let wire = BASE64
            .decode(&self.reservation_admission)
            .map_err(|_| EdgeError::ReservationPermit)?;
        let permit =
            ReservationAdmission::decode(&wire).map_err(|_| EdgeError::ReservationPermit)?;
        let application = oclob_manifest_v1()
            .digest()
            .map_err(|_| EdgeError::ReservationPermit)?;
        permit
            .verify(application, expected_defmi, trusted_signer, now)
            .map_err(|_| EdgeError::ReservationPermit)?;
        if permit.venue_id != expected_venue {
            return Err(EdgeError::ReservationPermit);
        }
        verify_admission_binding(&permit, manifest)?;
        Ok(permit)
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
            || self.commitment != manifest.commitment
            || self.signer != manifest.signer
        {
            return Err(EdgeError::Share);
        }
        let key = VerifyingKey::from_bytes(&self.signer).map_err(|_| EdgeError::Signature)?;
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| EdgeError::Signature)?;
        key.verify_strict(&self.signature_body(), &signature)
            .map_err(|_| EdgeError::Signature)?;
        let x = Scalar::from(u64::from(self.party) + 1);
        let commitment_key = vss_key();
        for field in 0..MATCH_FIELD_COUNT {
            let value = canonical_scalar(self.value_shares[field])?;
            let blinding = canonical_scalar(self.blinding_shares[field])?;
            let left = commitment_key.commit(&value, &blinding);
            let mut right = RistrettoPoint::default();
            let mut power = Scalar::ONE;
            for coefficient in 0..VSS_COEFFICIENTS {
                let point = CompressedRistretto(manifest.field_commitments[field][coefficient])
                    .decompress()
                    .ok_or(EdgeError::Manifest)?;
                right += point * power;
                power *= x;
            }
            if left != right {
                return Err(EdgeError::Vss);
            }
        }
        if manifest.settlement_proof_enabled {
            for field in 0..SETTLEMENT_FIELD_COUNT {
                let value = canonical_scalar(self.settlement_value_shares[field])?;
                let blinding = canonical_scalar(self.settlement_blinding_shares[field])?;
                let left = commitment_key.commit(&value, &blinding);
                let mut right = RistrettoPoint::default();
                let mut power = Scalar::ONE;
                for coefficient in 0..VSS_COEFFICIENTS {
                    let point = CompressedRistretto(
                        manifest.settlement_field_commitments[field][coefficient],
                    )
                    .decompress()
                    .ok_or(EdgeError::Manifest)?;
                    right += point * power;
                    power *= x;
                }
                if left != right {
                    return Err(EdgeError::Vss);
                }
            }
        } else if self
            .settlement_value_shares
            .iter()
            .chain(self.settlement_blinding_shares.iter())
            .any(|share| *share != [0; 32])
        {
            return Err(EdgeError::Share);
        }
        Ok(())
    }

    pub(super) fn signature_body(&self) -> Vec<u8> {
        let mut body = Vec::with_capacity(SHARE_SIGNATURE_DOMAIN.len() + 2 + 2 + 32 * 14);
        body.extend_from_slice(SHARE_SIGNATURE_DOMAIN);
        body.extend_from_slice(&self.version.to_be_bytes());
        body.extend_from_slice(&self.party.to_be_bytes());
        body.extend_from_slice(&self.commitment.0);
        for value in &self.value_shares {
            body.extend_from_slice(value);
        }
        for value in &self.blinding_shares {
            body.extend_from_slice(value);
        }
        for value in &self.settlement_value_shares {
            body.extend_from_slice(value);
        }
        for value in &self.settlement_blinding_shares {
            body.extend_from_slice(value);
        }
        body.extend_from_slice(&(self.reservation_admission.len() as u32).to_be_bytes());
        body.extend_from_slice(self.reservation_admission.as_bytes());
        body.extend_from_slice(&self.signer);
        body
    }
}

/// Hybrid decryption key retained by exactly one MPC node.
#[derive(Clone)]
pub struct NodeDecryptionKey {
    pub(super) key: Arc<HybridKemKey>,
    pub(super) seed: Zeroizing<[u8; 96]>,
}

/// X25519 + ML-KEM-768 public key in the authenticated venue configuration.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct NodeEncryptionKey(pub Vec<u8>);

impl NodeEncryptionKey {
    pub fn fingerprint(&self) -> Digest32 {
        Sha256::new()
            .chain_update(b"OCLOB:HYBRID-NODE-KEY:v2")
            .chain_update(&self.0)
            .finalize()
            .into()
    }
    pub fn valid_encoding(&self) -> bool {
        self.0.len() == 32 + ML_KEM_768_EK_BYTES && self.0[..32].iter().any(|byte| *byte != 0)
    }
}

impl NodeDecryptionKey {
    pub fn generate() -> Result<Self, EdgeError> {
        let mut seed = Zeroizing::new([0u8; 96]);
        rand_core::OsRng
            .try_fill_bytes(seed.as_mut())
            .map_err(|error| EdgeError::Crypto(error.to_string()))?;
        Self::from_raw(*seed)
    }

    pub fn from_raw(raw: [u8; 96]) -> Result<Self, EdgeError> {
        let seed = Zeroizing::new(raw);
        Ok(Self {
            key: Arc::new(HybridKemKey::from_seed(&seed)),
            seed,
        })
    }

    /// Caller must erase the exported seed after writing its owner-only store.
    pub fn raw_private_key(&self) -> Result<[u8; 96], EdgeError> {
        Ok(*self.seed)
    }

    pub fn public_key(&self) -> Result<NodeEncryptionKey, EdgeError> {
        Ok(NodeEncryptionKey(self.key.public_key()))
    }
}

/// Fixed-size encrypted delivery for exactly one party. The clear payload and
/// padding length are independent of order values.
#[derive(Clone, Deserialize, Eq, PartialEq, Serialize)]
pub struct SealedPartyShare {
    pub version: u16,
    pub party: u16,
    pub commitment: OrderCommitment,
    pub recipient: Digest32,
    pub suite: Suite,
    pub kem_ciphertext: Vec<u8>,
    pub nonce: [u8; 12],
    pub ciphertext: Vec<u8>,
}

impl fmt::Debug for SealedPartyShare {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SealedPartyShare")
            .field("party", &self.party)
            .field("commitment", &self.commitment.hex())
            .field("ciphertext_bytes", &self.ciphertext.len())
            .finish()
    }
}

impl SealedPartyShare {
    pub fn wire_digest(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(SHARE_ENVELOPE_DOMAIN);
        hash.update(self.version.to_be_bytes());
        hash.update(self.party.to_be_bytes());
        hash.update(self.commitment.0);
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
    ) -> Result<PartyOrderShare, EdgeError> {
        if self.version != VERSION
            || self.party != expected_party
            || self.commitment != manifest.commitment
            || self.ciphertext.len() != SEALED_SHARE_CLEAR_BYTES + 16
            || self.suite != Suite::new(SuiteId::X25519MlKem768)
            || key.public_key()?.fingerprint() != self.recipient
        {
            return Err(EdgeError::Envelope);
        }
        let shared = key
            .key
            .decapsulate(&self.kem_ciphertext)
            .map_err(|error| EdgeError::Crypto(error.to_string()))?;
        let derived = derive_envelope_key(
            &shared,
            self.party,
            self.commitment,
            self.recipient,
            &self.kem_ciphertext,
        );
        let clear = decrypt(&derived, &self.nonce, &self.ciphertext, &envelope_aad(self))?;
        let share = decode_fixed_clear(&clear)?;
        share.verify(manifest, expected_party, now)?;
        Ok(share)
    }
}
