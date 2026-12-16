use super::*;

pub(super) fn verify_admission_binding(
    admission: &ReservationAdmission,
    manifest: &EdgeOrderManifest,
) -> Result<(), EdgeError> {
    if admission
        .digest()
        .map_err(|_| EdgeError::ReservationPermit)?
        != manifest.reservation_admission_digest
        || admission.order_commitment != manifest.source_order_commitment
        || admission.participant_handle != manifest.settlement_field_commitments[0][0]
        || admission.amount_commitment != manifest.settlement_field_commitments[1][0]
        || admission.side_commitment != manifest.field_commitments[0][0]
        || admission.valid_until < manifest.retention_deadline
    {
        return Err(EdgeError::ReservationPermit);
    }
    Ok(())
}

/// Created only inside the participant/corporate module. It is deliberately
/// not serializable as one object, preventing accidental transmission of all
/// seven shares to a coordinator.
pub struct EdgeOrderBundle {
    pub(super) manifest: EdgeOrderManifest,
    pub(super) sealed_shares: [SealedPartyShare; MPC_PARTIES],
    pub(super) sealed_capability_key_shares: [SealedCapabilityKeyShare; MPC_PARTIES],
    pub(super) settlement_capability_key: SettlementCapabilityKey,
    pub(super) constant_blindings: [[u8; 32]; MATCH_FIELD_COUNT],
}

pub(super) struct PreauthorizedReservation<'a> {
    pub(super) permit: &'a ReservationAdmission,
    pub(super) trusted_signer: &'a [u8],
    pub(super) side_blinding: Scalar,
    pub(super) reserve_blinding: Scalar,
    pub(super) now: u64,
}

impl EdgeOrderBundle {
    #[allow(clippy::too_many_arguments)]
    pub fn create<R: RngCore + CryptoRng>(
        order: &SecretOrder,
        eligibility_commitment: Digest32,
        settlement_capability_commitment: Digest32,
        signer: &SigningKey,
        node_keys: &[NodeEncryptionKey; MPC_PARTIES],
        rng: &mut R,
    ) -> Result<Self, EdgeError> {
        Self::create_inner(
            order,
            None,
            None,
            eligibility_commitment,
            settlement_capability_commitment,
            signer,
            node_keys,
            rng,
        )
    }

    /// Build an order whose matched result can be turned into zkPI and DvP
    /// evidence by the same MPC committee. The handle secret and reserve
    /// opening are Shamir-shared here and never enter the public manifest.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_settlement_handle<R: RngCore + CryptoRng>(
        order: &SecretOrder,
        handle: &Handle,
        eligibility_commitment: Digest32,
        settlement_capability_commitment: Digest32,
        signer: &SigningKey,
        node_keys: &[NodeEncryptionKey; MPC_PARTIES],
        rng: &mut R,
    ) -> Result<Self, EdgeError> {
        Self::create_inner(
            order,
            Some(handle),
            None,
            eligibility_commitment,
            settlement_capability_commitment,
            signer,
            node_keys,
            rng,
        )
    }

    /// Build an order from a redacted certificate for a canonical DeFMI note
    /// reservation. The participant signs before admission. The separate
    /// threshold-encrypted authority contains no order or reserve opening;
    /// opening it after matching does not require another participant signature.
    #[allow(clippy::too_many_arguments)]
    pub fn create_with_reservation_admission<R: RngCore + CryptoRng>(
        order: &SecretOrder,
        handle: &Handle,
        eligibility_commitment: Digest32,
        permit: &ReservationAdmission,
        trusted_signer: &[u8],
        side_blinding: Scalar,
        reserve_blinding: Scalar,
        signer: &SigningKey,
        node_keys: &[NodeEncryptionKey; MPC_PARTIES],
        now: u64,
        rng: &mut R,
    ) -> Result<Self, EdgeError> {
        let permit_digest = permit.digest().map_err(|_| EdgeError::ReservationPermit)?;
        Self::create_inner(
            order,
            Some(handle),
            Some(PreauthorizedReservation {
                permit,
                trusted_signer,
                side_blinding,
                reserve_blinding,
                now,
            }),
            eligibility_commitment,
            preauthorized_settlement_commitment(permit_digest),
            signer,
            node_keys,
            rng,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn create_inner<R: RngCore + CryptoRng>(
        order: &SecretOrder,
        handle: Option<&Handle>,
        preauthorized: Option<PreauthorizedReservation<'_>>,
        eligibility_commitment: Digest32,
        settlement_capability_commitment: Digest32,
        signer: &SigningKey,
        node_keys: &[NodeEncryptionKey; MPC_PARTIES],
        rng: &mut R,
    ) -> Result<Self, EdgeError> {
        if eligibility_commitment == [0; 32]
            || settlement_capability_commitment == [0; 32]
            || node_keys.iter().any(|key| key.0 == [0; 32])
            || handle.is_some_and(|handle| {
                handle.point.compress().to_bytes() != order.participant_handle()
            })
            || (preauthorized.is_some() && handle.is_none())
            || handle.is_some()
                && (order.limit_price() > u64::from(u32::MAX)
                    || order.quantity() > u64::from(u32::MAX)
                    || order.reservation_limit() > u64::from(u32::MAX))
        {
            return Err(EdgeError::Input);
        }
        let application = oclob_manifest_v1()
            .digest()
            .map_err(|_| EdgeError::ReservationPermit)?;
        let reservation_admission = preauthorized
            .as_ref()
            .map(|value| {
                value
                    .permit
                    .verify(
                        application,
                        value.permit.defmi_id,
                        value.trusted_signer,
                        value.now,
                    )
                    .map_err(|_| EdgeError::ReservationPermit)?;
                if value.permit.order_commitment != order.commitment().0
                    || value.permit.participant_handle != order.participant_handle()
                    || value.permit.valid_until < order.expires_at()
                    || value.side_blinding == Scalar::ZERO
                    || value.reserve_blinding == Scalar::ZERO
                {
                    return Err(EdgeError::ReservationPermit);
                }
                value
                    .permit
                    .encode()
                    .map_err(|_| EdgeError::ReservationPermit)
            })
            .transpose()?
            .map(|wire| BASE64.encode(wire))
            .unwrap_or_default();
        let reservation_admission_digest = preauthorized
            .as_ref()
            .map(|value| {
                value
                    .permit
                    .digest()
                    .map_err(|_| EdgeError::ReservationPermit)
            })
            .transpose()?
            .unwrap_or([0; 32]);
        let values = order_values(order);
        let commitment_key = vss_key();
        let mut field_commitments = [[[0_u8; 32]; VSS_COEFFICIENTS]; MATCH_FIELD_COUNT];
        let mut value_evaluations = [[Scalar::ZERO; MATCH_FIELD_COUNT]; MPC_PARTIES];
        let mut blinding_evaluations = [[Scalar::ZERO; MATCH_FIELD_COUNT]; MPC_PARTIES];
        let mut constant_blindings = [[0_u8; 32]; MATCH_FIELD_COUNT];
        for field in 0..MATCH_FIELD_COUNT {
            let value_coefficients = [
                values[field],
                Scalar::random(&mut *rng),
                Scalar::random(&mut *rng),
            ];
            let constant_blinding = preauthorized
                .as_ref()
                .filter(|_| field == 0)
                .map_or_else(|| Scalar::random(&mut *rng), |value| value.side_blinding);
            let blinding_coefficients = [
                constant_blinding,
                Scalar::random(&mut *rng),
                Scalar::random(&mut *rng),
            ];
            constant_blindings[field] = blinding_coefficients[0].to_bytes();
            for coefficient in 0..VSS_COEFFICIENTS {
                field_commitments[field][coefficient] = commitment_key
                    .commit(
                        &value_coefficients[coefficient],
                        &blinding_coefficients[coefficient],
                    )
                    .compress()
                    .to_bytes();
            }
            for party in 0..MPC_PARTIES {
                let x = Scalar::from((party + 1) as u64);
                value_evaluations[party][field] = evaluate(&value_coefficients, x);
                blinding_evaluations[party][field] = evaluate(&blinding_coefficients, x);
            }
        }
        let mut settlement_field_commitments =
            [[[0_u8; 32]; VSS_COEFFICIENTS]; SETTLEMENT_FIELD_COUNT];
        let mut settlement_value_evaluations =
            [[Scalar::ZERO; SETTLEMENT_FIELD_COUNT]; MPC_PARTIES];
        let mut settlement_blinding_evaluations =
            [[Scalar::ZERO; SETTLEMENT_FIELD_COUNT]; MPC_PARTIES];
        if let Some(handle) = handle {
            let settlement_values = [handle.secret, Scalar::from(order.reservation_limit())];
            for field in 0..SETTLEMENT_FIELD_COUNT {
                let value_coefficients = [
                    settlement_values[field],
                    Scalar::random(&mut *rng),
                    Scalar::random(&mut *rng),
                ];
                let blinding_coefficients = if field == 0 {
                    [Scalar::ZERO; VSS_COEFFICIENTS]
                } else {
                    [
                        preauthorized.as_ref().map_or_else(
                            || Scalar::random(&mut *rng),
                            |value| value.reserve_blinding,
                        ),
                        Scalar::random(&mut *rng),
                        Scalar::random(&mut *rng),
                    ]
                };
                for coefficient in 0..VSS_COEFFICIENTS {
                    settlement_field_commitments[field][coefficient] = commitment_key
                        .commit(
                            &value_coefficients[coefficient],
                            &blinding_coefficients[coefficient],
                        )
                        .compress()
                        .to_bytes();
                }
                for party in 0..MPC_PARTIES {
                    let x = Scalar::from((party + 1) as u64);
                    settlement_value_evaluations[party][field] = evaluate(&value_coefficients, x);
                    settlement_blinding_evaluations[party][field] =
                        evaluate(&blinding_coefficients, x);
                }
            }
        }
        if let Some(value) = preauthorized.as_ref() {
            if value.permit.side_commitment != field_commitments[0][0]
                || value.permit.participant_handle != settlement_field_commitments[0][0]
                || value.permit.amount_commitment != settlement_field_commitments[1][0]
            {
                return Err(EdgeError::ReservationPermit);
            }
        }
        let settlement_key_scalar = random_nonzero_scalar(rng);
        let settlement_key_bytes = settlement_key_scalar.to_bytes();
        let settlement_key_salt = random_nonzero_salt(rng);
        let settlement_key_digest =
            settlement_key_digest(&settlement_key_bytes, &settlement_key_salt);
        let settlement_key_coefficients = [
            settlement_key_scalar,
            Scalar::random(&mut *rng),
            Scalar::random(&mut *rng),
        ];
        let settlement_key_evaluations: [Scalar; MPC_PARTIES] = std::array::from_fn(|party| {
            evaluate(
                &settlement_key_coefficients,
                Scalar::from((party + 1) as u64),
            )
        });
        let settlement_key_share_salts: [[u8; 32]; MPC_PARTIES] =
            std::array::from_fn(|_| random_nonzero_salt(rng));
        let settlement_key_share_commitments: [Digest32; MPC_PARTIES] =
            std::array::from_fn(|party| {
                settlement_key_share_commitment(
                    party as u16,
                    &settlement_key_evaluations[party].to_bytes(),
                    &settlement_key_share_salts[party],
                )
            });
        let signer_public = signer.verifying_key().to_bytes();
        let mut manifest = EdgeOrderManifest {
            version: VERSION,
            market_id: order.market_id().to_owned(),
            commitment: OrderCommitment([0; 32]),
            retention_deadline: order.expires_at(),
            eligibility_commitment,
            source_order_commitment: order.commitment().0,
            reservation_admission_digest,
            settlement_capability_commitment,
            settlement_key_digest,
            settlement_key_share_commitments,
            field_commitments,
            settlement_proof_enabled: handle.is_some(),
            settlement_field_commitments,
            signer: signer_public,
            signature: Vec::new(),
        };
        manifest.commitment = manifest.derived_commitment();
        manifest.signature = signer
            .try_sign(&manifest_signature_body(manifest.commitment))
            .map_err(|_| EdgeError::Signature)?
            .to_bytes()
            .to_vec();
        manifest.verify(0)?;
        let commitment = manifest.commitment;

        let mut sealed = Vec::with_capacity(MPC_PARTIES);
        let mut sealed_capability_keys = Vec::with_capacity(MPC_PARTIES);
        for party in 0..MPC_PARTIES {
            let mut share = PartyOrderShare {
                version: VERSION,
                party: party as u16,
                commitment,
                value_shares: value_evaluations[party].map(|value| value.to_bytes()),
                blinding_shares: blinding_evaluations[party].map(|value| value.to_bytes()),
                settlement_value_shares: settlement_value_evaluations[party]
                    .map(|value| value.to_bytes()),
                settlement_blinding_shares: settlement_blinding_evaluations[party]
                    .map(|value| value.to_bytes()),
                reservation_admission: reservation_admission.clone(),
                signer: signer_public,
                signature: Vec::new(),
            };
            share.signature = signer
                .try_sign(&share.signature_body())
                .map_err(|_| EdgeError::Signature)?
                .to_bytes()
                .to_vec();
            share.verify(&manifest, party as u16, 0)?;
            sealed.push(seal_share(&share, &node_keys[party], rng)?);
            let mut capability_key_share = CapabilityKeyShare {
                version: VERSION,
                party: party as u16,
                order_commitment: commitment,
                capability_commitment: settlement_capability_commitment,
                value: settlement_key_evaluations[party].to_bytes(),
                share_salt: settlement_key_share_salts[party],
                key_salt: settlement_key_salt,
                signer: signer_public,
                signature: Vec::new(),
            };
            capability_key_share.signature = signer
                .try_sign(&capability_key_share.signature_body())
                .map_err(|_| EdgeError::Signature)?
                .to_bytes()
                .to_vec();
            capability_key_share.verify(&manifest, party as u16, 0)?;
            sealed_capability_keys.push(seal_capability_key_share(
                &capability_key_share,
                &node_keys[party],
                rng,
            )?);
        }
        Ok(Self {
            manifest,
            sealed_shares: sealed
                .try_into()
                .map_err(|_| EdgeError::Crypto("seven share envelopes were not produced".into()))?,
            sealed_capability_key_shares: sealed_capability_keys.try_into().map_err(|_| {
                EdgeError::Crypto("seven capability-key envelopes were not produced".into())
            })?,
            settlement_capability_key: SettlementCapabilityKey {
                key: settlement_key_bytes,
                salt: settlement_key_salt,
            },
            constant_blindings,
        })
    }

    pub fn manifest(&self) -> &EdgeOrderManifest {
        &self.manifest
    }

    pub fn seal_reservation_authority<R: RngCore + CryptoRng>(
        &self,
        permit: &ReservationPermit,
        admission: &ReservationAdmission,
        reserve_reblinding: Scalar,
        claim_authorization_endpoint: &ClaimAuthorizationEndpoint,
        rng: &mut R,
    ) -> Result<SealedReservationAuthority, EdgeError> {
        if !self.manifest.uses_pretrade_reservation() {
            return Err(EdgeError::ReservationPermit);
        }
        verify_admission_binding(admission, &self.manifest)?;
        admission
            .verify_authority(permit, &reserve_reblinding)
            .map_err(|_| EdgeError::ReservationPermit)?;
        claim_authorization_endpoint.validate()?;
        let mut encoded = serde_json::to_vec(&ReservationAuthorityClear {
            admission: admission.clone(),
            permit: permit.clone(),
            reserve_reblinding: reserve_reblinding.to_bytes(),
            claim_authorization_endpoint: claim_authorization_endpoint.clone(),
        })
        .map_err(|_| EdgeError::Envelope)?;
        let prefix = RESERVATION_AUTHORITY_CLEAR_DOMAIN.len();
        if encoded.len() + prefix + 4 > SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES {
            encoded.fill(0);
            return Err(EdgeError::Envelope);
        }
        let mut clear = vec![0; SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES];
        rng.fill_bytes(&mut clear);
        clear[..prefix].copy_from_slice(RESERVATION_AUTHORITY_CLEAR_DOMAIN);
        clear[prefix..prefix + 4].copy_from_slice(&(encoded.len() as u32).to_be_bytes());
        clear[prefix + 4..prefix + 4 + encoded.len()].copy_from_slice(&encoded);
        encoded.fill(0);
        let mut nonce = [0; 12];
        rng.fill_bytes(&mut nonce);
        let mut envelope = SealedSettlementCapability {
            version: VERSION,
            order_commitment: self.manifest.commitment,
            capability_commitment: self.manifest.settlement_capability_commitment,
            nonce,
            ciphertext: Vec::new(),
        };
        let ciphertext = encrypt(
            &self.settlement_capability_key.key,
            &nonce,
            &clear,
            &settlement_envelope_aad(&envelope),
        );
        clear.fill(0);
        envelope.ciphertext = ciphertext?;
        Ok(SealedReservationAuthority(envelope))
    }

    /// Encrypt the participant's pre-authorized settlement material under the
    /// random key whose shares were delivered to the seven MPC nodes. The VSS
    /// constant blindings prove that reservation and DvP values equal the MPC
    /// inputs. No cluster-wide decryption key is created.
    pub fn seal_settlement_capability<R: RngCore + CryptoRng>(
        &self,
        order: &SecretOrder,
        eligibility_commitment: Digest32,
        eligibility_evidence: &[u8],
        signer: &SigningKey,
        rng: &mut R,
    ) -> Result<SealedSettlementCapability, EdgeError> {
        if eligibility_commitment == [0; 32]
            || eligibility_evidence.is_empty()
            || eligibility_evidence.len() > SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES / 2
            || signer.verifying_key().to_bytes() != self.manifest.signer
            || self.manifest.uses_pretrade_reservation()
            || eligibility_commitment != self.manifest.eligibility_commitment
            || settlement_capability_commitment(order, &self.manifest.signer)
                != self.manifest.settlement_capability_commitment
            || order.market_id() != self.manifest.market_id
            || order.expires_at() != self.manifest.retention_deadline
        {
            return Err(EdgeError::Capability);
        }
        verify_constant_terms(order, &self.constant_blindings, &self.manifest)?;
        let signature_body = settlement_capability_signature_body(
            self.manifest.commitment,
            self.manifest.settlement_capability_commitment,
            eligibility_commitment,
            eligibility_evidence,
            &self.constant_blindings,
        );
        let clear = SettlementCapabilityClear {
            version: VERSION,
            order_wire: order.to_secret_wire(),
            eligibility_commitment,
            eligibility_evidence: eligibility_evidence.to_vec(),
            constant_blindings: self.constant_blindings,
            signer: self.manifest.signer,
            signature: signer
                .try_sign(&signature_body)
                .map_err(|_| EdgeError::Signature)?
                .to_bytes()
                .to_vec(),
        };
        seal_settlement_clear(
            &clear,
            self.manifest.commitment,
            self.manifest.settlement_capability_commitment,
            &self.settlement_capability_key,
            rng,
        )
    }

    /// Move one encrypted order share and one encrypted capability-key share to
    /// each node. Callers cannot clone or serialize the bundle as a whole.
    pub fn into_deliveries(
        self,
    ) -> [(u16, SealedPartyShare, SealedCapabilityKeyShare); MPC_PARTIES] {
        self.sealed_shares
            .into_iter()
            .zip(self.sealed_capability_key_shares)
            .enumerate()
            .map(|(party, (share, capability_key_share))| {
                (party as u16, share, capability_key_share)
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("the bundle always contains seven deliveries")
    }
}
