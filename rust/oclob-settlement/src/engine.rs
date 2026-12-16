use super::*;

pub struct SettlementEngine {
    pub(super) key: Pedersen,
    pub(super) signing_shares: BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    pub(super) public_key: frost::keys::PublicKeyPackage,
    pub(super) collaborative_public_key: Option<frost::keys::PublicKeyPackage>,
    pub(super) collaborative_pq_policy: Option<zkpi::QuorumPolicy>,
    pub(super) participants: BTreeMap<Digest32, ParticipantBalances>,
    pub(super) demo_handles: (Digest32, Digest32),
    pub(super) reservations: ReservationBook,
    pub(super) spent_instructions: BTreeSet<Digest32>,
    pub(super) transition_committee_trust_root: Digest32,
    pub(super) height: u64,
}

impl Clone for SettlementEngine {
    fn clone(&self) -> Self {
        Self {
            key: self.key.clone(),
            signing_shares: self.signing_shares.clone(),
            public_key: self.public_key.clone(),
            collaborative_public_key: self.collaborative_public_key.clone(),
            collaborative_pq_policy: self.collaborative_pq_policy.clone(),
            participants: self.participants.clone(),
            demo_handles: self.demo_handles,
            reservations: self.reservations.clone(),
            spent_instructions: self.spent_instructions.clone(),
            transition_committee_trust_root: self.transition_committee_trust_root,
            height: self.height,
        }
    }
}

impl SettlementEngine {
    pub fn new<R: RngCore + CryptoRng>(rng: &mut R) -> Result<Self, SettlementError> {
        let committee = OrderingCommittee::deterministic_for_demo()
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        Self::new_with_transition_committee(rng, &committee.verifying_keys(), committee.policy())
    }

    pub fn new_with_transition_committee<R: RngCore + CryptoRng>(
        rng: &mut R,
        keys: &BTreeMap<u16, oclob_core::application_crypto::VerifyingKey>,
        policy: CommitteePolicy,
    ) -> Result<Self, SettlementError> {
        let transition_committee_trust_root = committee_trust_root(keys, policy)
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        let key = Pedersen::new(b"qomm:defmi:v1");
        let (signing_shares, public_key) =
            distributed_key_generation(7, 3, rng).map_err(SettlementError::Cryptography)?;
        let first = Identity::from_seed([11; 32]).handle(VENUE_DOMAIN);
        let second = Identity::from_seed([22; 32]).handle(VENUE_DOMAIN);
        let first_securities = ConfidentialBalance::opened(&key, 10_000, Scalar::random(&mut *rng));
        let first_cash = ConfidentialBalance::opened(&key, 100_000_000, Scalar::random(&mut *rng));
        let second_securities =
            ConfidentialBalance::opened(&key, 10_000, Scalar::random(&mut *rng));
        let second_cash = ConfidentialBalance::opened(&key, 100_000_000, Scalar::random(&mut *rng));
        let first_handle = *first.point.compress().as_bytes();
        let second_handle = *second.point.compress().as_bytes();
        let participants = BTreeMap::from([
            (
                first_handle,
                ParticipantBalances {
                    handle: first,
                    securities: first_securities,
                    cash: first_cash,
                },
            ),
            (
                second_handle,
                ParticipantBalances {
                    handle: second,
                    securities: second_securities,
                    cash: second_cash,
                },
            ),
        ]);
        Ok(Self {
            key,
            signing_shares,
            public_key,
            collaborative_public_key: None,
            collaborative_pq_policy: None,
            participants,
            demo_handles: (first_handle, second_handle),
            reservations: ReservationBook::default(),
            spent_instructions: BTreeSet::new(),
            transition_committee_trust_root,
            height: 0,
        })
    }

    /// Pin the public key of the MPC settlement committee before any DeFMI
    /// state exists. A proof-carried key is never accepted as its own trust
    /// root, and the pin cannot be rotated through an order submission.
    pub fn pin_collaborative_settlement_committee(
        &mut self,
        public_key: frost::keys::PublicKeyPackage,
        pq_policy: zkpi::QuorumPolicy,
    ) -> Result<(), SettlementError> {
        if self.height != 0
            || !self.reservations.records.is_empty()
            || !self.spent_instructions.is_empty()
        {
            return Err(SettlementError::Proof(
                "the MPC settlement committee must be pinned at DeFMI genesis".into(),
            ));
        }
        zkpi::validate_settlement_committee(&pq_policy, &public_key)
            .map_err(|error| SettlementError::Proof(error.into()))?;
        if pq_policy.threshold != 3 || pq_policy.members.len() != 7 {
            return Err(SettlementError::Proof(
                "MPC settlement requires a three-of-seven PQ committee".into(),
            ));
        }
        let encoded = public_key.serialize().map_err(|_| {
            SettlementError::Proof("MPC settlement public key is not serializable".into())
        })?;
        if encoded.is_empty() {
            return Err(SettlementError::Proof(
                "MPC settlement public key is empty".into(),
            ));
        }
        if let Some(existing) = &self.collaborative_public_key {
            let existing = existing.serialize().map_err(|_| {
                SettlementError::Proof("pinned MPC settlement key is not serializable".into())
            })?;
            if existing != encoded || self.collaborative_pq_policy.as_ref() != Some(&pq_policy) {
                return Err(SettlementError::Proof(
                    "the MPC settlement committee is already pinned".into(),
                ));
            }
            return Ok(());
        }
        self.collaborative_public_key = Some(public_key);
        self.collaborative_pq_policy = Some(pq_policy);
        Ok(())
    }

    pub fn reserve_order<O: SettlementOrderView + ?Sized>(
        &mut self,
        order: &O,
    ) -> Result<ReservationReceipt, SettlementError> {
        let commitment = self.key.commit_u64(
            order.settlement_reservation_limit(),
            &Scalar::random(&mut OsRng),
        );
        self.reserve_order_with_commitment(order, commitment)
    }

    /// Reserve an order under the exact VSS commitment accepted from the
    /// participant edge. The commitment becomes part of canonical reservation
    /// state and is the pre-state consumed by collaborative DvP proofs.
    pub fn reserve_order_with_commitment<O: SettlementOrderView + ?Sized>(
        &mut self,
        order: &O,
        reserve_commitment: RistrettoPoint,
    ) -> Result<ReservationReceipt, SettlementError> {
        let before_root = self.reservations.root();
        let mut staged = self.reservations.clone();
        let mut receipt = staged.reserve(order, reserve_commitment)?;
        let height = self
            .height
            .checked_add(1)
            .ok_or_else(|| SettlementError::Reservation("DeFMI height exhausted".into()))?;
        receipt.canonical_height = height;
        receipt.canonical_receipt_digest = reservation_receipt_digest(
            b"reserve",
            receipt.order_commitment,
            before_root,
            receipt.state_root,
            height,
        );
        self.reservations = staged;
        self.height = height;
        Ok(receipt)
    }

    /// Binds an anonymous DeKYX legal-entity nullifier to one settlement handle
    /// and exposes only that binding to the canonical reservation state.  A
    /// second handle cannot claim the same entity capacity, and one handle
    /// cannot switch entities after admission.
    pub fn bind_eligible_participant(
        &mut self,
        participant_handle: Digest32,
        entity_nullifier: Digest32,
    ) -> Result<(), SettlementError> {
        let balances = self
            .participants
            .get(&participant_handle)
            .copied()
            .ok_or_else(|| SettlementError::Reservation("participant account is absent".into()))?;
        self.reservations.bind_participant(
            participant_handle,
            entity_nullifier,
            balances.cash.value,
            balances.securities.value,
        )
    }

    pub fn release_order(
        &mut self,
        order_commitment: Digest32,
    ) -> Result<ReservationReleaseReceipt, SettlementError> {
        let before_root = self.reservations.root();
        let mut staged = self.reservations.clone();
        staged.release_order(order_commitment)?;
        let after_root = staged.root();
        let height = self
            .height
            .checked_add(1)
            .ok_or_else(|| SettlementError::Reservation("DeFMI height exhausted".into()))?;
        let canonical_receipt_digest = reservation_receipt_digest(
            b"release",
            order_commitment,
            before_root,
            after_root,
            height,
        );
        self.reservations = staged;
        self.height = height;
        Ok(ReservationReleaseReceipt {
            order_commitment,
            before_root,
            after_root,
            canonical_receipt_digest,
            canonical_height: height,
        })
    }

    pub fn release_orders_atomic(
        &mut self,
        order_commitments: &[Digest32],
    ) -> Result<ReservationBatchReleaseReceipt, SettlementError> {
        if order_commitments.is_empty() {
            return Err(SettlementError::Reservation(
                "reservation release batch cannot be empty".into(),
            ));
        }
        let before_root = self.reservations.root();
        let mut staged = self.reservations.clone();
        for commitment in order_commitments {
            staged.release_order(*commitment)?;
        }
        let after_root = staged.root();
        let height = self
            .height
            .checked_add(1)
            .ok_or_else(|| SettlementError::Reservation("DeFMI height exhausted".into()))?;
        let batch_id: Digest32 = Sha256::new()
            .chain_update(b"OCLOB:RESERVATION-RELEASE-BATCH:v1")
            .chain_update((order_commitments.len() as u64).to_be_bytes())
            .chain_update(
                order_commitments
                    .iter()
                    .flatten()
                    .copied()
                    .collect::<Vec<_>>(),
            )
            .finalize()
            .into();
        let canonical_receipt_digest =
            reservation_receipt_digest(b"release-batch", batch_id, before_root, after_root, height);
        self.reservations = staged;
        self.height = height;
        Ok(ReservationBatchReleaseReceipt {
            order_commitments: order_commitments.to_vec(),
            before_root,
            after_root,
            canonical_receipt_digest,
            canonical_height: height,
        })
    }

    pub fn demo_participant_handles(&self) -> (Digest32, Digest32) {
        self.demo_handles
    }

    pub fn state_snapshot(&self) -> SettlementStateSnapshot {
        let (securities, cash) = self.ledgers();
        SettlementStateSnapshot {
            securities_root: securities.snapshot(),
            cash_root: cash.snapshot(),
            reservation_root: self.reservations.root(),
            height: self.height,
        }
    }

    pub fn participant_portfolio(
        &self,
        participant_handle: Digest32,
    ) -> Result<ParticipantPortfolio, SettlementError> {
        let balances = self
            .participants
            .get(&participant_handle)
            .copied()
            .ok_or_else(|| SettlementError::Reservation("participant account is absent".into()))?;
        let reserved_securities = self
            .reservations
            .reserved_for(participant_handle, ReservationKind::Securities)?;
        let reserved_cash = self
            .reservations
            .reserved_for(participant_handle, ReservationKind::Cash)?;
        Ok(ParticipantPortfolio {
            securities: balances.securities.value,
            cash: balances.cash.value,
            reserved_securities,
            reserved_cash,
            available_securities: balances
                .securities
                .value
                .saturating_sub(reserved_securities),
            available_cash: balances.cash.value.saturating_sub(reserved_cash),
        })
    }

    /// Public commitment-only account bootstrap for canonical DeFMI. No
    /// balance opening, participant identity, price, quantity or blinding is
    /// returned.
    pub fn canonical_account_openings(
        &self,
        market_id: &str,
    ) -> Result<Vec<CanonicalAccountOpening>, SettlementError> {
        if market_id.is_empty() || market_id.len() > 64 {
            return Err(SettlementError::Reservation(
                "canonical market identifier is invalid".into(),
            ));
        }
        let (securities, cash) = self.ledgers();
        let securities_asset = canonical_securities_asset_id(market_id);
        let cash_asset = canonical_cash_asset_id();
        let mut accounts = Vec::with_capacity(self.participants.len() * 2 + 1);
        for balances in self.participants.values() {
            for (rail, asset_id, ledger) in [
                (SECURITIES_RAIL, securities_asset, &securities),
                (CASH_RAIL, cash_asset, &cash),
            ] {
                let raw_handle = account_of(&balances.handle.point, rail);
                let handle: Digest32 = raw_handle.try_into().map_err(|_| {
                    SettlementError::Finality("canonical account handle is not 32 bytes".into())
                })?;
                let commitment = ledger
                    .balance(&handle)
                    .ok_or(SettlementError::CanonicalDivergence)?
                    .compress()
                    .to_bytes();
                accounts.push(CanonicalAccountOpening {
                    handle,
                    asset_id,
                    commitment,
                });
            }
        }
        accounts.push(CanonicalAccountOpening {
            handle: canonical_reservation_state_handle(market_id),
            asset_id: canonical_reservation_state_asset_id(market_id),
            commitment: self.reservations.root(),
        });
        accounts.sort_by_key(|account| account.handle);
        if accounts
            .windows(2)
            .any(|pair| pair[0].handle == pair[1].handle)
        {
            return Err(SettlementError::CanonicalDivergence);
        }
        Ok(accounts)
    }

    pub(super) fn ledgers(&self) -> (Ledger, Ledger) {
        ledgers_from_participants(&self.key, &self.participants)
    }

    /// Turn a staged no-fill order reservation into an exact canonical DeFMI
    /// compare-and-swap. The threshold zkPI authorizes the hidden maximum,
    /// while the only L1-visible state change is the reservation-ledger root.
    /// Neither the live engine nor the public book is mutated here.
    pub fn prepare_canonical_reservation<O: SettlementOrderView + ?Sized>(
        &self,
        candidate: SettlementEngine,
        mut receipt: ReservationReceipt,
        order: &O,
        certificate: &OrderCertificate,
        transition: &dyn TransitionAuthorization,
        now: u64,
    ) -> Result<PreparedCanonicalTransition, SettlementError> {
        transition
            .verify_admission_binding(certificate, self.transition_committee_trust_root)
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        candidate.reservations.validate_active_order(order)?;
        let base_snapshot = self.state_snapshot();
        let candidate_snapshot = candidate.state_snapshot();
        if candidate_snapshot.height != base_snapshot.height.saturating_add(1)
            || receipt.order_commitment != order.settlement_commitment().0
            || receipt.reservation_id != order.settlement_reservation_id()
            || receipt.reserved != order.settlement_reservation_limit()
            || receipt.state_root != candidate_snapshot.reservation_root
            || candidate_snapshot.securities_root != base_snapshot.securities_root
            || candidate_snapshot.cash_root != base_snapshot.cash_root
        {
            return Err(SettlementError::CanonicalDivergence);
        }
        let account_openings = self.canonical_account_openings(order.settlement_market_id())?;
        let after_accounts = candidate.canonical_account_openings(order.settlement_market_id())?;
        let account_deltas = canonical_account_deltas(&account_openings, &after_accounts)?;
        if account_deltas.len() != 1
            || account_deltas[0].handle
                != canonical_reservation_state_handle(order.settlement_market_id())
            || account_deltas[0].asset_id
                != canonical_reservation_state_asset_id(order.settlement_market_id())
            || account_deltas[0].before_commitment != base_snapshot.reservation_root
            || account_deltas[0].after_commitment != candidate_snapshot.reservation_root
        {
            return Err(SettlementError::CanonicalDivergence);
        }
        let transition_digest = transition.digest();
        let (payment_instruction_digest, instruction_nullifier, range_proof_digest) =
            self.build_reservation_zkpi(order, transition_digest, now)?;
        let proof_digest = digest(
            b"OCLOB:DEFMI:RESERVATION-PROOF:v1",
            &[
                transition_digest.as_slice(),
                transition.statement().eligibility_proof_digest.as_slice(),
                range_proof_digest.as_slice(),
            ]
            .concat(),
        );
        let application_binding = oclob_manifest_v1()
            .digest()
            .map_err(|error| SettlementError::Finality(error.to_string()))?;
        let deadline = order.settlement_expires_at();
        let binding_digest = canonical_binding_digest(
            application_binding,
            receipt.order_commitment,
            transition_digest,
            payment_instruction_digest,
            proof_digest,
            base_snapshot.reservation_root,
            candidate_snapshot.reservation_root,
            &account_deltas,
        );
        receipt.zkpi_digest = Some(payment_instruction_digest);
        receipt.instruction_nullifier = Some(instruction_nullifier);
        receipt.proof_digest = Some(proof_digest);
        Ok(PreparedCanonicalTransition::Reservation(
            PreparedCanonicalReservation {
                optimistic: transition.optimistic_reference().cloned(),
                candidate,
                base_snapshot,
                receipt,
                market_id: order.settlement_market_id().to_owned(),
                transition_digest,
                payment_instruction_digest,
                proof_digest,
                instruction_nullifier,
                application_binding,
                binding_digest,
                account_openings,
                account_deltas,
                deadline,
            },
        ))
    }

    pub(super) fn build_reservation_zkpi<O: SettlementOrderView + ?Sized>(
        &self,
        order: &O,
        transition_digest: Digest32,
        now: u64,
    ) -> Result<(Digest32, Digest32, Digest32), SettlementError> {
        if order.settlement_expires_at() < now
            || order.settlement_expires_at() > now.saturating_add(3_600)
        {
            return Err(SettlementError::Reservation(
                "canonical reservation expiry is outside the one-hour zkPI horizon".into(),
            ));
        }
        let participant = self
            .participants
            .get(&order.settlement_participant_handle())
            .ok_or_else(|| SettlementError::Reservation("participant account is absent".into()))?;
        let mut rng = OsRng;
        let amount_blinding = Scalar::random(&mut rng);
        let price_blinding = Scalar::random(&mut rng);
        let amount = deal_bits(
            &self.key,
            order.settlement_reservation_limit(),
            &amount_blinding,
            RANGE_BITS,
            &PROOF_PARTIES,
            PROOF_THRESHOLD,
            &mut rng,
        )
        .map_err(SettlementError::Proof)?;
        let price = deal_bits(
            &self.key,
            1,
            &price_blinding,
            RANGE_BITS,
            &PROOF_PARTIES,
            PROOF_THRESHOLD,
            &mut rng,
        )
        .map_err(SettlementError::Proof)?;
        let amount_range = prove_range(&self.key, &amount, AMOUNT_RANGE_CONTEXT, &mut rng)?;
        let price_range = prove_range(&self.key, &price, PRICE_RANGE_CONTEXT, &mut rng)?;
        let asset_index = match order.settlement_side() {
            Side::Buy => 0,
            Side::Sell => ASSET_INDEX,
        };
        let asset_commitment = self
            .key
            .commit(&Scalar::from(asset_index as u64), &Scalar::random(&mut rng));
        let escrow_scalar = Scalar::from_bytes_mod_order(digest(
            b"OCLOB:DEFMI:RESERVATION-HANDLE:v1",
            &order.settlement_reservation_id(),
        ));
        let escrow_handle = self.key.g * escrow_scalar;
        let nonce = digest(
            b"OCLOB:ZKPI:RESERVATION-NONCE:v1",
            &[
                order.settlement_commitment().0.as_slice(),
                transition_digest.as_slice(),
            ]
            .concat(),
        );
        let bounds = Bounds {
            amount_bits: RANGE_BITS,
            price_bits: RANGE_BITS,
            max_horizon: 3_600,
        };
        let partial = PartialInstruction::from_threshold_ranges(
            &self.key,
            &bounds,
            amount.commitment,
            price.commitment,
            asset_commitment,
            amount_range,
            price_range,
            participant.handle.point,
            escrow_handle,
            order.settlement_expires_at(),
            nonce,
            transition_digest,
        )
        .map_err(SettlementError::Cryptography)?;
        let signature = sign_threshold(
            &self.signing_shares,
            &self.public_key,
            &partial.digest(),
            &mut rng,
        )?;
        let instruction = partial.sealed(signature);
        Venue::new(self.key.clone(), &bounds, self.public_key.clone())
            .require_threshold_ranges()
            .verify(&instruction, now)
            .map_err(SettlementError::Cryptography)?;
        let wire = zkpi::wire::encode(&instruction);
        let payment_instruction_digest = Sha256::digest(&wire).into();
        let range_proof_digest = digest(b"OCLOB:ZKPI:RESERVATION-RANGES:v1", &wire);
        Ok((
            payment_instruction_digest,
            instruction.nullifier(),
            range_proof_digest,
        ))
    }

    /// Verify a complete MPC-produced zkPI/DvP batch against an isolated clone
    /// and return a one-use candidate for Avalanche submission. No scalar
    /// witness is reconstructed or locally reproved on this path.
    #[allow(clippy::too_many_arguments)]
    pub fn prepare_canonical_batch_collaborative<O: SettlementOrderView + ?Sized>(
        &self,
        fills: &[PublicFill],
        proofs: &[collaborative::CollaborativeFillProof],
        round_id: Digest32,
        transition: &dyn TransitionAuthorization,
        arriving: &O,
        arriving_remaining: u64,
        now: u64,
    ) -> Result<PreparedCanonicalBatch, SettlementError> {
        let base_snapshot = self.state_snapshot();
        let account_openings = self.canonical_account_openings(arriving.settlement_market_id())?;
        let mut candidate = self.clone();
        let receipt = candidate.settle_batch_collaborative(
            fills,
            proofs,
            round_id,
            transition,
            arriving.settlement_commitment(),
            arriving_remaining,
            now,
        )?;
        let after_accounts =
            candidate.canonical_account_openings(arriving.settlement_market_id())?;
        let account_deltas = canonical_account_deltas(&account_openings, &after_accounts)?;
        if account_deltas.is_empty() {
            return Err(SettlementError::CanonicalDivergence);
        }
        let transition_digest = transition.digest();
        let application_binding = oclob_manifest_v1()
            .digest()
            .map_err(|error| SettlementError::Finality(error.to_string()))?;
        let payment_instruction_digest =
            digest_member_field(b"OCLOB:ZKPI-BATCH:v1", &receipt.members, |member| {
                member.zkpi_digest
            });
        let proof_digest =
            digest_member_field(b"OCLOB:DVP-PROOF-BATCH:v1", &receipt.members, |member| {
                member.package_digest
            });
        let deadline = now
            .checked_add(600)
            .ok_or_else(|| SettlementError::Finality("settlement deadline overflowed".into()))?;
        let binding_digest = canonical_binding_digest(
            application_binding,
            receipt.batch_digest,
            transition_digest,
            payment_instruction_digest,
            proof_digest,
            receipt.reservation_before_root,
            receipt.reservation_after_root,
            &account_deltas,
        );
        Ok(PreparedCanonicalBatch {
            optimistic: transition.optimistic_reference().cloned(),
            candidate,
            base_snapshot,
            receipt,
            market_id: arriving.settlement_market_id().to_owned(),
            transition_digest,
            payment_instruction_digest,
            proof_digest,
            application_binding,
            binding_digest,
            account_openings,
            account_deltas,
            deadline,
        })
    }

    /// Verify a complete zkPI/DvP batch against an isolated clone and return a
    /// one-use candidate for Avalanche submission. The live engine remains
    /// unchanged if proof construction, RPC submission or consensus fails.
    pub fn prepare_canonical_batch<O: SettlementOrderView + ?Sized>(
        &self,
        fills: &[PublicFill],
        transition: &dyn TransitionAuthorization,
        arriving: &O,
        arriving_remaining: u64,
        now: u64,
    ) -> Result<PreparedCanonicalBatch, SettlementError> {
        let base_snapshot = self.state_snapshot();
        let account_openings = self.canonical_account_openings(arriving.settlement_market_id())?;
        let mut candidate = self.clone();
        let receipt =
            candidate.settle_batch(fills, transition, arriving, arriving_remaining, now)?;
        let after_accounts =
            candidate.canonical_account_openings(arriving.settlement_market_id())?;
        let account_deltas = canonical_account_deltas(&account_openings, &after_accounts)?;
        if account_deltas.is_empty() {
            return Err(SettlementError::CanonicalDivergence);
        }
        let transition_digest = transition.digest();
        let application_binding = oclob_manifest_v1()
            .digest()
            .map_err(|error| SettlementError::Finality(error.to_string()))?;
        let payment_instruction_digest =
            digest_member_field(b"OCLOB:ZKPI-BATCH:v1", &receipt.members, |member| {
                member.zkpi_digest
            });
        let proof_digest =
            digest_member_field(b"OCLOB:DVP-PROOF-BATCH:v1", &receipt.members, |member| {
                member.package_digest
            });
        let deadline = now
            .checked_add(600)
            .ok_or_else(|| SettlementError::Finality("settlement deadline overflowed".into()))?;
        let binding_digest = canonical_binding_digest(
            application_binding,
            receipt.batch_digest,
            transition_digest,
            payment_instruction_digest,
            proof_digest,
            receipt.reservation_before_root,
            receipt.reservation_after_root,
            &account_deltas,
        );
        Ok(PreparedCanonicalBatch {
            optimistic: transition.optimistic_reference().cloned(),
            candidate,
            base_snapshot,
            receipt,
            market_id: arriving.settlement_market_id().to_owned(),
            transition_digest,
            payment_instruction_digest,
            proof_digest,
            application_binding,
            binding_digest,
            account_openings,
            account_deltas,
            deadline,
        })
    }
}
