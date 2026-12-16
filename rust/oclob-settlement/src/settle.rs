use super::*;

impl SettlementEngine {
    /// Prepare one filled order as a single canonical transition beginning at
    /// the currently finalized DeFMI state. The caller supplies the isolated
    /// candidate produced while validating the order; its new reservation is
    /// verified here, then consumed together with all DvP fills. Consequently
    /// neither a taker reserve nor a book mutation exists unless the complete
    /// transition reaches Avalanche finality.
    pub fn prepare_canonical_admission_batch<O: SettlementOrderView + ?Sized>(
        &self,
        admission: CanonicalAdmissionBatch<'_, O>,
    ) -> Result<PreparedCanonicalTransition, SettlementError> {
        let CanonicalAdmissionBatch {
            reserved_candidate,
            reservation_receipt,
            fills,
            transition,
            certificate,
            arriving,
            arriving_remaining,
            now,
        } = admission;
        transition
            .verify_execution_binding(
                certificate,
                arriving.settlement_commitment(),
                fills,
                self.transition_committee_trust_root,
            )
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        reserved_candidate
            .reservations
            .validate_active_order(arriving)?;

        let base_snapshot = self.state_snapshot();
        let reserved_snapshot = reserved_candidate.state_snapshot();
        if reserved_snapshot.height != base_snapshot.height.saturating_add(1)
            || reserved_snapshot.securities_root != base_snapshot.securities_root
            || reserved_snapshot.cash_root != base_snapshot.cash_root
            || reservation_receipt.order_commitment != arriving.settlement_commitment().0
            || reservation_receipt.reservation_id != arriving.settlement_reservation_id()
            || reservation_receipt.reserved != arriving.settlement_reservation_limit()
            || reservation_receipt.state_root != reserved_snapshot.reservation_root
            || reserved_candidate.spent_instructions != self.spent_instructions
        {
            return Err(SettlementError::CanonicalDivergence);
        }

        let account_openings = self.canonical_account_openings(arriving.settlement_market_id())?;
        let reserved_accounts =
            reserved_candidate.canonical_account_openings(arriving.settlement_market_id())?;
        let reservation_delta = canonical_account_deltas(&account_openings, &reserved_accounts)?;
        if reservation_delta.len() != 1
            || reservation_delta[0].handle
                != canonical_reservation_state_handle(arriving.settlement_market_id())
            || reservation_delta[0].asset_id
                != canonical_reservation_state_asset_id(arriving.settlement_market_id())
        {
            return Err(SettlementError::CanonicalDivergence);
        }

        let transition_digest = transition.digest();
        let (reservation_zkpi_digest, reservation_nullifier, reservation_range_digest) =
            self.build_reservation_zkpi(arriving, transition_digest, now)?;
        let reservation_proof_digest = digest(
            b"OCLOB:DEFMI:ADMISSION-RESERVATION-PROOF:v1",
            &[
                transition_digest.as_slice(),
                certificate.digest().as_slice(),
                transition.statement().eligibility_proof_digest.as_slice(),
                reservation_range_digest.as_slice(),
            ]
            .concat(),
        );

        let mut prepared = reserved_candidate.prepare_canonical_batch(
            fills,
            transition,
            arriving,
            arriving_remaining,
            now,
        )?;
        let after_accounts = prepared
            .candidate
            .canonical_account_openings(arriving.settlement_market_id())?;
        let account_deltas = canonical_account_deltas(&account_openings, &after_accounts)?;
        if !account_deltas.iter().any(|delta| {
            delta.handle == canonical_reservation_state_handle(arriving.settlement_market_id())
                && delta.asset_id
                    == canonical_reservation_state_asset_id(arriving.settlement_market_id())
                && delta.before_commitment == base_snapshot.reservation_root
                && delta.after_commitment == prepared.receipt.reservation_after_root
        }) {
            return Err(SettlementError::CanonicalDivergence);
        }

        let dvp_payment_digest = prepared.payment_instruction_digest;
        let dvp_proof_digest = prepared.proof_digest;
        prepared.base_snapshot = base_snapshot;
        prepared.account_openings = account_openings;
        prepared.account_deltas = account_deltas;
        prepared.receipt.reservation_before_root = base_snapshot.reservation_root;
        prepared.receipt.arriving_reservation_zkpi_digest = Some(reservation_zkpi_digest);
        prepared.receipt.arriving_reservation_instruction_nullifier = Some(reservation_nullifier);
        prepared.receipt.arriving_reservation_proof_digest = Some(reservation_proof_digest);
        prepared.payment_instruction_digest = digest(
            b"OCLOB:ZKPI-ADMISSION-AND-DVP:v1",
            &[
                reservation_zkpi_digest.as_slice(),
                dvp_payment_digest.as_slice(),
            ]
            .concat(),
        );
        prepared.proof_digest = digest(
            b"OCLOB:ADMISSION-AND-DVP-PROOF:v1",
            &[
                reservation_proof_digest.as_slice(),
                dvp_proof_digest.as_slice(),
            ]
            .concat(),
        );
        prepared.deadline = prepared.deadline.min(arriving.settlement_expires_at());
        prepared.binding_digest = canonical_binding_digest(
            prepared.application_binding,
            prepared.receipt.batch_digest,
            prepared.transition_digest,
            prepared.payment_instruction_digest,
            prepared.proof_digest,
            prepared.receipt.reservation_before_root,
            prepared.receipt.reservation_after_root,
            &prepared.account_deltas,
        );
        Ok(PreparedCanonicalTransition::Settlement(prepared))
    }

    /// Production filled-admission path. The pre-trade reservation remains
    /// atomic with matching, while the DvP portion is accepted only from the
    /// pinned MPC settlement committee's verifier-complete proofs.
    pub fn prepare_canonical_admission_batch_collaborative<O: SettlementOrderView + ?Sized>(
        &self,
        admission: CollaborativeCanonicalAdmissionBatch<'_, O>,
    ) -> Result<PreparedCanonicalTransition, SettlementError> {
        let CollaborativeCanonicalAdmissionBatch {
            reserved_candidate,
            reservation_receipt,
            fills,
            proofs,
            round_id,
            transition,
            certificate,
            arriving,
            arriving_remaining,
            now,
        } = admission;
        transition
            .verify_execution_binding(
                certificate,
                arriving.settlement_commitment(),
                fills,
                self.transition_committee_trust_root,
            )
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        reserved_candidate
            .reservations
            .validate_active_order(arriving)?;

        let base_snapshot = self.state_snapshot();
        let reserved_snapshot = reserved_candidate.state_snapshot();
        if reserved_snapshot.height != base_snapshot.height.saturating_add(1)
            || reserved_snapshot.securities_root != base_snapshot.securities_root
            || reserved_snapshot.cash_root != base_snapshot.cash_root
            || reservation_receipt.order_commitment != arriving.settlement_commitment().0
            || reservation_receipt.reservation_id != arriving.settlement_reservation_id()
            || reservation_receipt.reserved != arriving.settlement_reservation_limit()
            || reservation_receipt.state_root != reserved_snapshot.reservation_root
            || reserved_candidate.spent_instructions != self.spent_instructions
        {
            return Err(SettlementError::CanonicalDivergence);
        }

        let account_openings = self.canonical_account_openings(arriving.settlement_market_id())?;
        let reserved_accounts =
            reserved_candidate.canonical_account_openings(arriving.settlement_market_id())?;
        let reservation_delta = canonical_account_deltas(&account_openings, &reserved_accounts)?;
        if reservation_delta.len() != 1
            || reservation_delta[0].handle
                != canonical_reservation_state_handle(arriving.settlement_market_id())
            || reservation_delta[0].asset_id
                != canonical_reservation_state_asset_id(arriving.settlement_market_id())
        {
            return Err(SettlementError::CanonicalDivergence);
        }

        let transition_digest = transition.digest();
        let (reservation_zkpi_digest, reservation_nullifier, reservation_range_digest) =
            self.build_reservation_zkpi(arriving, transition_digest, now)?;
        let reservation_proof_digest = digest(
            b"OCLOB:DEFMI:ADMISSION-RESERVATION-PROOF:v1",
            &[
                transition_digest.as_slice(),
                certificate.digest().as_slice(),
                transition.statement().eligibility_proof_digest.as_slice(),
                reservation_range_digest.as_slice(),
            ]
            .concat(),
        );

        let mut prepared = reserved_candidate.prepare_canonical_batch_collaborative(
            fills,
            proofs,
            round_id,
            transition,
            arriving,
            arriving_remaining,
            now,
        )?;
        let after_accounts = prepared
            .candidate
            .canonical_account_openings(arriving.settlement_market_id())?;
        let account_deltas = canonical_account_deltas(&account_openings, &after_accounts)?;
        if !account_deltas.iter().any(|delta| {
            delta.handle == canonical_reservation_state_handle(arriving.settlement_market_id())
                && delta.asset_id
                    == canonical_reservation_state_asset_id(arriving.settlement_market_id())
                && delta.before_commitment == base_snapshot.reservation_root
                && delta.after_commitment == prepared.receipt.reservation_after_root
        }) {
            return Err(SettlementError::CanonicalDivergence);
        }

        let dvp_payment_digest = prepared.payment_instruction_digest;
        let dvp_proof_digest = prepared.proof_digest;
        prepared.base_snapshot = base_snapshot;
        prepared.account_openings = account_openings;
        prepared.account_deltas = account_deltas;
        prepared.receipt.reservation_before_root = base_snapshot.reservation_root;
        prepared.receipt.arriving_reservation_zkpi_digest = Some(reservation_zkpi_digest);
        prepared.receipt.arriving_reservation_instruction_nullifier = Some(reservation_nullifier);
        prepared.receipt.arriving_reservation_proof_digest = Some(reservation_proof_digest);
        prepared.payment_instruction_digest = digest(
            b"OCLOB:ZKPI-ADMISSION-AND-DVP:v2",
            &[
                reservation_zkpi_digest.as_slice(),
                dvp_payment_digest.as_slice(),
            ]
            .concat(),
        );
        prepared.proof_digest = digest(
            b"OCLOB:ADMISSION-AND-COLLABORATIVE-DVP-PROOF:v1",
            &[
                reservation_proof_digest.as_slice(),
                dvp_proof_digest.as_slice(),
            ]
            .concat(),
        );
        prepared.deadline = prepared.deadline.min(arriving.settlement_expires_at());
        prepared.binding_digest = canonical_binding_digest(
            prepared.application_binding,
            prepared.receipt.batch_digest,
            prepared.transition_digest,
            prepared.payment_instruction_digest,
            prepared.proof_digest,
            prepared.receipt.reservation_before_root,
            prepared.receipt.reservation_after_root,
            &prepared.account_deltas,
        );
        Ok(PreparedCanonicalTransition::Settlement(prepared))
    }

    /// Settle an MPC-produced batch without reconstructing any amount, price,
    /// reserve, balance, or blinding witness at the coordinator. The signed
    /// public fill list remains the post-trade market record; the authoritative
    /// account transition is derived only from verifier-complete commitments
    /// and proofs emitted by the seven proof parties.
    #[allow(clippy::too_many_arguments)]
    pub fn settle_batch_collaborative(
        &mut self,
        fills: &[PublicFill],
        proofs: &[collaborative::CollaborativeFillProof],
        round_id: Digest32,
        transition: &dyn TransitionAuthorization,
        arriving: OrderCommitment,
        arriving_remaining: u64,
        now: u64,
    ) -> Result<OclobSettlementReceipt, SettlementError> {
        if fills.is_empty()
            || fills.len() != proofs.len()
            || fills.len() > oclob_core::MAX_MATCH_SLOTS
            || round_id == [0; 32]
            || fills
                .iter()
                .any(|fill| fill.quantity == 0 || fill.price == 0)
            || fills.iter().any(|fill| fill.taker_order != arriving)
        {
            return Err(SettlementError::InvalidFill);
        }
        let arriving_id = self
            .reservations
            .record_id_for(arriving.0)
            .ok_or_else(|| SettlementError::Reservation("taker reservation is absent".into()))?;
        let arriving_record = self
            .reservations
            .records
            .get(&arriving_id)
            .cloned()
            .ok_or_else(|| SettlementError::Reservation("taker reservation is absent".into()))?;
        if arriving_record.status != ReservationStatus::Active || arriving_record.expires_at < now {
            return Err(SettlementError::Reservation(
                "an inactive or expired arriving reservation cannot settle".into(),
            ));
        }
        let filled_quantity = fills.iter().try_fold(0_u64, |total, fill| {
            total
                .checked_add(fill.quantity)
                .ok_or_else(|| SettlementError::Reservation("fill quantity overflowed".into()))
        })?;
        if filled_quantity
            .checked_add(arriving_remaining)
            .is_none_or(|total| total != arriving_record.original_quantity)
        {
            return Err(SettlementError::Reservation(
                "fills and arriving remainder do not conserve order quantity".into(),
            ));
        }
        let mut maker_orders = BTreeSet::new();
        if fills
            .iter()
            .any(|fill| !maker_orders.insert(fill.maker_order))
        {
            return Err(SettlementError::Reservation(
                "one resting order cannot appear twice in an atomic match batch".into(),
            ));
        }
        transition
            .verify_settlement_binding(
                &arriving_record.market_id,
                arriving,
                fills,
                self.transition_committee_trust_root,
            )
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        let market_proof_digest = transition.statement().mpc_output_digest;
        if market_proof_digest == [0; 32] {
            return Err(SettlementError::Proof(
                "transition omitted the MPC public-output digest".into(),
            ));
        }
        let pq_committee = self.collaborative_pq_policy.as_ref().ok_or_else(|| {
            SettlementError::Proof("MPC PQ settlement committee is not pinned in DeFMI".into())
        })?;
        let frost_public = self.collaborative_public_key.as_ref().ok_or_else(|| {
            SettlementError::Proof("MPC settlement committee is not pinned in DeFMI".into())
        })?;
        let reservation_before_root = self.reservations.root();
        let mut staged_reservations = self.reservations.clone();
        let mut staged_participants = self.participants.clone();
        let mut staged_spent = self.spent_instructions.clone();
        let mut members = Vec::with_capacity(fills.len());
        let (initial_securities, initial_cash) = self.ledgers();
        let securities_before = initial_securities.snapshot();
        let cash_before = initial_cash.snapshot();
        let transition_digest = transition.digest();

        for (index, (fill, proof)) in fills.iter().zip(proofs).enumerate() {
            let consumed =
                staged_reservations.consume_fill(fill, &arriving_record.market_id, now)?;
            if consumed.seller_handle == consumed.buyer_handle {
                return Err(SettlementError::Reservation(
                    "self-trading orders cannot produce a DvP between one account".into(),
                ));
            }
            let seller = staged_participants
                .get(&consumed.seller_handle)
                .copied()
                .ok_or_else(|| SettlementError::Reservation("seller account is absent".into()))?;
            let buyer = staged_participants
                .get(&consumed.buyer_handle)
                .copied()
                .ok_or_else(|| SettlementError::Reservation("buyer account is absent".into()))?;
            let (maker_handle, taker_handle, expected_direction) = match consumed.maker_kind {
                ReservationKind::Securities => (
                    seller.handle.point,
                    buyer.handle.point,
                    zkpi_proofs::price_limit::PriceLimitDirection::MaximumBuyPrice,
                ),
                ReservationKind::Cash => (
                    buyer.handle.point,
                    seller.handle.point,
                    zkpi_proofs::price_limit::PriceLimitDirection::MinimumSellPrice,
                ),
            };
            if proof.limit_direction != expected_direction {
                return Err(SettlementError::Proof(
                    "MPC limit proof has the opposite Taker direction".into(),
                ));
            }
            let expected_job_id =
                collaborative::collaborative_job_id(round_id, index, market_proof_digest)
                    .map_err(SettlementError::Proof)?;
            let package = proof
                .verify_for_settlement(
                    &self.key,
                    collaborative::CollaborativeSettlementContext {
                        expected_job_id,
                        market_proof_digest,
                        maker_handle,
                        taker_handle,
                        maker_reserve: consumed.maker_reserve_commitment,
                        taker_reserve: consumed.taker_reserve_commitment,
                        asset_id: canonical_securities_asset_id(&arriving_record.market_id),
                        frost_public,
                        pq_committee,
                        now,
                    },
                )
                .map_err(SettlementError::Proof)?;
            staged_reservations.apply_collaborative_remainders(
                consumed,
                package.securities_remainder,
                package.cash_remainder,
                proof.maker_pool_remainder,
            )?;

            let package_digest = package.digest();
            let instruction_nullifier = package.instruction.nullifier();
            if !staged_spent.insert(instruction_nullifier) {
                return Err(SettlementError::ReplayAccepted);
            }
            let cash_value = fill
                .price
                .checked_mul(fill.quantity)
                .ok_or_else(|| SettlementError::Reservation("cash fill overflowed".into()))?;
            let seller_securities = checked_debit(seller.securities.value, fill.quantity)?;
            let buyer_cash = checked_debit(buyer.cash.value, cash_value)?;
            let mut seller_after = seller;
            seller_after.securities = ConfidentialBalance::commitment_only(
                seller_securities,
                seller.securities.commitment - package.instruction.amount_commitment,
            );
            seller_after.cash = ConfidentialBalance::commitment_only(
                checked_credit(seller.cash.value, cash_value)?,
                seller.cash.commitment + package.cash_commitment,
            );
            let mut buyer_after = buyer;
            buyer_after.cash = ConfidentialBalance::commitment_only(
                buyer_cash,
                buyer.cash.commitment - package.cash_commitment,
            );
            buyer_after.securities = ConfidentialBalance::commitment_only(
                checked_credit(buyer.securities.value, fill.quantity)?,
                buyer.securities.commitment + package.instruction.amount_commitment,
            );
            staged_participants.insert(consumed.seller_handle, seller_after);
            staged_participants.insert(consumed.buyer_handle, buyer_after);
            let (staged_securities, staged_cash) =
                ledgers_from_participants(&self.key, &staged_participants);
            if !staged_securities.conserved() || !staged_cash.conserved() {
                return Err(SettlementError::Insolvent);
            }
            let zkpi_digest: Digest32 =
                Sha256::digest(zkpi::wire::encode(&package.instruction)).into();
            members.push(OclobSettlementMemberReceipt {
                instruction_nullifier,
                zkpi_digest,
                package_digest,
                maker_order: fill.maker_order.0,
                taker_order: fill.taker_order.0,
                maker_reservation_remaining: consumed.maker_remaining,
                taker_reservation_remaining: consumed.taker_remaining,
            });
        }

        let taker_reservation_remaining =
            staged_reservations.reconcile_arriving_collaborative(arriving.0, arriving_remaining)?;
        if let Some(last) = members.last_mut() {
            last.taker_reservation_remaining = taker_reservation_remaining;
        }
        for (participant, balances) in &staged_participants {
            staged_reservations.refresh_capacity(
                *participant,
                balances.cash.value,
                balances.securities.value,
            )?;
        }
        let reservation_after_root = staged_reservations.root();
        let (final_securities, final_cash) =
            ledgers_from_participants(&self.key, &staged_participants);
        let securities_after = final_securities.snapshot();
        let cash_after = final_cash.snapshot();
        if !final_securities.conserved() || !final_cash.conserved() {
            return Err(SettlementError::Insolvent);
        }
        let replay_rejected = staged_spent.len() == self.spent_instructions.len() + fills.len();
        if !replay_rejected {
            return Err(SettlementError::ReplayAccepted);
        }
        let batch_digest = settlement_batch_digest(transition_digest, &members);
        let before_root = combined_root(securities_before, cash_before, reservation_before_root);
        let after_root = combined_root(securities_after, cash_after, reservation_after_root);
        self.height = self
            .height
            .checked_add(1)
            .ok_or_else(|| SettlementError::Reservation("DeFMI height exhausted".into()))?;
        let block_id = hex::encode(
            Sha256::new()
                .chain_update(b"OCLOB:DEFMI-BLOCK:v1")
                .chain_update(batch_digest)
                .chain_update(after_root)
                .finalize(),
        );
        let canonical = CanonicalTransition {
            transaction_id: hex::encode(batch_digest),
            block_id,
            height: self.height,
            statement: transition_digest,
            before_state_root: before_root,
            after_state_root: after_root,
        };
        let readbacks = [
            CanonicalReadback::new(
                ReadbackKind::Account,
                resource_id(b"OCLOB:SECURITIES-RAIL"),
                after_root,
            )
            .map_err(|error| SettlementError::Finality(error.to_string()))?,
            CanonicalReadback::new(
                ReadbackKind::Account,
                resource_id(b"OCLOB:CASH-RAIL"),
                after_root,
            )
            .map_err(|error| SettlementError::Finality(error.to_string()))?,
        ];
        let application_binding = oclob_manifest_v1()
            .digest()
            .map_err(|error| SettlementError::Finality(error.to_string()))?;
        let finality = accept_canonical_transition(
            application_binding,
            &canonical,
            transition_digest,
            before_root,
            &readbacks,
        )
        .map_err(|error| SettlementError::Finality(error.to_string()))?;
        self.reservations = staged_reservations;
        self.participants = staged_participants;
        self.spent_instructions = staged_spent;
        Ok(OclobSettlementReceipt {
            batch_digest,
            members,
            amount_range_is_threshold: true,
            price_range_is_threshold: true,
            settlement_authorization_quorum: 3,
            post_match_participant_signatures: 0,
            securities_before_root: securities_before,
            securities_after_root: securities_after,
            cash_before_root: cash_before,
            cash_after_root: cash_after,
            reservation_before_root,
            reservation_after_root,
            arriving_reservation_zkpi_digest: None,
            arriving_reservation_instruction_nullifier: None,
            arriving_reservation_proof_digest: None,
            canonical_state_root: after_root,
            canonical_receipt_digest: finality.receipt_digest,
            canonical_height: self.height,
            avalanche_transaction_id: None,
            avalanche_block_id: None,
            replay_rejected,
            solvent: true,
        })
    }

    /// Compatibility-only path for local fixtures that still hold every
    /// scalar opening. Production admission uses `settle_batch_collaborative`.
    /// Settle every fill produced by one arriving order as one atomic DeFMI
    /// transition.  Packages are constructed against an isolated state clone,
    /// then the generic DeFMI batch verifier replays the whole bundle into a
    /// second clone.  Live ledgers, reservations, balance openings, and height
    /// are replaced only after both views agree.
    pub fn settle_batch<O: SettlementOrderView + ?Sized>(
        &mut self,
        fills: &[PublicFill],
        transition: &dyn TransitionAuthorization,
        arriving: &O,
        arriving_remaining: u64,
        now: u64,
    ) -> Result<OclobSettlementReceipt, SettlementError> {
        if fills.is_empty()
            || fills
                .iter()
                .any(|fill| fill.quantity == 0 || fill.price == 0)
        {
            return Err(SettlementError::InvalidFill);
        }
        if fills
            .iter()
            .any(|fill| fill.taker_order != arriving.settlement_commitment())
        {
            return Err(SettlementError::Reservation(
                "atomic batch contains a fill from another arriving order".into(),
            ));
        }
        if arriving.settlement_expires_at() < now {
            return Err(SettlementError::Reservation(
                "an expired arriving order cannot settle".into(),
            ));
        }
        let filled_quantity = fills.iter().try_fold(0_u64, |total, fill| {
            total
                .checked_add(fill.quantity)
                .ok_or_else(|| SettlementError::Reservation("fill quantity overflowed".into()))
        })?;
        if filled_quantity
            .checked_add(arriving_remaining)
            .is_none_or(|total| total != arriving.settlement_quantity())
        {
            return Err(SettlementError::Reservation(
                "fills and arriving remainder do not conserve order quantity".into(),
            ));
        }
        let mut maker_orders = BTreeSet::new();
        if fills
            .iter()
            .any(|fill| !maker_orders.insert(fill.maker_order))
        {
            return Err(SettlementError::Reservation(
                "one resting order cannot appear twice in an atomic match batch".into(),
            ));
        }
        transition
            .verify_settlement_binding(
                arriving.settlement_market_id(),
                arriving.settlement_commitment(),
                fills,
                self.transition_committee_trust_root,
            )
            .map_err(|error| SettlementError::Proof(error.to_string()))?;
        let mut rng = OsRng;
        let reservation_before_root = self.reservations.root();
        let mut staged_reservations = self.reservations.clone();
        let mut staged_participants = self.participants.clone();
        let mut staged_spent = self.spent_instructions.clone();
        let mut members = Vec::with_capacity(fills.len());
        let (initial_securities, initial_cash) = self.ledgers();
        let securities_before = initial_securities.snapshot();
        let cash_before = initial_cash.snapshot();
        let bounds = Bounds {
            amount_bits: RANGE_BITS,
            price_bits: RANGE_BITS,
            max_horizon: 3_600,
        };
        let transition_digest = transition.digest();
        for (index, fill) in fills.iter().enumerate() {
            let consumed =
                staged_reservations.consume_fill(fill, arriving.settlement_market_id(), now)?;
            if consumed.seller_handle == consumed.buyer_handle {
                return Err(SettlementError::Reservation(
                    "self-trading orders cannot produce a DvP between one account".into(),
                ));
            }
            let seller = staged_participants
                .get(&consumed.seller_handle)
                .copied()
                .ok_or_else(|| SettlementError::Reservation("seller account is absent".into()))?;
            let buyer = staged_participants
                .get(&consumed.buyer_handle)
                .copied()
                .ok_or_else(|| SettlementError::Reservation("buyer account is absent".into()))?;
            let amount_blinding = Scalar::random(&mut rng);
            let price_blinding = Scalar::random(&mut rng);
            let amount = deal_bits(
                &self.key,
                fill.quantity,
                &amount_blinding,
                RANGE_BITS,
                &PROOF_PARTIES,
                PROOF_THRESHOLD,
                &mut rng,
            )
            .map_err(SettlementError::Proof)?;
            let price = deal_bits(
                &self.key,
                fill.price,
                &price_blinding,
                RANGE_BITS,
                &PROOF_PARTIES,
                PROOF_THRESHOLD,
                &mut rng,
            )
            .map_err(SettlementError::Proof)?;
            let amount_range = prove_range(&self.key, &amount, AMOUNT_RANGE_CONTEXT, &mut rng)?;
            let price_range = prove_range(&self.key, &price, PRICE_RANGE_CONTEXT, &mut rng)?;
            let asset_blinding = Scalar::random(&mut rng);
            let asset_commitment = self
                .key
                .commit(&Scalar::from(ASSET_INDEX as u64), &asset_blinding);
            let nonce: Digest32 = Sha256::new()
                .chain_update(b"OCLOB:ZKPI-NONCE:v2")
                .chain_update(transition_digest)
                .chain_update((index as u64).to_be_bytes())
                .chain_update(fill.maker_order.0)
                .chain_update(fill.taker_order.0)
                .chain_update(fill.price.to_be_bytes())
                .chain_update(fill.quantity.to_be_bytes())
                .finalize()
                .into();
            let partial = PartialInstruction::from_threshold_ranges(
                &self.key,
                &bounds,
                amount.commitment,
                price.commitment,
                asset_commitment,
                amount_range,
                price_range,
                buyer.handle.point,
                seller.handle.point,
                now.saturating_add(600),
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
            let zkpi_digest: Digest32 = Sha256::digest(instruction.digest()).into();
            if !instruction.ranges.is_threshold() {
                return Err(SettlementError::Proof(
                    "zkPI was not assembled from threshold range proofs".into(),
                ));
            }
            let openings = InstructionOpenings {
                amount: amount_blinding,
                price: price_blinding,
            };
            let seller_securities_opening = seller.securities.opening.ok_or_else(|| {
                SettlementError::Proof(
                    "legacy settlement cannot reopen an MPC-updated securities account".into(),
                )
            })?;
            let seller_cash_opening = seller.cash.opening.ok_or_else(|| {
                SettlementError::Proof(
                    "legacy settlement cannot reopen an MPC-updated cash account".into(),
                )
            })?;
            let buyer_cash_opening = buyer.cash.opening.ok_or_else(|| {
                SettlementError::Proof(
                    "legacy settlement cannot reopen an MPC-updated cash account".into(),
                )
            })?;
            let buyer_securities_opening = buyer.securities.opening.ok_or_else(|| {
                SettlementError::Proof(
                    "legacy settlement cannot reopen an MPC-updated securities account".into(),
                )
            })?;
            let (current_securities, current_cash) =
                ledgers_from_participants(&self.key, &staged_participants);
            let (package, carry) = build_package(
                &self.key,
                instruction,
                &current_securities,
                &current_cash,
                fill.quantity,
                fill.price,
                &Holdings {
                    securities_balance: seller.securities.value,
                    securities_blinding: seller_securities_opening,
                    cash_balance: buyer.cash.value,
                    cash_blinding: buyer_cash_opening,
                },
                &openings,
                None,
                &Scalar::ZERO,
                None,
                &Scalar::ZERO,
                &mut rng,
            )
            .map_err(SettlementError::Cryptography)?;
            let package_digest = package.digest();
            let instruction_nullifier = package.instruction.nullifier();
            if !staged_spent.insert(instruction_nullifier) {
                return Err(SettlementError::ReplayAccepted);
            }
            let venue = Venue::new(self.key.clone(), &bounds, self.public_key.clone())
                .require_threshold_ranges();
            let mut verifier =
                Defmi::new(self.key.clone(), current_securities, current_cash, venue);
            let build_receipt = verifier.settle(&package, now, &mut rng);
            build_receipt
                .status
                .map_err(SettlementError::Cryptography)?;
            let cash_value = fill
                .price
                .checked_mul(fill.quantity)
                .ok_or_else(|| SettlementError::Reservation("cash fill overflowed".into()))?;
            let mut seller_after = seller;
            seller_after.securities = ConfidentialBalance::opened(
                &self.key,
                carry.securities_balance,
                carry.securities_blinding,
            );
            seller_after.cash = ConfidentialBalance::opened(
                &self.key,
                checked_credit(seller.cash.value, cash_value)?,
                seller_cash_opening + carry.cash_amount_blinding,
            );
            let mut buyer_after = buyer;
            buyer_after.cash =
                ConfidentialBalance::opened(&self.key, carry.cash_balance, carry.cash_blinding);
            buyer_after.securities = ConfidentialBalance::opened(
                &self.key,
                checked_credit(buyer.securities.value, fill.quantity)?,
                buyer_securities_opening + carry.securities_amount_blinding,
            );
            staged_participants.insert(consumed.seller_handle, seller_after);
            staged_participants.insert(consumed.buyer_handle, buyer_after);
            let (expected_securities, expected_cash) =
                ledgers_from_participants(&self.key, &staged_participants);
            if build_receipt.securities_after != expected_securities.snapshot()
                || build_receipt.cash_after != expected_cash.snapshot()
            {
                return Err(SettlementError::CanonicalDivergence);
            }
            members.push(OclobSettlementMemberReceipt {
                instruction_nullifier,
                zkpi_digest,
                package_digest,
                maker_order: fill.maker_order.0,
                taker_order: fill.taker_order.0,
                maker_reservation_remaining: consumed.maker_remaining,
                taker_reservation_remaining: consumed.taker_remaining,
            });
        }
        let taker_reservation_remaining =
            staged_reservations.reconcile_arriving(arriving, arriving_remaining)?;
        if let Some(last) = members.last_mut() {
            last.taker_reservation_remaining = taker_reservation_remaining;
        }
        for (participant, balances) in &staged_participants {
            staged_reservations.refresh_capacity(
                *participant,
                balances.cash.value,
                balances.securities.value,
            )?;
        }
        let reservation_after_root = staged_reservations.root();

        let (final_securities, final_cash) =
            ledgers_from_participants(&self.key, &staged_participants);
        let securities_after = final_securities.snapshot();
        let cash_after = final_cash.snapshot();
        if !final_securities.conserved() || !final_cash.conserved() {
            return Err(SettlementError::Insolvent);
        }
        let replay_rejected = staged_spent.len() == self.spent_instructions.len() + fills.len();
        if !replay_rejected {
            return Err(SettlementError::ReplayAccepted);
        }

        let batch_digest = settlement_batch_digest(transition_digest, &members);
        let before_root = combined_root(securities_before, cash_before, reservation_before_root);
        let after_root = combined_root(securities_after, cash_after, reservation_after_root);
        self.height = self
            .height
            .checked_add(1)
            .ok_or_else(|| SettlementError::Reservation("DeFMI height exhausted".into()))?;
        let block_id = hex::encode(
            Sha256::new()
                .chain_update(b"OCLOB:DEFMI-BLOCK:v1")
                .chain_update(batch_digest)
                .chain_update(after_root)
                .finalize(),
        );
        let canonical = CanonicalTransition {
            transaction_id: hex::encode(batch_digest),
            block_id,
            height: self.height,
            statement: transition_digest,
            before_state_root: before_root,
            after_state_root: after_root,
        };
        let readbacks = [
            CanonicalReadback::new(
                ReadbackKind::Account,
                resource_id(b"OCLOB:SECURITIES-RAIL"),
                after_root,
            )
            .map_err(|error| SettlementError::Finality(error.to_string()))?,
            CanonicalReadback::new(
                ReadbackKind::Account,
                resource_id(b"OCLOB:CASH-RAIL"),
                after_root,
            )
            .map_err(|error| SettlementError::Finality(error.to_string()))?,
        ];
        let application_binding = oclob_manifest_v1()
            .digest()
            .map_err(|error| SettlementError::Finality(error.to_string()))?;
        let finality = accept_canonical_transition(
            application_binding,
            &canonical,
            transition_digest,
            before_root,
            &readbacks,
        )
        .map_err(|error| SettlementError::Finality(error.to_string()))?;
        self.reservations = staged_reservations;
        self.participants = staged_participants;
        self.spent_instructions = staged_spent;
        Ok(OclobSettlementReceipt {
            batch_digest,
            members,
            amount_range_is_threshold: true,
            price_range_is_threshold: true,
            settlement_authorization_quorum: PROOF_QUORUM.len(),
            post_match_participant_signatures: 0,
            securities_before_root: securities_before,
            securities_after_root: securities_after,
            cash_before_root: cash_before,
            cash_after_root: cash_after,
            reservation_before_root,
            reservation_after_root,
            arriving_reservation_zkpi_digest: None,
            arriving_reservation_instruction_nullifier: None,
            arriving_reservation_proof_digest: None,
            canonical_state_root: after_root,
            canonical_receipt_digest: finality.receipt_digest,
            canonical_height: self.height,
            avalanche_transaction_id: None,
            avalanche_block_id: None,
            replay_rejected,
            solvent: true,
        })
    }
}
