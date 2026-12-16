use super::*;

impl NodeShareStore {
    pub fn completed_round(&self, round_id: Digest32) -> Option<executor::NodeExecutionReceipt> {
        self.state
            .completed_rounds
            .get(&hex::encode(round_id))
            .cloned()
    }

    /// Persist the signed public receipt before acknowledging the coordinator.
    /// Retrying the same round returns the byte-identical receipt and cannot
    /// cause a second MPC execution.
    pub(crate) fn record_completed_round(
        &mut self,
        receipt: executor::NodeExecutionReceipt,
    ) -> Result<(), NodeError> {
        if receipt.party != self.state.party
            || receipt.round_id == [0; 32]
            || receipt.round_commitment == [0; 32]
            || receipt.program_sha256 == [0; 32]
            || receipt.artifact_sha256 == [0; 32]
            || receipt.private_parent_digest == [0; 32]
            || receipt.private_state_sha256 == [0; 32]
            || receipt.result.slots.len() != MAX_MATCH_SLOTS
            || receipt.public_output_sha256 != public_output_digest(&receipt.result)
            || receipt.signer == [0; 32]
            || !receipt.verify_stored_signature()
        {
            return Err(NodeError::Round(
                "execution receipt is not a complete party result".into(),
            ));
        }
        let key = hex::encode(receipt.round_id);
        if let Some(existing) = self.state.completed_rounds.get(&key) {
            return if existing == &receipt {
                Ok(())
            } else {
                Err(NodeError::Conflict)
            };
        }
        let previous = self.state.clone();
        self.state.completed_rounds.insert(key, receipt);
        self.state.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(())
    }

    pub(crate) fn record_native_finality(
        &mut self,
        record: native_finality::NativeFinalityRecord,
    ) -> Result<(), NodeError> {
        let receipt = self
            .completed_round(record.round_id)
            .ok_or_else(|| NodeError::PrivateState("MPC round is not complete".into()))?;
        record.validate(&receipt).map_err(NodeError::PrivateState)?;
        let key = hex::encode(record.round_id);
        if let Some(existing) = self
            .state
            .native_finalities
            .get(&key)
            .and_then(|r| r.get(&record.slot))
        {
            return if existing == &record {
                Ok(())
            } else {
                Err(NodeError::Conflict)
            };
        }
        if self.state.finalized_private_rounds.contains_key(&key) {
            return Err(NodeError::Conflict);
        }
        let previous = self.state.clone();
        self.state
            .native_finalities
            .entry(key)
            .or_default()
            .insert(record.slot, record);
        if let Err(error) = self.bump_generation().and_then(|_| self.persist()) {
            self.state = previous;
            return Err(error);
        }
        Ok(())
    }

    /// Advance every order's node-local secret-share head only after the exact
    /// MPC output has canonical DeFMI finality. No order field or share is
    /// supplied by the settlement coordinator.
    pub(crate) fn finalize_private_round(
        &mut self,
        plan: &executor::RoundPlan,
        finality: &PrivateStateFinality,
        signing_key: &oclob_core::application_crypto::SigningKey,
    ) -> Result<network::NodePrivateStateReceipt, NodeError> {
        finality.validate()?;
        if finality.round_id != plan.round_id {
            return Err(NodeError::PrivateState(
                "finality refers to another MPC round".into(),
            ));
        }
        let receipt = self
            .completed_round(plan.round_id)
            .ok_or_else(|| NodeError::PrivateState("MPC round is not complete".into()))?;
        if receipt.public_output_sha256 != finality.public_output_sha256 {
            return Err(NodeError::PrivateState(
                "canonical finality does not bind this MPC output".into(),
            ));
        }
        let key = hex::encode(plan.round_id);
        let native_finality_required =
            if let Some(existing) = self.state.finalized_private_rounds.get(&key) {
                // An exact finalized retry must not depend on retaining expired
                // encrypted inputs; the durable canonical records remain required.
                existing.native_finality_required
            } else {
                plan.resting
                    .iter()
                    .chain(std::iter::once(&plan.arriving))
                    .map(|commitment| {
                        self.state.records.get(&commitment.hex()).ok_or_else(|| {
                            NodeError::PrivateState("round order is absent from this node".into())
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()?
                    .iter()
                    .any(|record| record.manifest.uses_pretrade_reservation())
            };
        if native_finality_required {
            let records = self.state.native_finalities.get(&key).ok_or_else(|| {
                NodeError::PrivateState(
                    "native round has no node-observed canonical finality".into(),
                )
            })?;
            native_finality::require_complete(&receipt, records, finality)?;
            if records.values().any(|record| {
                plan.resting.get(usize::from(record.slot)).map(|c| c.0) != Some(record.maker_order)
                    || plan.arriving.0 != record.taker_order
            }) {
                return Err(NodeError::PrivateState(
                    "canonical fill belongs to another ordered pair".into(),
                ));
            }
        }
        let candidate = PrivateRoundFinalization {
            native_finality_required,
            public_output_sha256: finality.public_output_sha256,
            transition_digest: finality.transition_digest,
            canonical_receipt_digest: finality.canonical_receipt_digest,
            canonical_height: finality.canonical_height,
            private_state_receipt: None,
        };
        if let Some(existing) = self.state.finalized_private_rounds.get(&key) {
            if existing.native_finality_required != candidate.native_finality_required
                || existing.public_output_sha256 != candidate.public_output_sha256
                || existing.transition_digest != candidate.transition_digest
                || existing.canonical_receipt_digest != candidate.canonical_receipt_digest
                || existing.canonical_height != candidate.canonical_height
            {
                return Err(NodeError::Conflict);
            }
            let stored = existing.private_state_receipt.as_ref().ok_or_else(|| {
                NodeError::State("finalized private state lacks its signed receipt".into())
            })?;
            stored
                .verify(
                    &receipt,
                    finality,
                    self.state.party,
                    &signing_key.verifying_key(),
                )
                .map_err(|error| NodeError::State(error.to_string()))?;
            if stored.generation > self.state.generation {
                return Err(NodeError::State(
                    "private-state receipt refers to a future store generation".into(),
                ));
            }
            return Ok(stored.clone());
        }
        if receipt.private_parent_digest != self.private_parent_digest(&plan.resting, plan.arriving)
        {
            return Err(NodeError::PrivateState(
                "private book parent advanced before this round finalized".into(),
            ));
        }
        self.verify_private_state_file(plan.round_id, receipt.private_state_sha256)?;

        let previous = self.state.clone();
        for (slot, commitment) in plan.resting.iter().enumerate() {
            self.state.private_heads.insert(
                commitment.hex(),
                PrivateBookStateRef {
                    round_id: plan.round_id,
                    private_state_sha256: receipt.private_state_sha256,
                    wire_offset: u16::try_from(slot * PRIVATE_ORDER_WIRES).map_err(|_| {
                        NodeError::PrivateState("private wire offset overflowed".into())
                    })?,
                    transition_digest: finality.transition_digest,
                    canonical_receipt_digest: finality.canonical_receipt_digest,
                    canonical_height: finality.canonical_height,
                },
            );
        }
        if receipt.result.arriving_remaining > 0 {
            self.state.private_heads.insert(
                plan.arriving.hex(),
                PrivateBookStateRef {
                    round_id: plan.round_id,
                    private_state_sha256: receipt.private_state_sha256,
                    wire_offset: u16::try_from(MAX_MATCH_SLOTS * PRIVATE_ORDER_WIRES).map_err(
                        |_| NodeError::PrivateState("private wire offset overflowed".into()),
                    )?,
                    transition_digest: finality.transition_digest,
                    canonical_receipt_digest: finality.canonical_receipt_digest,
                    canonical_height: finality.canonical_height,
                },
            );
        } else {
            self.state.private_heads.remove(&plan.arriving.hex());
        }
        self.state
            .finalized_private_rounds
            .insert(key.clone(), candidate);
        let result: Result<network::NodePrivateStateReceipt, NodeError> = (|| {
            self.bump_generation()?;
            let signed = network::NodePrivateStateReceipt::sign(
                self.state.party,
                &receipt,
                finality,
                self.state.generation,
                state_digest(&self.state)?,
                signing_key,
            )
            .map_err(|error| NodeError::State(error.to_string()))?;
            self.state
                .finalized_private_rounds
                .get_mut(&key)
                .ok_or_else(|| NodeError::State("private finalization disappeared".into()))?
                .private_state_receipt = Some(signed.clone());
            self.persist()?;
            Ok(signed)
        })();
        if result.is_err() {
            self.state = previous;
        }
        result
    }

    /// Open this node's capability-key share only after the exact signed round
    /// has completed and its public result authorizes settlement or book entry
    /// for the requested order. An unmatched IOC is deliberately not released.
    pub(crate) fn release_capability_key_share(
        &self,
        plan: &executor::RoundPlan,
        order_commitment: OrderCommitment,
        now: u64,
    ) -> Result<(CapabilityKeyShare, Digest32), NodeError> {
        plan.verify(now)
            .map_err(|error| NodeError::Release(error.to_string()))?;
        let receipt = self
            .completed_round(plan.round_id)
            .ok_or_else(|| NodeError::Release("matching round is not complete".into()))?;
        let authorized = if order_commitment == plan.arriving {
            receipt.result.arriving_remaining > 0
                || receipt.result.slots.iter().any(|slot| slot.matched)
        } else {
            plan.resting
                .iter()
                .position(|commitment| *commitment == order_commitment)
                .and_then(|position| receipt.result.slots.get(position))
                .is_some_and(|slot| slot.matched)
        };
        if !authorized {
            return Err(NodeError::Release(
                "public MPC result does not authorize capability release".into(),
            ));
        }
        let record = self
            .state
            .records
            .get(&order_commitment.hex())
            .ok_or(NodeError::UnknownOrder)?;
        if record.manifest.uses_pretrade_reservation() {
            let trust = self.reservation_trust.as_ref().ok_or_else(|| {
                NodeError::Release("reservation trust must be pinned after restart".into())
            })?;
            let share = record
                .sealed
                .open(&self.key, &record.manifest, self.state.party, now)
                .map_err(|error| NodeError::Release(error.to_string()))?;
            let admission = share
                .verified_reservation_admission(
                    &record.manifest,
                    trust.venue_id,
                    trust.defmi_id,
                    &trust.signer,
                    now,
                )
                .map_err(|error| NodeError::Release(error.to_string()))?;
            if self
                .state
                .reservation_claims
                .get(&hex::encode(admission.reservation_nullifier))
                != Some(&order_commitment)
            {
                return Err(NodeError::Release(
                    "reservation has no durable one-order claim".into(),
                ));
            }
        }
        let sealed = record
            .sealed_capability_key_share
            .as_ref()
            .ok_or_else(|| NodeError::Release("legacy order has no capability-key share".into()))?;
        let share = sealed
            .open(&self.key, &record.manifest, self.state.party, now)
            .map_err(|error| NodeError::Release(error.to_string()))?;
        Ok((share, receipt.public_output_sha256))
    }

    pub fn prune_expired(&mut self, now: u64) -> Result<usize, NodeError> {
        let expired = self
            .state
            .records
            .iter()
            .filter_map(|(key, record)| {
                (record.manifest.retention_deadline < now
                    && !record.manifest.uses_pretrade_reservation())
                .then_some(key.clone())
            })
            .collect::<Vec<_>>();
        if expired.is_empty() {
            return Ok(0);
        }
        let previous = self.state.clone();
        for key in &expired {
            self.state.records.remove(key);
        }
        self.state.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(expired.len())
    }

    pub(super) fn open_record(
        &self,
        commitment: OrderCommitment,
        market_id: &str,
        now: u64,
    ) -> Result<oclob_edge::PartyOrderShare, NodeError> {
        if self.lifecycle_blocks(commitment) {
            return Err(NodeError::UnknownOrder);
        }
        let record = self
            .state
            .records
            .get(&commitment.hex())
            .ok_or(NodeError::UnknownOrder)?;
        if record.manifest.market_id != market_id {
            return Err(NodeError::Round(
                "round market differs from the committed order market".into(),
            ));
        }
        record
            .sealed
            .open(&self.key, &record.manifest, self.state.party, now)
            .map_err(|error| NodeError::Admission(error.to_string()))
    }

    pub(super) fn original_private_fields(
        &self,
        commitment: OrderCommitment,
        market_id: &str,
        now: u64,
    ) -> Result<[String; PRIVATE_ORDER_WIRES], NodeError> {
        let share = self.open_record(commitment, market_id, now)?;
        let values = share.value_share_decimals();
        let blindings = share.blinding_share_decimals();
        let record = self
            .state
            .records
            .get(&commitment.hex())
            .ok_or(NodeError::UnknownOrder)?;
        let (handle, reserve, reserve_blinding) = if record.manifest.settlement_proof_enabled {
            let settlement = share.settlement_value_share_decimals();
            let settlement_blindings = share.settlement_blinding_share_decimals();
            (
                settlement[0].clone(),
                settlement[1].clone(),
                settlement_blindings[1].clone(),
            )
        } else {
            ("0".to_owned(), "0".to_owned(), "0".to_owned())
        };
        Ok([
            "1".to_owned(),
            values[0].clone(),
            values[1].clone(),
            values[2].clone(),
            blindings[1].clone(),
            reserve,
            reserve_blinding,
            handle,
        ])
    }

    pub(super) fn private_order_fields(
        &self,
        commitment: OrderCommitment,
        market_id: &str,
        now: u64,
    ) -> Result<[String; PRIVATE_ORDER_WIRES], NodeError> {
        let Some(head) = self.state.private_heads.get(&commitment.hex()) else {
            return self.original_private_fields(commitment, market_id, now);
        };
        let root = self
            .private_state_root
            .as_ref()
            .ok_or_else(|| NodeError::PrivateState("private state root is not bound".into()))?;
        let path = root
            .join(hex::encode(head.round_id))
            .join(format!("Transactions-P{}.data", self.state.party));
        self.verify_private_state_file(head.round_id, head.private_state_sha256)?;
        let file = read_persistence(&path, usize::from(self.state.party))
            .map_err(|error| NodeError::PrivateState(error.to_string()))?;
        let start = usize::from(head.wire_offset);
        let end = start
            .checked_add(PRIVATE_ORDER_WIRES)
            .filter(|end| *end <= file.shares.len())
            .ok_or_else(|| {
                NodeError::PrivateState("private state wire offset is invalid".into())
            })?;
        let mut decoded = Vec::with_capacity(PRIVATE_ORDER_WIRES);
        for stored in &file.shares[start..end] {
            let value = if file.montgomery {
                from_montgomery(stored, &file.prime, file.element_bytes)
                    .map_err(|error| NodeError::PrivateState(error.to_string()))?
            } else {
                stored.clone()
            };
            decoded.push(value.to_string());
        }
        decoded
            .try_into()
            .map_err(|_| NodeError::PrivateState("private state wire count is invalid".into()))
    }

    pub(super) fn verify_private_state_file(
        &self,
        round_id: Digest32,
        expected_digest: Digest32,
    ) -> Result<(), NodeError> {
        let root = self
            .private_state_root
            .as_ref()
            .ok_or_else(|| NodeError::PrivateState("private state root is not bound".into()))?;
        let path = root
            .join(hex::encode(round_id))
            .join(format!("Transactions-P{}.data", self.state.party));
        reject_symlink(&path)?;
        let metadata = fs::metadata(&path)?;
        if !metadata.is_file() || metadata.len() == 0 || metadata.len() > 16 * 1024 * 1024 {
            return Err(NodeError::PrivateState(
                "party-local private state file has an unsafe size or type".into(),
            ));
        }
        let bytes = fs::read(&path)?;
        let digest: Digest32 = Sha256::digest(&bytes).into();
        if digest != expected_digest {
            return Err(NodeError::PrivateState(
                "party-local private state digest changed".into(),
            ));
        }
        let file = read_persistence(&path, usize::from(self.state.party))
            .map_err(|error| NodeError::PrivateState(error.to_string()))?;
        let expected = PERSISTENCE_WIRES;
        if file.shares.len() != expected {
            return Err(NodeError::PrivateState(format!(
                "private state contains {} shares; expected {expected}",
                file.shares.len()
            )));
        }
        Ok(())
    }

    pub(super) fn private_parent_digest(
        &self,
        resting: &[OrderCommitment],
        arriving: OrderCommitment,
    ) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(b"OCLOB:PRIVATE-BOOK-PARENTS:v1");
        hash.update((resting.len() as u64).to_be_bytes());
        for commitment in resting {
            hash.update(commitment.0);
            if let Some(head) = self.state.private_heads.get(&commitment.hex()) {
                hash.update([1]);
                hash.update(head.round_id);
                hash.update(head.private_state_sha256);
                hash.update(head.wire_offset.to_be_bytes());
            } else {
                hash.update([0]);
            }
        }
        hash.update(arriving.0);
        hash.finalize().into()
    }

    pub(super) fn persist(&mut self) -> Result<(), NodeError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)?;
        }
        reject_symlink(&self.path)?;
        let payload =
            serde_json::to_vec(&self.state).map_err(|error| NodeError::State(error.to_string()))?;
        if payload.len() > MAX_STORE_BYTES {
            return Err(NodeError::State(
                "node share store exceeds size limit".into(),
            ));
        }
        let checksum: Digest32 = Sha256::digest(&payload).into();
        let mut encoded = Vec::with_capacity(8 + 8 + payload.len() + 32);
        encoded.extend_from_slice(STORE_MAGIC);
        encoded.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        encoded.extend_from_slice(&payload);
        encoded.extend_from_slice(&checksum);
        let temp = self.path.with_extension(format!(
            "tmp-{}-{:016x}",
            std::process::id(),
            randless_nonce(&payload)
        ));
        reject_symlink(&temp)?;
        let result = (|| -> Result<(), NodeError> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&temp)?;
            file.write_all(&encoded)?;
            file.sync_all()?;
            fs::rename(&temp, &self.path)?;
            fs::set_permissions(&self.path, fs::Permissions::from_mode(0o600))?;
            if let Some(parent) = self.path.parent() {
                File::open(parent)?.sync_all()?;
            }
            Ok(())
        })();
        if result.is_err() {
            let _ = fs::remove_file(&temp);
        }
        result
    }

    pub(super) fn bump_generation(&mut self) -> Result<(), NodeError> {
        self.state.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        Ok(())
    }
}
