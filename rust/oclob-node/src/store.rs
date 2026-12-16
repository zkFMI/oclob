use super::*;

impl NodeShareStore {
    #[cfg(test)]
    pub fn open(
        path: impl Into<PathBuf>,
        party: u16,
        key: NodeDecryptionKey,
    ) -> Result<Self, NodeError> {
        let path = path.into();
        let policy = crate::deployment_policy::test_policy();
        let marker = crate::deployment_policy::marker_next_to(&path).map_err(NodeError::State)?;
        crate::deployment_policy::initialize_fresh_state(&marker, &policy, &[&path])
            .map_err(NodeError::State)?;
        Self::open_policy_bound(path, party, key, &policy)
    }

    /// Production entrypoint: the caller-supplied deployment policy must
    /// already have been persisted at this state boundary before key loading.
    pub fn open_policy_bound(
        path: impl Into<PathBuf>,
        party: u16,
        key: NodeDecryptionKey,
        policy: &DeploymentCryptoPolicy,
    ) -> Result<Self, NodeError> {
        if usize::from(party) >= MPC_PARTIES {
            return Err(NodeError::Party);
        }
        let path = path.into();
        let marker = crate::deployment_policy::marker_next_to(&path).map_err(NodeError::State)?;
        crate::deployment_policy::require_existing_state(&marker, policy)
            .map_err(NodeError::State)?;
        let policy_bytes = policy
            .encode()
            .map_err(|_| NodeError::State("deployment cryptographic policy is invalid".into()))?;
        reject_symlink(&path)?;
        let existed = path.exists();
        let (state, migrated) = if existed {
            read_state(&path, party, &policy_bytes)?
        } else {
            (empty_state(party, policy_bytes), false)
        };
        let mut store = Self {
            path,
            key,
            state,
            private_state_root: None,
            reservation_trust: None,
        };
        if !existed || migrated {
            store.persist()?;
        }
        Ok(store)
    }

    /// Pin the one DeFMI deployment and receipt signer whose confidential
    /// reservation permits this MPC node accepts. The binding is runtime
    /// configuration and must be supplied again after restart; it is never
    /// learned from participant-controlled order bytes.
    pub fn pin_reservation_trust(
        &mut self,
        venue_id: Digest32,
        defmi_id: Digest32,
        signer: Vec<u8>,
    ) -> Result<(), NodeError> {
        if venue_id == [0; 32] || defmi_id == [0; 32] || signer.len() != 1984 {
            return Err(NodeError::Admission(
                "trusted DeFMI reservation identity is zero".into(),
            ));
        }
        if self.reservation_trust.as_ref().is_some_and(|existing| {
            existing.venue_id != venue_id
                || existing.defmi_id != defmi_id
                || existing.signer != signer
        }) {
            return Err(NodeError::Admission(
                "DeFMI reservation trust cannot change during one node generation".into(),
            ));
        }
        // Validate recovery against the original admission time, including
        // expired records still retained for settlement/recovery. A missing
        // tombstone must never silently turn an old hold into new capacity.
        for record in self
            .state
            .records
            .values()
            .filter(|record| record.manifest.uses_pretrade_reservation())
        {
            let share = record
                .sealed
                .open(
                    &self.key,
                    &record.manifest,
                    self.state.party,
                    record.admitted_at,
                )
                .map_err(|error| NodeError::State(error.to_string()))?;
            let admission = share
                .verified_reservation_admission(
                    &record.manifest,
                    venue_id,
                    defmi_id,
                    &signer,
                    record.admitted_at,
                )
                .map_err(|error| NodeError::State(error.to_string()))?;
            if self
                .state
                .reservation_claims
                .get(&hex::encode(admission.reservation_nullifier))
                != Some(&record.manifest.commitment)
            {
                return Err(NodeError::State(
                    "reservation recovery lacks its one-order claim".into(),
                ));
            }
        }
        self.reservation_trust = Some(ReservationTrust {
            venue_id,
            defmi_id,
            signer,
        });
        Ok(())
    }

    pub fn status(&self) -> Result<NodeStoreStatus, NodeError> {
        Ok(NodeStoreStatus {
            party: self.state.party,
            generation: self.state.generation,
            record_count: self.state.records.len(),
            completed_round_count: self.state.completed_rounds.len(),
            private_head_count: self.state.private_heads.len(),
            finalized_private_round_count: self.state.finalized_private_rounds.len(),
            ordering_sequence: self.state.ordering_sequence,
            ordering_head: self.state.ordering_head,
            state_digest: state_digest(&self.state)?,
        })
    }

    /// Bind this store to the owner-only directory managed by its local
    /// `PartyExecutor`. The path is runtime configuration and is deliberately
    /// not serialized into the durable public-index store.
    pub(crate) fn bind_private_state_root(
        &mut self,
        root: impl Into<PathBuf>,
    ) -> Result<(), NodeError> {
        let root = root.into();
        reject_symlink(&root)?;
        fs::create_dir_all(&root)?;
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700))?;
        self.private_state_root = Some(root);
        Ok(())
    }

    pub fn ingest(
        &mut self,
        manifest: EdgeOrderManifest,
        sealed: SealedPartyShare,
        sealed_capability_key_share: SealedCapabilityKeyShare,
        now: u64,
    ) -> Result<IngestOutcome, NodeError> {
        if self.lifecycle_blocks(manifest.commitment) {
            return Err(NodeError::Admission(
                "order has an ordered terminal command".into(),
            ));
        }
        let opened = sealed
            .open(&self.key, &manifest, self.state.party, now)
            .map_err(|error| NodeError::Admission(error.to_string()))?;
        let reservation_tag = if manifest.uses_pretrade_reservation() {
            let trust = self.reservation_trust.as_ref().ok_or_else(|| {
                NodeError::Admission("node has no pinned DeFMI reservation trust".into())
            })?;
            let admission = opened
                .verified_reservation_admission(
                    &manifest,
                    trust.venue_id,
                    trust.defmi_id,
                    &trust.signer,
                    now,
                )
                .map_err(|error| NodeError::Admission(error.to_string()))?;
            let tag = hex::encode(admission.reservation_nullifier);
            if self
                .state
                .reservation_claims
                .get(&tag)
                .is_some_and(|order| *order != manifest.commitment)
            {
                return Err(NodeError::Admission(
                    "one DeFMI reservation cannot authorize two orders, even after permit reissuance".into(),
                ));
            }
            Some(tag)
        } else {
            None
        };
        sealed_capability_key_share
            .open(&self.key, &manifest, self.state.party, now)
            .map_err(|error| NodeError::Admission(error.to_string()))?;
        let key = manifest.commitment.hex();
        let incoming = StoredRecord {
            manifest,
            sealed,
            sealed_capability_key_share: Some(sealed_capability_key_share),
            admitted_at: now,
            admission_receipt: None,
        };
        if let Some(existing) = self.state.records.get(&key) {
            return if existing.manifest == incoming.manifest
                && existing.sealed == incoming.sealed
                && existing.sealed_capability_key_share == incoming.sealed_capability_key_share
            {
                Ok(IngestOutcome::AlreadyPresent {
                    generation: self.state.generation,
                })
            } else {
                Err(NodeError::Conflict)
            };
        }
        let previous = self.state.clone();
        if let Some(tag) = reservation_tag {
            self.state
                .reservation_claims
                .insert(tag, incoming.manifest.commitment);
        }
        self.state.records.insert(key, incoming);
        self.state.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(IngestOutcome::Stored {
            generation: self.state.generation,
        })
    }

    pub(crate) fn admission_receipt(
        &mut self,
        manifest: &EdgeOrderManifest,
        key: &oclob_core::application_crypto::SigningKey,
    ) -> Result<network::NodeAdmissionReceipt, NodeError> {
        let id = manifest.commitment.hex();
        let record = self.state.records.get(&id).ok_or(NodeError::Conflict)?;
        let order_digest = record.sealed.wire_digest();
        let capability_digest = record
            .sealed_capability_key_share
            .as_ref()
            .ok_or(NodeError::Conflict)?
            .wire_digest();
        if let Some(receipt) = &record.admission_receipt {
            receipt
                .verify(
                    manifest,
                    self.state.party,
                    order_digest,
                    capability_digest,
                    &key.verifying_key(),
                )
                .map_err(|error| NodeError::State(error.to_string()))?;
            return Ok(receipt.clone());
        }
        let receipt = network::NodeAdmissionReceipt::sign(
            self.state.party,
            manifest,
            order_digest,
            capability_digest,
            self.state.generation,
            state_digest(&self.state)?,
            key,
        )
        .map_err(|error| NodeError::State(error.to_string()))?;
        self.state
            .records
            .get_mut(&id)
            .ok_or(NodeError::Conflict)?
            .admission_receipt = Some(receipt.clone());
        if let Err(error) = self.persist() {
            self.state
                .records
                .get_mut(&id)
                .ok_or(NodeError::Conflict)?
                .admission_receipt = None;
            return Err(error);
        }
        Ok(receipt)
    }

    /// Persist one node's anti-equivocation decision before returning its
    /// ordering signature. A coordinator can retry the same statement, but it
    /// cannot obtain a second vote for the same live sequence from this node.
    pub fn record_order_vote(
        &mut self,
        market_id: &str,
        sequence: u64,
        commitment: OrderCommitment,
        previous_certificate: Digest32,
        expires_at: u64,
        now: u64,
    ) -> Result<Digest32, NodeError> {
        let expected_sequence = self
            .state
            .ordering_sequence
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if !self.state.lifecycle.contains_key(&commitment.hex()) {
            self.require_lifecycle_barrier()?;
        }
        let (admitted_market, admitted_deadline) = self.ordering_admission(commitment, now)?;
        if market_id.is_empty()
            || market_id.len() > 64
            || sequence != expected_sequence
            || previous_certificate != self.state.ordering_head
            || now > expires_at
            || admitted_market != market_id
            || expires_at > admitted_deadline
            || self.state.ordered_commitments.contains(&commitment.hex())
        {
            return Err(NodeError::Ordering(
                "vote does not extend the node's admitted-order chain".into(),
            ));
        }
        let statement_digest = vote_digest(
            market_id,
            sequence,
            commitment,
            previous_certificate,
            expires_at,
        );
        if let Some(existing) = self.state.ordering_votes.get(&sequence) {
            if existing.statement_digest == statement_digest {
                return Ok(statement_digest);
            }
            if now <= existing.expires_at {
                return Err(NodeError::Ordering(
                    "node refuses an equivocal vote for a live sequence".into(),
                ));
            }
        }
        let previous = self.state.clone();
        self.state.ordering_votes.insert(
            sequence,
            StoredOrderVote {
                statement_digest,
                expires_at,
            },
        );
        if let Err(error) = self.bump_generation() {
            self.state = previous;
            return Err(error);
        }
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(statement_digest)
    }

    /// Accept and durably advance one complete 5-of-7 ordering certificate.
    /// The certificate is checked against pinned node keys, the local admitted
    /// order, any prior local vote, and the node's previous certificate head.
    pub fn accept_order_certificate(
        &mut self,
        certificate: &OrderCertificate,
        policy: CommitteePolicy,
        keys: &BTreeMap<u16, oclob_core::application_crypto::VerifyingKey>,
        now: u64,
    ) -> Result<u64, NodeError> {
        certificate
            .verify(policy, keys, now)
            .map_err(|error| NodeError::Ordering(error.to_string()))?;
        let digest = certificate.digest();
        let commitment_key = certificate.commitment.hex();
        if certificate.sequence == self.state.ordering_sequence {
            return if self.state.ordering_head == digest
                && self.state.ordered_commitments.contains(&commitment_key)
            {
                Ok(self.state.generation)
            } else {
                Err(NodeError::Ordering(
                    "certificate conflicts with the accepted chain head".into(),
                ))
            };
        }
        let expected_sequence = self
            .state
            .ordering_sequence
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if !self.state.lifecycle.contains_key(&commitment_key) {
            self.require_lifecycle_barrier()?;
        }
        let (admitted_market, admitted_deadline) =
            self.ordering_admission(certificate.commitment, now)?;
        let statement = vote_digest(
            &certificate.market_id,
            certificate.sequence,
            certificate.commitment,
            certificate.previous_certificate,
            certificate.expires_at,
        );
        if certificate.sequence != expected_sequence
            || certificate.previous_certificate != self.state.ordering_head
            || admitted_market != certificate.market_id
            || certificate.expires_at > admitted_deadline
            || self.state.ordered_commitments.contains(&commitment_key)
            || self
                .state
                .ordering_votes
                .get(&certificate.sequence)
                .is_some_and(|vote| vote.statement_digest != statement && now <= vote.expires_at)
        {
            return Err(NodeError::Ordering(
                "certificate does not extend the node's accepted chain".into(),
            ));
        }
        let previous = self.state.clone();
        if let Some(control) = self.state.lifecycle.get_mut(&commitment_key) {
            control.certificate = Some(certificate.clone());
        }
        self.state.ordering_sequence = certificate.sequence;
        self.state.ordering_head = digest;
        self.state.ordered_commitments.insert(commitment_key);
        self.state.ordering_votes.remove(&certificate.sequence);
        if let Err(error) = self.bump_generation() {
            self.state = previous;
            return Err(error);
        }
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(self.state.generation)
    }

    /// Assemble the fixed OCLOB matching frame from commitments only. Resting
    /// sequence is public; side, price, quantity and participant identity are
    /// never supplied by the coordinator.
    pub fn prepare_round(
        &self,
        market_id: &str,
        resting: &[OrderCommitment],
        arriving: OrderCommitment,
        now: u64,
    ) -> Result<PreparedPartyInput, NodeError> {
        self.require_lifecycle_barrier()?;
        let mut unique = resting.to_vec();
        unique.sort_unstable();
        unique.dedup();
        if market_id.is_empty()
            || market_id.len() > 64
            || resting.len() > MAX_MATCH_SLOTS
            || resting.contains(&arriving)
            || unique.len() != resting.len()
        {
            return Err(NodeError::Round(
                "round market or order commitments are invalid".into(),
            ));
        }
        let arriving_share = self.open_record(arriving, market_id, now)?;
        let arriving_values = arriving_share.value_share_decimals();
        let arriving_private = self.original_private_fields(arriving, market_id, now)?;
        let mut fields = Vec::with_capacity(PRIVATE_BOOK_WIRES);
        for slot in 0..MAX_MATCH_SLOTS {
            if let Some(commitment) = resting.get(slot) {
                fields.extend(self.private_order_fields(*commitment, market_id, now)?);
            } else {
                fields.extend(std::array::from_fn::<_, PRIVATE_ORDER_WIRES, _>(|_| {
                    "0".to_owned()
                }));
            }
        }
        fields.extend([
            arriving_private[1].clone(),
            arriving_private[2].clone(),
            arriving_private[3].clone(),
            arriving_values[5].clone(),
            arriving_private[4].clone(),
            arriving_private[5].clone(),
            arriving_private[6].clone(),
            arriving_private[7].clone(),
        ]);
        debug_assert_eq!(fields.len(), PRIVATE_BOOK_WIRES);
        let mut contents = fields.join(" ").into_bytes();
        contents.push(b'\n');
        let round_commitment = round_commitment(
            self.state.party,
            self.state.generation,
            resting,
            arriving,
            &contents,
        );
        let private_parent_digest = self.private_parent_digest(resting, arriving);
        Ok(PreparedPartyInput {
            party: self.state.party,
            generation: self.state.generation,
            round_commitment,
            private_parent_digest,
            contents,
            arriving_manifest: self
                .state
                .records
                .get(&arriving.hex())
                .ok_or_else(|| NodeError::Round("arriving manifest disappeared".into()))?
                .manifest
                .clone(),
            resting_manifests: resting
                .iter()
                .map(|commitment| {
                    self.state
                        .records
                        .get(&commitment.hex())
                        .map(|record| record.manifest.clone())
                        .ok_or_else(|| NodeError::Round("resting manifest disappeared".into()))
                })
                .collect::<Result<Vec<_>, _>>()?,
        })
    }

    pub fn remove_terminal(&mut self, commitment: OrderCommitment) -> Result<bool, NodeError> {
        let key = commitment.hex();
        if self
            .state
            .records
            .get(&key)
            .is_some_and(|record| record.manifest.uses_pretrade_reservation())
        {
            return Err(NodeError::PrivateState(
                "native shares require node-observed canonical release".into(),
            ));
        }
        if !self.state.records.contains_key(&key) {
            return Ok(false);
        }
        let previous = self.state.clone();
        self.state.records.remove(&key);
        self.state.generation = self
            .state
            .generation
            .checked_add(1)
            .ok_or(NodeError::Generation)?;
        if let Err(error) = self.persist() {
            self.state = previous;
            return Err(error);
        }
        Ok(true)
    }
}
