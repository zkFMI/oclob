use super::*;

impl NativeCorporateJournal {
    /// Policy-only restart preflight.  Binaries call this before reading the
    /// journal secret; `open` repeats it to keep the library API fail closed.
    pub fn preflight_open(
        path: &Path,
        config: &CorporateNativeConfig,
        cluster: &ClusterPublicConfig,
    ) -> Result<(), String> {
        Self::preflight(path, config, cluster, false)
    }

    fn preflight(
        path: &Path,
        config: &CorporateNativeConfig,
        cluster: &ClusterPublicConfig,
        initialize: bool,
    ) -> Result<(), String> {
        config.require_deployment_policy(cluster)?;
        let marker = crate::deployment_policy::marker_next_to(path)?;
        if initialize {
            let dispatch = path.with_file_name("dispatch.enc");
            crate::deployment_policy::initialize_fresh_state(
                &marker,
                &config.deployment_crypto_policy,
                &[path, &dispatch],
            )
        } else {
            crate::deployment_policy::require_existing_state(
                &marker,
                &config.deployment_crypto_policy,
            )
        }
    }

    /// Explicit enrollment only. Normal CLI restart must recover the exact
    /// issued holder, never manufacture a new independent signing key.
    pub fn enroll_eligibility(
        &self,
        config: &CorporateNativeConfig,
        scope: [u8; 32],
        encrypted: &oclob_dekyx::EncryptedEligibilityWallet,
    ) -> Result<(), String> {
        let recovery = config.credential_custody_key()?;
        let proposed = encrypted.restore(&recovery, scope).map_err(err)?;
        let stored: oclob_dekyx::EncryptedEligibilityWallet = self.put_first(
            &format!("eligibility:{}", hex::encode(scope)),
            encrypted,
            1,
            u64::MAX,
        )?;
        let accepted = stored.restore(&recovery, scope).map_err(err)?;
        if accepted.credential_digest().map_err(err)?
            != proposed.credential_digest().map_err(err)?
        {
            return Err(
                "credential already enrolled; renewal requires an explicit new credential epoch"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn enrolled_eligibility(
        &self,
        config: &CorporateNativeConfig,
        scope: [u8; 32],
    ) -> Result<oclob_dekyx::DemoEligibilityWallet, String> {
        let saved: oclob_dekyx::EncryptedEligibilityWallet = self
            .get(&format!("eligibility:{}", hex::encode(scope)))?
            .ok_or(
                "corporate holder credential is not enrolled; authenticated recovery is required",
            )?;
        saved
            .restore(&config.credential_custody_key()?, scope)
            .map_err(err)
    }

    pub(crate) fn context_digest(&self) -> [u8; 32] {
        self.context
    }
    /// Explicit provisioning only. Missing history on a normal restart must
    /// never become a new empty funding state.
    pub fn initialize(
        path: impl Into<PathBuf>,
        secret: &[u8; 32],
        config: &CorporateNativeConfig,
        cluster: &ClusterPublicConfig,
    ) -> Result<Self, String> {
        Self::load(path.into(), secret, config, cluster, true)
    }

    pub fn open(
        path: impl Into<PathBuf>,
        secret: &[u8; 32],
        config: &CorporateNativeConfig,
        cluster: &ClusterPublicConfig,
    ) -> Result<Self, String> {
        Self::load(path.into(), secret, config, cluster, false)
    }

    fn load(
        path: PathBuf,
        secret: &[u8; 32],
        config: &CorporateNativeConfig,
        cluster: &ClusterPublicConfig,
        initialize: bool,
    ) -> Result<Self, String> {
        Self::preflight(&path, config, cluster, initialize)?;
        if *secret == [0; 32] {
            return Err("corporate journal key is empty".into());
        }
        let context: [u8; 32] = Sha256::new()
            .chain_update(b"OCLOB:NATIVE-JOURNAL-CONTEXT:v1")
            .chain_update(serde_json::to_vec(config).map_err(err)?)
            .chain_update(serde_json::to_vec(cluster).map_err(err)?)
            .finalize()
            .into();
        let outbox = CorporateOutbox::new(&path, secret, 1024, RECORD_BYTES)?;
        if initialize {
            outbox.initialize()?;
        } else {
            outbox.summaries()?;
        }
        let journal = Self {
            outbox,
            context,
            path,
        };
        // A wrong deployment or key is an error, never a new empty wallet.
        let stored: [u8; 32] = journal.put_first("context", &context, 1, u64::MAX)?;
        if stored != context {
            return Err("corporate journal belongs to another deployment".into());
        }
        Ok(journal)
    }

    pub fn input_digest<T: Serialize>(input: &T) -> Result<[u8; 32], String> {
        Ok(Sha256::new()
            .chain_update(b"OCLOB:CORPORATE-INPUT:v1")
            .chain_update(serde_json::to_vec(input).map_err(err)?)
            .finalize()
            .into())
    }

    pub fn intent(&self, id: &str) -> Result<Option<StoredCorporateIntent>, String> {
        self.get(&record_id("intent", id)?)
    }

    /// Corporate-only enumeration for resuming delivery of public signed
    /// admissions. No order bodies or participant keys leave this method.
    pub fn admitted_request_ids(&self) -> Result<Vec<String>, String> {
        Ok(self
            .outbox
            .summaries()?
            .into_iter()
            .filter_map(|e| e.request_id.strip_prefix("receipt:").map(str::to_owned))
            .collect())
    }

    /// Serializes corporate intake's intent/authorization/queue insertions so
    /// the journal and dispatch FIFO cannot acquire opposite orders.
    pub fn acquire_intake(&self) -> Result<std::fs::File, String> {
        crate::corporate_dispatch::acquire_corporate_lock(
            &self.path.with_extension("intake.lock"),
            true,
        )
    }

    pub fn authorization_scope(
        &self,
        config: &CorporateNativeConfig,
        identity: &crate::network::ClientIdentityConfig,
    ) -> Result<defmi::application_reservation::ApplicationReserveScope, String> {
        use crate::corporate_authorization::{read_authorization_scope, validate_scope};
        let saved = match self.get("authorization-scope")? {
            Some(saved) => saved,
            None => self.put_first(
                "authorization-scope",
                &read_authorization_scope(config, identity)?,
                1,
                u64::MAX,
            )?,
        };
        validate_scope(config, &saved)?;
        Ok(saved)
    }

    pub fn authorization(
        &self,
        id: &str,
    ) -> Result<Option<crate::corporate_authorization::CorporateReserveAuthorization>, String> {
        self.get(&record_id("authorization", id)?)
    }

    pub fn save_authorization(
        &self,
        id: &str,
        value: &crate::corporate_authorization::CorporateReserveAuthorization,
        config: &CorporateNativeConfig,
    ) -> Result<crate::corporate_authorization::CorporateReserveAuthorization, String> {
        let intent = self
            .intent(id)?
            .ok_or("authorization has no durable corporate intent")?;
        value.validate(config)?;
        if value.order_wire != intent.order_wire
            || value.signing_key != intent.signing_key
            || value.eligibility_commitment != intent.eligibility_commitment
            || value.mandate.valid_from < intent.accepted_at
            || value.mandate.valid_until != intent.expires_at
        {
            return Err("authorization differs from corporate intake".into());
        }
        let saved = self.put_first(
            &record_id("authorization", id)?,
            value,
            intent.accepted_at,
            intent.expires_at,
        )?;
        let saved: crate::corporate_authorization::CorporateReserveAuthorization = saved;
        saved.validate(config)?;
        if saved.order_wire != intent.order_wire
            || saved.signing_key != intent.signing_key
            || saved.eligibility_commitment != intent.eligibility_commitment
            || saved.mandate.valid_from < intent.accepted_at
            || saved.mandate.valid_until != intent.expires_at
        {
            return Err("saved authorization differs from corporate intake".into());
        }
        Ok(saved)
    }

    pub fn ended_authorization(
        &self,
        id: &str,
    ) -> Result<Option<EndedCorporateAuthorization>, String> {
        let ended: Option<EndedCorporateAuthorization> =
            self.get(&record_id("authorization-end", id)?)?;
        if let Some(value) = &ended {
            let authorization = self
                .authorization(id)?
                .ok_or("ended authorization lost its terms")?;
            let intent = self
                .intent(id)?
                .ok_or("ended authorization lost its intent")?;
            let decision: ReserveSendDecision = self
                .get(&record_id("reserve-send", id)?)?
                .ok_or("ended authorization has no send fence")?;
            if value.request_id != id
                || value.authorization_digest != authorization.digest()?
                || !intent.reserve_send_tracking
                || decision.may_send
                || decision.intent_digest != intent.input_digest
                || decision.reserve_digest != value.authorization_digest
                || value.ended_at < intent.accepted_at
                || value.reason == AuthorizationEndReason::Expired
                    && value.ended_at <= intent.expires_at
            {
                return Err("ended authorization is inconsistent or could have been sent".into());
            }
        }
        Ok(ended)
    }

    /// Only before any funding request exists. An immutable send fence also
    /// prevents a racing preparation from ever sending its late result.
    pub fn end_unprepared_authorization(
        &self,
        id: &str,
        at: u64,
        reason: AuthorizationEndReason,
    ) -> Result<EndedCorporateAuthorization, String> {
        if let Some(saved) = self.ended_authorization(id)? {
            return Ok(saved);
        }
        let intent = self
            .intent(id)?
            .ok_or("ending authorization has no intent")?;
        if !intent.reserve_send_tracking
            || at < intent.accepted_at
            || reason == AuthorizationEndReason::Expired && at <= intent.expires_at
        {
            return Err("authorization cannot end before its permitted boundary".into());
        }
        for stage in ["reserve", "admission", "delivery", "receipt"] {
            if self.stage::<serde_json::Value>(id, stage)?.is_some() {
                return Err(
                    "prepared or delivered authorization requires canonical reconciliation".into(),
                );
            }
        }
        let authorization = self
            .authorization(id)?
            .ok_or("ending authorization has no signed terms")?;
        let digest = authorization.digest()?;
        if self.choose_reserve_send(id, digest, false, at)? {
            return Err("authorization has an ambiguous send".into());
        }
        let ended = EndedCorporateAuthorization {
            request_id: id.into(),
            authorization_digest: digest,
            ended_at: at,
            reason,
        };
        self.put_first::<EndedCorporateAuthorization>(
            &record_id("authorization-end", id)?,
            &ended,
            at,
            u64::MAX,
        )?;
        self.ended_authorization(id)?
            .ok_or("authorization end was not durable".into())
    }

    pub fn save_intent(
        &self,
        id: &str,
        intent: &StoredCorporateIntent,
    ) -> Result<StoredCorporateIntent, String> {
        let stored: StoredCorporateIntent = self.put_first(
            &record_id("intent", id)?,
            intent,
            intent.accepted_at,
            intent.expires_at,
        )?;
        if stored.input_digest != intent.input_digest {
            return Err("corporate request ID was reused for another order instruction".into());
        }
        Ok(stored)
    }

    /// Do not let a later request overtake an ambiguous earlier reservation or
    /// partial MPC delivery. Expired entries are retained for explicit release.
    pub fn require_turn(&self, id: &str) -> Result<(), String> {
        let target = record_id("intent", id)?;
        let records = self.outbox.summaries()?;
        if records.iter().any(|r| {
            r.request_id == format!("resolved:{id}")
                || r.request_id == format!("authorization-end:{id}")
        }) {
            return Err("corporate request already ended without admission".into());
        }
        let completed: BTreeSet<_> = records
            .iter()
            .filter_map(|r| {
                r.request_id
                    .strip_prefix("receipt:")
                    .or_else(|| r.request_id.strip_prefix("resolved:"))
                    .or_else(|| r.request_id.strip_prefix("authorization-end:"))
            })
            .collect();
        if completed.contains(id) {
            return Ok(());
        }
        let oldest = records
            .iter()
            .filter(|r| {
                r.request_id.starts_with("intent:") && !completed.contains(&r.request_id[7..])
            })
            .min_by_key(|r| r.sequence);
        if oldest.is_some_and(|r| r.request_id != target) {
            return Err("an earlier corporate request must be admitted or reconciled first".into());
        }
        Ok(())
    }

    pub fn stage<T: DeserializeOwned>(&self, id: &str, stage: &str) -> Result<Option<T>, String> {
        self.get(&record_id(stage, id)?)
    }

    fn choose_reserve_send(
        &self,
        id: &str,
        reserve_digest: [u8; 32],
        may_send: bool,
        at: u64,
    ) -> Result<bool, String> {
        let intent = self
            .intent(id)?
            .ok_or("reserve send has no durable intent")?;
        let reserve_digest = self.send_binding(id, reserve_digest)?;
        let decision: ReserveSendDecision = self.put_first(
            &record_id("reserve-send", id)?,
            &ReserveSendDecision {
                intent_digest: intent.input_digest,
                reserve_digest,
                may_send,
            },
            at,
            u64::MAX,
        )?;
        if decision.intent_digest != intent.input_digest
            || decision.reserve_digest != reserve_digest
        {
            return Err("reserve send decision differs from the original request".into());
        }
        Ok(decision.may_send)
    }

    fn send_binding(&self, id: &str, digest: [u8; 32]) -> Result<[u8; 32], String> {
        let Some(authorization) = self.authorization(id)? else {
            return Ok(digest);
        };
        let binding = authorization.digest()?;
        if digest != binding {
            let prepared: PreparedCorporateReserve = self
                .stage(id, "reserve")?
                .ok_or("authorized send lost its prepared funding")?;
            if digest != crate::corporate_submission::reserve_digest(&prepared)?
                || prepared.request.mandate != authorization.mandate
                || prepared.order_wire != authorization.order_wire
                || prepared.request.order_authorization_salt
                    != authorization.order_authorization_salt
                || prepared.request.reserve_reblinding != authorization.reserve_reblinding
            {
                return Err("prepared send differs from the original signed authorization".into());
            }
        }
        Ok(binding)
    }

    pub(crate) fn mark_reserve_send_started(
        &self,
        id: &str,
        digest: [u8; 32],
        at: u64,
    ) -> Result<(), String> {
        if !self.choose_reserve_send(id, digest, true, at)? {
            return Err("unsent expiry fence prevents this reserve send".into());
        }
        Ok(())
    }

    pub(crate) fn seal_never_dispatched(
        &self,
        id: &str,
        digest: [u8; 32],
        at: u64,
    ) -> Result<bool, String> {
        let intent = self.intent(id)?.ok_or("unsent expiry has no intent")?;
        if !intent.reserve_send_tracking || at <= intent.expires_at {
            return Ok(false);
        }
        for stage in ["admission", "delivery", "receipt"] {
            if self.stage::<serde_json::Value>(id, stage)?.is_some() {
                return Ok(false);
            }
        }
        // One first-write-wins record decides between sending and ending
        // unsent, including when a separate corporate CLI races the worker.
        Ok(!self.choose_reserve_send(id, digest, false, at)?)
    }

    pub(crate) fn expiry_release(
        &self,
        id: &str,
    ) -> Result<Option<defmi::application_settlement::ApplicationNoteRelease>, String> {
        self.get(&record_id("expiry", id)?)
    }

    pub(crate) fn save_expiry_release(
        &self,
        id: &str,
        release: &defmi::application_settlement::ApplicationNoteRelease,
        prepared: &PreparedCorporateReserve,
        now: u64,
    ) -> Result<defmi::application_settlement::ApplicationNoteRelease, String> {
        crate::corporate_expiry::validate_expiry_release(release, prepared, now)?;
        let saved = self.put_first(&record_id("expiry", id)?, release, now, u64::MAX)?;
        crate::corporate_expiry::validate_expiry_release(&saved, prepared, now)?;
        Ok(saved)
    }

    fn verify_unsent_resolution(
        &self,
        value: &crate::corporate_expiry::NativeExpiryResolution,
    ) -> Result<(), String> {
        if matches!(
            value.outcome,
            crate::corporate_expiry::ExpiryOutcome::NeverReserved { .. }
        ) {
            let intent = self
                .intent(&value.request_id)?
                .ok_or("absence record lost its intent")?;
            let decision: ReserveSendDecision = self
                .get(&record_id("reserve-send", &value.request_id)?)?
                .ok_or("absence record has no atomic unsent fence")?;
            if !intent.reserve_send_tracking
                || decision.may_send
                || decision.intent_digest != intent.input_digest
                || decision.reserve_digest
                    != self.send_binding(&value.request_id, value.reserve_digest)?
            {
                return Err("absence record cannot exclude an ambiguous or legacy send".into());
            }
        }
        Ok(())
    }

    pub(crate) fn expiry_resolution(
        &self,
        prepared: &PreparedCorporateReserve,
    ) -> Result<Option<crate::corporate_expiry::NativeExpiryResolution>, String> {
        let value: Option<crate::corporate_expiry::NativeExpiryResolution> = self.get(&format!(
            "expiry-result:{}",
            hex::encode(prepared.request.mandate.hold_id)
        ))?;
        if let Some(value) = &value {
            value.validate(prepared)?;
            self.verify_unsent_resolution(value)?;
        }
        Ok(value)
    }

    pub(crate) fn was_never_reserved(
        &self,
        prepared: &PreparedCorporateReserve,
    ) -> Result<bool, String> {
        for record in self.outbox.summaries()? {
            if let Some(id) = record.request_id.strip_prefix("authorization-end:") {
                if self.ended_authorization(id)?.is_some()
                    && self
                        .authorization(id)?
                        .is_some_and(|a| a.mandate.hold_id == prepared.request.mandate.hold_id)
                {
                    self.send_binding(id, crate::corporate_submission::reserve_digest(prepared)?)?;
                    return Ok(true);
                }
            }
        }
        Ok(self.expiry_resolution(prepared)?.is_some_and(|value| {
            matches!(
                value.outcome,
                crate::corporate_expiry::ExpiryOutcome::NeverReserved { .. }
            )
        }))
    }

    pub(crate) fn save_expiry_resolution(
        &self,
        value: &crate::corporate_expiry::NativeExpiryResolution,
        prepared: &PreparedCorporateReserve,
    ) -> Result<crate::corporate_expiry::NativeExpiryResolution, String> {
        value.validate(prepared)?;
        self.verify_unsent_resolution(value)?;
        let stored: crate::corporate_expiry::NativeExpiryResolution = self.put_first(
            &format!(
                "expiry-result:{}",
                hex::encode(prepared.request.mandate.hold_id)
            ),
            value,
            value.checked_at,
            u64::MAX,
        )?;
        stored.validate(prepared)?;
        if stored != *value {
            return Err("expiry result conflicts with earlier canonical evidence".into());
        }
        Ok(stored)
    }

    pub(crate) fn complete_expiry(
        &self,
        value: &crate::corporate_expiry::NativeExpiryResolution,
        prepared: &PreparedCorporateReserve,
    ) -> Result<(), String> {
        value.validate(prepared)?;
        if self.expiry_resolution(prepared)?.as_ref() != Some(value) {
            return Err("expiry completion has no durable canonical evidence".into());
        }
        let stored: crate::corporate_expiry::NativeExpiryResolution = self.put_first(
            &record_id("resolved", &value.request_id)?,
            value,
            value.checked_at,
            u64::MAX,
        )?;
        if stored != *value {
            return Err("expiry completion conflicts with saved outcome".into());
        }
        Ok(())
    }

    pub fn completed_expiry(
        &self,
        id: &str,
    ) -> Result<Option<crate::corporate_expiry::NativeExpiryResolution>, String> {
        let value: Option<crate::corporate_expiry::NativeExpiryResolution> =
            self.get(&record_id("resolved", id)?)?;
        if let Some(value) = &value {
            let prepared: PreparedCorporateReserve = self
                .stage(id, "reserve")?
                .ok_or("completed expiry lost its reserve")?;
            value.validate(&prepared)?;
            if value.request_id != id || self.expiry_resolution(&prepared)?.as_ref() != Some(value)
            {
                return Err("completed expiry differs from saved canonical evidence".into());
            }
        }
        Ok(value)
    }

    pub fn cancellation(
        &self,
        id: &str,
    ) -> Result<Option<crate::native_lifecycle::LifecycleCommand>, String> {
        self.get(&record_id("cancel", id)?)
    }

    pub fn save_cancellation(
        &self,
        id: &str,
        command: &crate::native_lifecycle::LifecycleCommand,
    ) -> Result<crate::native_lifecycle::LifecycleCommand, String> {
        let intent = self
            .intent(id)?
            .ok_or("cancel has no saved corporate intent")?;
        let receipt: EdgeAdmissionReceipt = self
            .stage(id, "receipt")?
            .ok_or("cancel has no admitted order")?;
        let delivery: StoredCorporateDelivery = self
            .stage(id, "delivery")?
            .ok_or("cancel has no saved delivery")?;
        if delivery.delivery.manifest != receipt.manifest
            || oclob_core::application_crypto::SigningKey::from_bytes(&intent.signing_key)
                .verifying_key()
                .to_bytes()
                != receipt.manifest.signer
            || command.reason != defmi::application_settlement::ApplicationReleaseReason::Cancelled
        {
            return Err("cancel does not belong to the originally admitted corporate order".into());
        }
        command.verify(&receipt.manifest, command.issued_at)?;
        let saved: crate::native_lifecycle::LifecycleCommand = self.put_first(
            &record_id("cancel", id)?,
            command,
            command.issued_at,
            command.expires_at,
        )?;
        saved.verify(&receipt.manifest, saved.issued_at)?;
        Ok(saved)
    }

    pub fn save_stage<T: Serialize + DeserializeOwned>(
        &self,
        id: &str,
        stage: &str,
        body: &T,
        intent: &StoredCorporateIntent,
    ) -> Result<T, String> {
        if !matches!(
            stage,
            "reserve"
                | "admission"
                | "delivery"
                | "market-input"
                | "market"
                | "market-lifecycle-input"
                | "market-lifecycle"
        ) {
            return Err("unknown corporate submission stage".into());
        }
        let expires = if stage.starts_with("market-lifecycle") {
            u64::MAX
        } else {
            intent.expires_at
        };
        self.put_first(&record_id(stage, id)?, body, intent.accepted_at, expires)
    }

    pub fn save_receipt(
        &self,
        id: &str,
        receipt: &EdgeAdmissionReceipt,
        delivery: &StoredCorporateDelivery,
        cluster: &ClusterPublicConfig,
        intent: &StoredCorporateIntent,
    ) -> Result<EdgeAdmissionReceipt, String> {
        self.verify_receipt(receipt, delivery, cluster, intent.accepted_at)?;
        let stored = self.put_first(
            &record_id("receipt", id)?,
            receipt,
            intent.accepted_at,
            intent.expires_at,
        )?;
        self.verify_receipt(&stored, delivery, cluster, intent.accepted_at)?;
        Ok(stored)
    }

    pub fn save_reserved_witness(&self, prepared: &PreparedCorporateReserve) -> Result<(), String> {
        self.save_funding_witness(&prepared.facility_after)
    }

    pub fn save_funding_witness(&self, witness: &FacilityWitness) -> Result<(), String> {
        let commitments = witness.commitments()?;
        let id = format!(
            "funding:{}:{}",
            hex::encode(witness.facility_id),
            witness.sequence
        );
        let stored: FacilityWitness = self.put_first(&id, witness, 1, u64::MAX)?;
        if stored.facility_id != witness.facility_id
            || stored.sequence != witness.sequence
            || stored.commitments()? != commitments
        {
            return Err(
                "two different corporate funding witnesses name the same canonical generation"
                    .into(),
            );
        }
        Ok(())
    }

    pub fn reservations(&self) -> Result<Vec<PreparedCorporateReserve>, String> {
        let mut records = self.outbox.summaries()?;
        records.sort_by_key(|r| r.sequence);
        records
            .into_iter()
            .filter(|r| r.request_id.starts_with("reserve:"))
            .map(|r| {
                self.get(&r.request_id)?
                    .ok_or("saved reserve disappeared".into())
            })
            .collect()
    }

    /// Resolve one locally admitted reservation without exposing another
    /// participant's records. Claim keys may be issued only after the exact
    /// reserve and its market admission receipt are durable.
    pub fn admitted_reservation(
        &self,
        reservation_id: [u8; 32],
    ) -> Result<
        (
            PreparedCorporateReserve,
            oclob_settlement::pretrade::FinalizedReservation,
        ),
        String,
    > {
        let mut found = None;
        for summary in self.outbox.summaries()? {
            let Some(request_id) = summary.request_id.strip_prefix("reserve:") else {
                continue;
            };
            let prepared: PreparedCorporateReserve = self
                .get(&summary.request_id)?
                .ok_or("saved reserve disappeared")?;
            if prepared.request.mandate.hold_id != reservation_id {
                continue;
            }
            if found.is_some() {
                return Err("corporate journal contains duplicate reservation ownership".into());
            }
            let finalized = self
                .stage(request_id, "admission")?
                .ok_or("claim authorization reservation has no durable permit")?;
            let _: EdgeAdmissionReceipt = self
                .stage(request_id, "receipt")?
                .ok_or("claim authorization reservation was not admitted to the market")?;
            found = Some((prepared, finalized));
        }
        found.ok_or_else(|| "claim authorization reservation is not owned by this journal".into())
    }

    pub fn saved_claim_authorizations(
        &self,
        issue: &NativeClaimAuthorizationIssue,
        reservation_id: [u8; 32],
        expected_signer: [u8; 32],
    ) -> Result<Option<NativeParticipantClaimAuthorizations>, String> {
        let Some(stored): Option<StoredClaimAuthorizations> = self.get(
            &claim_authorization_record_id(reservation_id, issue.sequence_for(reservation_id)?),
        )?
        else {
            return Ok(None);
        };
        stored.public(issue, expected_signer).map(Some)
    }

    /// Persist both independently generated signer seeds before returning
    /// their public commitments. A racing retry adopts and validates the first
    /// encrypted record instead of returning newly generated keys.
    pub fn issue_claim_authorizations(
        &self,
        issue: &NativeClaimAuthorizationIssue,
        reservation_id: [u8; 32],
        now: u64,
        order_signer: &SigningKey,
    ) -> Result<NativeParticipantClaimAuthorizations, String> {
        if let Some(saved) = self.saved_claim_authorizations(
            issue,
            reservation_id,
            order_signer.verifying_key().to_bytes(),
        )? {
            return Ok(saved);
        }
        let proposed =
            StoredClaimAuthorizations::generate(issue, reservation_id, now, order_signer)?;
        let stored: StoredClaimAuthorizations = self.put_first(
            &claim_authorization_record_id(reservation_id, issue.sequence_for(reservation_id)?),
            &proposed,
            now,
            u64::MAX,
        )?;
        stored.public(issue, order_signer.verifying_key().to_bytes())
    }

    /// Restore only the signer whose opaque public commitment was already
    /// fixed in canonical claim state. Missing or conflicting custody fails;
    /// recovery never manufactures a replacement key.
    pub fn claim_authorization(&self, claim: &NoteClaim) -> Result<NoteClaimAuthorization, String> {
        claim.validate()?;
        let mut fingerprints = BTreeSet::new();
        let mut found = None;
        for summary in self.outbox.summaries()? {
            if !summary.request_id.starts_with("claim-authorization:") {
                continue;
            }
            let stored: StoredClaimAuthorizations = self
                .get(&summary.request_id)?
                .ok_or("stored claim authorization disappeared")?;
            stored.retained_public()?;
            for key in &stored.keys {
                if !fingerprints.insert(key.authorization.key_fingerprint) {
                    return Err("corporate journal reuses a claim authorization key".into());
                }
                if key.authorization.key_fingerprint != claim.authorization.key_fingerprint {
                    continue;
                }
                if found.is_some()
                    || key.recipient_commitment != claim.recipient_commitment
                    || key.authorization != claim.authorization
                {
                    return Err("canonical claim substituted its participant authorization".into());
                }
                found = Some(key.restore(stored.not_before, stored.not_after)?);
            }
        }
        found.ok_or_else(|| "canonical claim has no retained participant authorization".into())
    }

    pub fn claim_redemption(
        &self,
        claim: [u8; 32],
    ) -> Result<Option<defmi::claim_redemption::NoteClaimRedemption>, String> {
        self.get(&format!("redemption:{}", hex::encode(claim)))
    }

    pub fn save_claim_redemption(
        &self,
        value: &defmi::claim_redemption::NoteClaimRedemption,
    ) -> Result<defmi::claim_redemption::NoteClaimRedemption, String> {
        value.signing_message()?;
        self.put_first(
            &format!("redemption:{}", hex::encode(value.claim_id)),
            value,
            1,
            u64::MAX,
        )
    }

    pub fn latest_funding(
        &self,
        config: &CorporateNativeConfig,
    ) -> Result<CorporateNativeConfig, String> {
        let prefix = format!("funding:{}:", hex::encode(config.facility_id));
        let records = self.outbox.summaries()?;
        let latest = records
            .iter()
            .filter_map(|r| {
                r.request_id
                    .strip_prefix(&prefix)
                    .and_then(|n| n.parse::<u64>().ok())
                    .map(|sequence| (sequence, r))
            })
            .max_by_key(|(sequence, _)| *sequence);
        let mut next = config.clone();
        if let Some((sequence, record)) = latest {
            let witness: FacilityWitness = self
                .get(&record.request_id)?
                .ok_or("funding witness disappeared")?;
            if witness.facility_id != config.facility_id || witness.sequence != sequence {
                return Err("corporate funding witness index is inconsistent".into());
            }
            witness.commitments()?;
            next.facility_values = witness.values;
            next.facility_blindings = witness.blindings;
        }
        // prepare_reservation compares these openings with fresh canonical
        // commitments. A newer fill/release generation cannot pass as current.
        Ok(next)
    }

    pub fn verify_receipt(
        &self,
        receipt: &EdgeAdmissionReceipt,
        delivery: &StoredCorporateDelivery,
        cluster: &ClusterPublicConfig,
        original_time: u64,
    ) -> Result<(), String> {
        delivery
            .delivery
            .validate(cluster, original_time)
            .map_err(err)?;
        receipt.verify(cluster, original_time).map_err(err)?;
        if receipt.manifest != delivery.delivery.manifest {
            return Err("stored receipt belongs to another encrypted delivery".into());
        }
        for (party, share, key) in &delivery.delivery.deliveries {
            if receipt.order_share_digests[usize::from(*party)] != share.wire_digest()
                || receipt.capability_key_share_digests[usize::from(*party)] != key.wire_digest()
            {
                return Err("stored receipt does not acknowledge the persisted ciphertexts".into());
            }
        }
        Ok(())
    }

    fn get<T: DeserializeOwned>(&self, id: &str) -> Result<Option<T>, String> {
        let Some(summary) = self
            .outbox
            .summaries()?
            .into_iter()
            .find(|r| r.request_id == id)
        else {
            return Ok(None);
        };
        let bytes = self.outbox.signed_request(id, summary.request_digest)?;
        let record: BoundRecord<T> =
            serde_json::from_slice(&bytes).map_err(|_| "corporate stage record is malformed or uses legacy signing custody; explicit PQC migration is required")?;
        if record.version != 2 || record.context != self.context {
            return Err("corporate stage record has a legacy schema or belongs to another deployment; explicit migration is required".into());
        }
        Ok(Some(record.body))
    }

    pub(super) fn put_first<T: Serialize + DeserializeOwned>(
        &self,
        id: &str,
        body: &T,
        at: u64,
        expiry: u64,
    ) -> Result<T, String> {
        if let Some(stored) = self.get(id)? {
            return Ok(stored);
        }
        let bytes = serde_json::to_vec(&BoundRecord {
            version: 2,
            context: self.context,
            body,
        })
        .map_err(err)?;
        let result = self.outbox.enqueue_first_seen(id, &bytes, at, expiry);
        // Another process may have won with different random proof/encryption
        // bytes. Adopt its immutable record, never send our losing candidate.
        if let Some(stored) = self.get(id)? {
            return Ok(stored);
        }
        result?;
        Err("corporate stage was not durable after insertion".into())
    }
}
