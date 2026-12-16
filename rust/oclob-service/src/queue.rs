use super::*;

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct QueuedSubmissionEnvelope {
    pub(super) version: u16,
    pub(super) order_wire: Vec<u8>,
    pub(super) authority: OrderAuthority,
    pub(super) eligibility: AnonymousPresentation,
}

impl QueuedSubmissionEnvelope {
    pub(super) fn encode(
        order: &SecretOrder,
        authority: &OrderAuthority,
        eligibility: &AnonymousPresentation,
    ) -> Result<Vec<u8>, ServiceError> {
        let envelope = Self {
            version: QUEUED_SUBMISSION_VERSION,
            order_wire: order.to_secret_wire(),
            authority: authority.clone(),
            eligibility: eligibility.clone(),
        };
        serde_json::to_vec(&envelope).map_err(|error| ServiceError::Queue(error.to_string()))
    }

    pub(super) fn decode(
        bytes: &[u8],
    ) -> Result<(SecretOrder, OrderAuthority, AnonymousPresentation), String> {
        let envelope: Self = serde_json::from_slice(bytes)
            .map_err(|_| "queued submission envelope is malformed".to_string())?;
        if envelope.version != QUEUED_SUBMISSION_VERSION {
            return Err("queued submission version is unsupported".into());
        }
        let order = SecretOrder::from_secret_wire(&envelope.order_wire)
            .map_err(|error| error.to_string())?;
        if envelope.authority.commitment != order.commitment() {
            return Err("queued authority belongs to another order".into());
        }
        Ok((order, envelope.authority, envelope.eligibility))
    }
}

/// Crash-atomic, encrypted participant-side queue. It stores exact signed
/// request bytes, not a lossy reconstruction, and hands them only to the one
/// OCLOB coordinator path after quorum health is restored.
pub struct DurableOclobQueue {
    pub(super) outbox: CorporateOutbox,
    pub(super) defmi_network_id: String,
    pub(super) retry_after_seconds: u64,
}

impl DurableOclobQueue {
    pub fn open(
        path: impl Into<PathBuf>,
        passphrase: &[u8],
        defmi_network_id: impl Into<String>,
        max_entries: usize,
        retry_after_seconds: u64,
    ) -> Result<Self, ServiceError> {
        let defmi_network_id = defmi_network_id.into();
        if defmi_network_id.is_empty() || retry_after_seconds == 0 {
            return Err(ServiceError::Queue(
                "DeFMI network id and retry interval are required".into(),
            ));
        }
        let outbox = CorporateOutbox::new(
            path,
            passphrase,
            max_entries,
            DEFAULT_MAX_QUEUED_SUBMISSION_BYTES,
        )
        .map_err(ServiceError::Queue)?;
        outbox
            .initialize_if_missing()
            .map_err(ServiceError::Queue)?;
        Ok(Self {
            outbox,
            defmi_network_id,
            retry_after_seconds,
        })
    }

    pub fn enqueue(
        &self,
        order: &SecretOrder,
        authority: &OrderAuthority,
        eligibility: &AnonymousPresentation,
        accepted_at: u64,
    ) -> Result<QueuedSubmissionReceipt, ServiceError> {
        authority
            .verify(order, accepted_at)
            .map_err(|error| ServiceError::Order(error.to_string()))?;
        let request_id = order.commitment().hex();
        let signed_request = QueuedSubmissionEnvelope::encode(order, authority, eligibility)?;
        // The shared outbox binds this digest to the exact encrypted payload;
        // OCLOB's application domain is carried by the strict envelope version.
        let request_digest: Digest32 = Sha256::digest(&signed_request).into();
        let outcome = self
            .outbox
            .enqueue_first_seen(
                &request_id,
                &signed_request,
                accepted_at,
                order.expires_at(),
            )
            .map_err(ServiceError::Queue)?;
        let (sequence, already_present) = match outcome {
            EnqueueOutcome::Enqueued { sequence } => (sequence, false),
            EnqueueOutcome::AlreadyPresent { sequence } => (sequence, true),
        };
        Ok(QueuedSubmissionReceipt {
            request_id,
            request_digest,
            sequence,
            expires_at: order.expires_at(),
            already_present,
        })
    }

    pub fn pump(
        &self,
        service: &mut OclobService,
        now: u64,
        mpc_quorum_healthy: bool,
    ) -> Result<QueueWorkerResult, ServiceError> {
        self.pump_with(
            now,
            mpc_quorum_healthy,
            |order, authority, eligibility, now| service.submit(order, authority, eligibility, now),
        )
    }

    pub fn pump_with<A>(
        &self,
        now: u64,
        mpc_quorum_healthy: bool,
        execute: impl FnOnce(
            SecretOrder,
            OrderAuthority,
            AnonymousPresentation,
            u64,
        ) -> Result<OclobExecutionReceipt<A>, ServiceError>,
    ) -> Result<QueueWorkerResult<A>, ServiceError> {
        let action = self
            .outbox
            .claim_next(now, mpc_quorum_healthy, self.retry_after_seconds)
            .map_err(ServiceError::Queue)?;
        match action {
            None if mpc_quorum_healthy => Ok(QueueWorkerResult::Idle),
            None => Ok(QueueWorkerResult::WaitingForMpc),
            Some(QueueAction::Expire {
                request_id,
                request_digest,
            }) => {
                self.outbox
                    .record_pre_reserve_abort(&request_id, request_digest, now)
                    .map_err(ServiceError::Queue)?;
                Ok(QueueWorkerResult::Expired { request_id })
            }
            Some(QueueAction::Dispatch(claimed)) => self.dispatch_with(
                execute,
                claimed.request_id,
                claimed.request_digest,
                &claimed.signed_request,
                now,
            ),
        }
    }

    pub fn pump_cover_slot(
        &self,
        service: &mut OclobService,
        now: u64,
        mpc_quorum_healthy: bool,
        interval_seconds: u64,
    ) -> Result<QueueWorkerResult, ServiceError> {
        let slot = self
            .outbox
            .claim_cover_slot(
                now,
                mpc_quorum_healthy,
                self.retry_after_seconds,
                interval_seconds,
            )
            .map_err(ServiceError::Queue)?;
        let Some(slot) = slot else {
            return Ok(if mpc_quorum_healthy {
                QueueWorkerResult::Idle
            } else {
                QueueWorkerResult::WaitingForMpc
            });
        };
        match slot.action {
            CoverAction::Dummy => Ok(QueueWorkerResult::DummyCover {
                slot: slot.slot,
                due_at: slot.due_at,
            }),
            CoverAction::Expire {
                request_id,
                request_digest,
            } => {
                self.outbox
                    .record_pre_reserve_abort(&request_id, request_digest, now)
                    .map_err(ServiceError::Queue)?;
                Ok(QueueWorkerResult::Expired { request_id })
            }
            CoverAction::Real(claimed) => self.dispatch_claimed(
                service,
                claimed.request_id,
                claimed.request_digest,
                &claimed.signed_request,
                now,
            ),
        }
    }

    pub fn summaries(&self) -> Result<Vec<OutboxEntrySummary>, ServiceError> {
        self.outbox.summaries().map_err(ServiceError::Queue)
    }

    pub fn metrics(&self, now: u64) -> Result<OutboxMetrics, ServiceError> {
        self.outbox.metrics(now).map_err(ServiceError::Queue)
    }

    pub(super) fn dispatch_claimed(
        &self,
        service: &mut OclobService,
        request_id: String,
        request_digest: Digest32,
        signed_request: &[u8],
        now: u64,
    ) -> Result<QueueWorkerResult, ServiceError> {
        self.dispatch_with(
            |order, authority, eligibility, now| service.submit(order, authority, eligibility, now),
            request_id,
            request_digest,
            signed_request,
            now,
        )
    }

    pub(super) fn dispatch_with<A>(
        &self,
        execute: impl FnOnce(
            SecretOrder,
            OrderAuthority,
            AnonymousPresentation,
            u64,
        ) -> Result<OclobExecutionReceipt<A>, ServiceError>,
        request_id: String,
        request_digest: Digest32,
        signed_request: &[u8],
        now: u64,
    ) -> Result<QueueWorkerResult<A>, ServiceError> {
        let (order, authority, eligibility) = match QueuedSubmissionEnvelope::decode(signed_request)
        {
            Ok(decoded) => decoded,
            Err(reason) => {
                self.outbox
                    .mark_manual_review(&request_id, request_digest, now, &reason)
                    .map_err(ServiceError::Queue)?;
                return Ok(QueueWorkerResult::Rejected { request_id, reason });
            }
        };
        match execute(order, authority, eligibility, now) {
            Ok(receipt) => {
                let (transaction_digest, height) = canonical_result(&receipt);
                self.outbox
                    .record_settlement(
                        &request_id,
                        request_digest,
                        CanonicalReceipt {
                            defmi_network_id: self.defmi_network_id.clone(),
                            transaction_id: hex::encode(transaction_digest),
                            ledger_height: height,
                            request_digest,
                            finalized_at: now,
                        },
                    )
                    .map_err(ServiceError::Queue)?;
                Ok(QueueWorkerResult::Executed {
                    request_id,
                    receipt: Box::new(receipt),
                })
            }
            Err(ServiceError::CanonicalUncertain(reason)) => {
                self.outbox
                    .mark_manual_review(&request_id, request_digest, now, &reason)
                    .map_err(ServiceError::Queue)?;
                Ok(QueueWorkerResult::Rejected { request_id, reason })
            }
            Err(error) if error.retryable() => Ok(QueueWorkerResult::RetryableFailure {
                request_id,
                reason: error.to_string(),
            }),
            Err(error) => {
                let reason = error.to_string();
                self.outbox
                    .record_pre_reserve_abort(&request_id, request_digest, now)
                    .map_err(ServiceError::Queue)?;
                Ok(QueueWorkerResult::Rejected { request_id, reason })
            }
        }
    }
}
