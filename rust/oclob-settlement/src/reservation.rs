use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SettlementStateSnapshot {
    pub securities_root: Digest32,
    pub cash_root: Digest32,
    pub reservation_root: Digest32,
    pub height: u64,
}

/// Private participant view returned only by an authenticated corporate
/// module. It is deliberately separate from the public order-book snapshot.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ParticipantPortfolio {
    pub securities: u64,
    pub cash: u64,
    pub reserved_securities: u64,
    pub reserved_cash: u64,
    pub available_securities: u64,
    pub available_cash: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationKind {
    Cash,
    Securities,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReservationStatus {
    Active,
    Consumed,
    Released,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReservationReceipt {
    pub reservation_id: Digest32,
    pub order_commitment: Digest32,
    pub kind: ReservationKind,
    pub reserved: u64,
    pub state_root: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
    /// Set only when the reservation itself was authorized as a threshold
    /// zkPI and accepted by a canonical Avalanche DeFMI transition.
    pub zkpi_digest: Option<Digest32>,
    pub instruction_nullifier: Option<Digest32>,
    pub proof_digest: Option<Digest32>,
    pub avalanche_transaction_id: Option<String>,
    pub avalanche_block_id: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReservationReleaseReceipt {
    pub order_commitment: Digest32,
    pub before_root: Digest32,
    pub after_root: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReservationBatchReleaseReceipt {
    pub order_commitments: Vec<Digest32>,
    pub before_root: Digest32,
    pub after_root: Digest32,
    pub canonical_receipt_digest: Digest32,
    pub canonical_height: u64,
}

#[derive(Clone)]
pub(super) struct ReservationRecord {
    pub(super) reservation_id: Digest32,
    pub(super) order_commitment: Digest32,
    pub(super) participant_handle: Digest32,
    pub(super) entity_nullifier: Digest32,
    pub(super) market_id: String,
    pub(super) kind: ReservationKind,
    pub(super) limit_price: u64,
    pub(super) time_in_force: TimeInForce,
    pub(super) original_quantity: u64,
    pub(super) remaining_quantity: u64,
    pub(super) max_fee: u64,
    pub(super) expires_at: u64,
    pub(super) reserved: u64,
    pub(super) remaining: u64,
    pub(super) reserve_commitment: RistrettoPoint,
    pub(super) status: ReservationStatus,
}

#[derive(Clone, Default)]
pub(super) struct ReservationBook {
    pub(super) capacities: BTreeMap<(Digest32, u8), u64>,
    pub(super) participant_entities: BTreeMap<Digest32, Digest32>,
    pub(super) entity_participants: BTreeMap<Digest32, Digest32>,
    pub(super) records: BTreeMap<Digest32, ReservationRecord>,
}

impl ReservationBook {
    pub(super) fn bind_participant(
        &mut self,
        participant: Digest32,
        entity: Digest32,
        cash: u64,
        securities: u64,
    ) -> Result<(), SettlementError> {
        if participant == [0; 32] || entity == [0; 32] {
            return Err(SettlementError::Reservation(
                "participant and DeKYX entity identifiers are required".into(),
            ));
        }
        if self
            .participant_entities
            .get(&participant)
            .is_some_and(|existing| existing != &entity)
            || self
                .entity_participants
                .get(&entity)
                .is_some_and(|existing| existing != &participant)
        {
            return Err(SettlementError::Reservation(
                "one participant handle and one DeKYX entity must remain one-to-one".into(),
            ));
        }
        self.participant_entities.insert(participant, entity);
        self.entity_participants.insert(entity, participant);
        self.capacities.insert((entity, 1), cash);
        self.capacities.insert((entity, 2), securities);
        Ok(())
    }

    pub(super) fn refresh_capacity(
        &mut self,
        participant: Digest32,
        cash: u64,
        securities: u64,
    ) -> Result<(), SettlementError> {
        let entity = self
            .participant_entities
            .get(&participant)
            .copied()
            .ok_or_else(|| {
                SettlementError::Reservation("participant has no DeKYX binding".into())
            })?;
        self.capacities.insert((entity, 1), cash);
        self.capacities.insert((entity, 2), securities);
        Ok(())
    }

    pub(super) fn reserved_for(
        &self,
        participant: Digest32,
        kind: ReservationKind,
    ) -> Result<u64, SettlementError> {
        self.records
            .values()
            .filter(|record| {
                record.participant_handle == participant
                    && record.kind == kind
                    && record.status == ReservationStatus::Active
            })
            .try_fold(0_u64, |total, record| total.checked_add(record.remaining))
            .ok_or_else(|| SettlementError::Reservation("reservation sum overflowed".into()))
    }

    pub(super) fn reserve<O: SettlementOrderView + ?Sized>(
        &mut self,
        order: &O,
        reserve_commitment: RistrettoPoint,
    ) -> Result<ReservationReceipt, SettlementError> {
        if reserve_commitment == RistrettoPoint::default() {
            return Err(SettlementError::Reservation(
                "reservation commitment is the identity point".into(),
            ));
        }
        if self
            .participant_entities
            .get(&order.settlement_participant_handle())
            != Some(&order.settlement_dekyx_nullifier())
        {
            return Err(SettlementError::Reservation(
                "order participant is not bound to the presented DeKYX entity".into(),
            ));
        }
        let id = order.settlement_reservation_id();
        if self.records.contains_key(&id)
            || self
                .records
                .values()
                .any(|record| record.order_commitment == order.settlement_commitment().0)
        {
            return Err(SettlementError::Reservation(
                "reservation id or order commitment was already used".into(),
            ));
        }
        let kind = match order.settlement_side() {
            Side::Buy => ReservationKind::Cash,
            Side::Sell => ReservationKind::Securities,
        };
        let kind_tag = reservation_kind_tag(kind);
        let capacity = self
            .capacities
            .get(&(order.settlement_dekyx_nullifier(), kind_tag))
            .copied()
            .ok_or_else(|| {
                SettlementError::Reservation("entity has no canonical capacity".into())
            })?;
        let in_use = self
            .records
            .values()
            .filter(|record| {
                record.entity_nullifier == order.settlement_dekyx_nullifier()
                    && record.kind == kind
                    && record.status == ReservationStatus::Active
            })
            .try_fold(0_u64, |total, record| total.checked_add(record.remaining))
            .ok_or_else(|| SettlementError::Reservation("reservation sum overflowed".into()))?;
        if in_use
            .checked_add(order.settlement_reservation_limit())
            .is_none_or(|total| total > capacity)
        {
            return Err(SettlementError::Reservation(
                "the entity-wide cash, inventory, or guarantee capacity is exceeded".into(),
            ));
        }
        let record = ReservationRecord {
            reservation_id: id,
            order_commitment: order.settlement_commitment().0,
            participant_handle: order.settlement_participant_handle(),
            entity_nullifier: order.settlement_dekyx_nullifier(),
            market_id: order.settlement_market_id().to_owned(),
            kind,
            limit_price: order.settlement_limit_price(),
            time_in_force: order.settlement_time_in_force(),
            original_quantity: order.settlement_quantity(),
            remaining_quantity: order.settlement_quantity(),
            max_fee: order.settlement_max_fee(),
            expires_at: order.settlement_expires_at(),
            reserved: order.settlement_reservation_limit(),
            remaining: order.settlement_reservation_limit(),
            reserve_commitment,
            status: ReservationStatus::Active,
        };
        self.records.insert(id, record);
        Ok(ReservationReceipt {
            reservation_id: id,
            order_commitment: order.settlement_commitment().0,
            kind,
            reserved: order.settlement_reservation_limit(),
            state_root: self.root(),
            canonical_receipt_digest: [0; 32],
            canonical_height: 0,
            zkpi_digest: None,
            instruction_nullifier: None,
            proof_digest: None,
            avalanche_transaction_id: None,
            avalanche_block_id: None,
        })
    }

    pub(super) fn validate_active_order<O: SettlementOrderView + ?Sized>(
        &self,
        order: &O,
    ) -> Result<(), SettlementError> {
        let record_id = self
            .record_id_for(order.settlement_commitment().0)
            .ok_or_else(|| SettlementError::Reservation("reservation is absent".into()))?;
        let record = self
            .records
            .get(&record_id)
            .ok_or_else(|| SettlementError::Reservation("reservation is absent".into()))?;
        let expected_kind = match order.settlement_side() {
            Side::Buy => ReservationKind::Cash,
            Side::Sell => ReservationKind::Securities,
        };
        if record.reservation_id != order.settlement_reservation_id()
            || record.order_commitment != order.settlement_commitment().0
            || record.participant_handle != order.settlement_participant_handle()
            || record.entity_nullifier != order.settlement_dekyx_nullifier()
            || record.market_id != order.settlement_market_id()
            || record.kind != expected_kind
            || record.limit_price != order.settlement_limit_price()
            || record.time_in_force != order.settlement_time_in_force()
            || record.original_quantity != order.settlement_quantity()
            || record.remaining_quantity != order.settlement_quantity()
            || record.max_fee != order.settlement_max_fee()
            || record.expires_at != order.settlement_expires_at()
            || record.reserved != order.settlement_reservation_limit()
            || record.remaining != order.settlement_reservation_limit()
            || record.status != ReservationStatus::Active
        {
            return Err(SettlementError::Reservation(
                "reservation candidate does not match the admitted order".into(),
            ));
        }
        Ok(())
    }

    pub(super) fn consume_fill(
        &mut self,
        fill: &PublicFill,
        market_id: &str,
        now: u64,
    ) -> Result<ConsumedFill, SettlementError> {
        let cash = fill
            .price
            .checked_mul(fill.quantity)
            .ok_or_else(|| SettlementError::Reservation("cash fill overflowed".into()))?;
        let maker_id = self
            .record_id_for(fill.maker_order.0)
            .ok_or_else(|| SettlementError::Reservation("maker reservation is absent".into()))?;
        let taker_id = self
            .record_id_for(fill.taker_order.0)
            .ok_or_else(|| SettlementError::Reservation("taker reservation is absent".into()))?;
        if maker_id == taker_id {
            return Err(SettlementError::Reservation(
                "maker and taker cannot consume the same reservation".into(),
            ));
        }
        let maker = self.records.get(&maker_id).expect("looked up maker");
        let taker = self.records.get(&taker_id).expect("looked up taker");
        if maker.kind == taker.kind {
            return Err(SettlementError::Reservation(
                "a fill must join one cash reservation and one inventory reservation".into(),
            ));
        }
        if maker.market_id != market_id || taker.market_id != market_id {
            return Err(SettlementError::Reservation(
                "a fill cannot cross reservations from another market".into(),
            ));
        }
        if maker.expires_at < now || taker.expires_at < now {
            return Err(SettlementError::Reservation(
                "an expired reservation cannot be filled".into(),
            ));
        }
        if fill.quantity > maker.remaining_quantity || fill.quantity > taker.remaining_quantity {
            return Err(SettlementError::Reservation(
                "fill quantity exceeds an order remainder".into(),
            ));
        }
        for record in [maker, taker] {
            let respects_limit = match record.kind {
                ReservationKind::Cash => fill.price <= record.limit_price,
                ReservationKind::Securities => fill.price >= record.limit_price,
            };
            if !respects_limit {
                return Err(SettlementError::Reservation(
                    "fill price violates a committed order limit".into(),
                ));
            }
        }
        let maker_required = match maker.kind {
            ReservationKind::Cash => cash,
            ReservationKind::Securities => fill.quantity,
        };
        let taker_required = match taker.kind {
            ReservationKind::Cash => cash,
            ReservationKind::Securities => fill.quantity,
        };
        if maker.status != ReservationStatus::Active || maker.remaining < maker_required {
            return Err(SettlementError::Reservation(
                "maker reservation cannot cover the fill".into(),
            ));
        }
        if taker.status != ReservationStatus::Active || taker.remaining < taker_required {
            return Err(SettlementError::Reservation(
                "taker reservation cannot cover the fill".into(),
            ));
        }
        let (seller_handle, buyer_handle) = match maker.kind {
            ReservationKind::Securities => (maker.participant_handle, taker.participant_handle),
            ReservationKind::Cash => (taker.participant_handle, maker.participant_handle),
        };
        let maker_kind = maker.kind;
        let maker_reserve_commitment = maker.reserve_commitment;
        let taker_reserve_commitment = taker.reserve_commitment;

        let maker = self.records.get_mut(&maker_id).expect("looked up maker");
        consume_record(maker, maker_required, fill.quantity)?;
        let maker_remaining = maker.remaining;
        let taker = self.records.get_mut(&taker_id).expect("looked up taker");
        consume_record(taker, taker_required, fill.quantity)?;
        Ok(ConsumedFill {
            maker_reservation_id: maker_id,
            taker_reservation_id: taker_id,
            maker_kind,
            maker_reserve_commitment,
            taker_reserve_commitment,
            maker_remaining,
            taker_remaining: taker.remaining,
            seller_handle,
            buyer_handle,
        })
    }

    pub(super) fn apply_collaborative_remainders(
        &mut self,
        consumed: ConsumedFill,
        securities_remainder: RistrettoPoint,
        cash_remainder: RistrettoPoint,
        maker_pool_remainder: RistrettoPoint,
    ) -> Result<(), SettlementError> {
        let (maker_remainder, taker_remainder) = match consumed.maker_kind {
            ReservationKind::Securities => (maker_pool_remainder, cash_remainder),
            ReservationKind::Cash => (maker_pool_remainder, securities_remainder),
        };
        let maker = self
            .records
            .get_mut(&consumed.maker_reservation_id)
            .ok_or_else(|| SettlementError::Reservation("maker reservation disappeared".into()))?;
        maker.reserve_commitment = maker_remainder;
        let taker = self
            .records
            .get_mut(&consumed.taker_reservation_id)
            .ok_or_else(|| SettlementError::Reservation("taker reservation disappeared".into()))?;
        taker.reserve_commitment = taker_remainder;
        Ok(())
    }

    pub(super) fn reconcile_arriving<O: SettlementOrderView + ?Sized>(
        &mut self,
        order: &O,
        remaining_quantity: u64,
    ) -> Result<u64, SettlementError> {
        let id = self
            .record_id_for(order.settlement_commitment().0)
            .ok_or_else(|| SettlementError::Reservation("taker reservation is absent".into()))?;
        let required = if remaining_quantity == 0
            || order.settlement_time_in_force() == TimeInForce::ImmediateOrCancel
        {
            0
        } else {
            match order.settlement_side() {
                Side::Buy => order
                    .settlement_limit_price()
                    .checked_mul(remaining_quantity)
                    .and_then(|value| value.checked_add(order.settlement_max_fee()))
                    .ok_or_else(|| {
                        SettlementError::Reservation("remaining cash reservation overflowed".into())
                    })?,
                Side::Sell => remaining_quantity,
            }
        };
        let record = self.records.get_mut(&id).expect("looked up reservation");
        if remaining_quantity != record.remaining_quantity {
            return Err(SettlementError::Reservation(
                "reported arriving remainder differs from consumed fills".into(),
            ));
        }
        if record.remaining < required {
            return Err(SettlementError::Reservation(
                "remaining order is not covered by its reservation".into(),
            ));
        }
        let unused = record.remaining.saturating_sub(required);
        record.remaining = required;
        record.remaining_quantity = if required > 0 { remaining_quantity } else { 0 };
        record.status = if required > 0 {
            ReservationStatus::Active
        } else if unused > 0 {
            ReservationStatus::Released
        } else {
            ReservationStatus::Consumed
        };
        Ok(required)
    }

    /// Finalize the arriving reservation using only canonical reservation
    /// state. The MPC circuit has already applied every fill cumulatively, so
    /// no opened order body is needed after matching.
    pub(super) fn reconcile_arriving_collaborative(
        &mut self,
        order_commitment: Digest32,
        remaining_quantity: u64,
    ) -> Result<u64, SettlementError> {
        let id = self
            .record_id_for(order_commitment)
            .ok_or_else(|| SettlementError::Reservation("taker reservation is absent".into()))?;
        let record = self.records.get_mut(&id).expect("looked up reservation");
        if remaining_quantity != record.remaining_quantity {
            return Err(SettlementError::Reservation(
                "reported arriving remainder differs from consumed fills".into(),
            ));
        }
        if remaining_quantity == 0 || record.time_in_force == TimeInForce::ImmediateOrCancel {
            record.remaining = 0;
            record.remaining_quantity = 0;
            record.status = if remaining_quantity == 0 {
                ReservationStatus::Consumed
            } else {
                ReservationStatus::Released
            };
            return Ok(0);
        }
        record.status = ReservationStatus::Active;
        Ok(record.remaining)
    }

    pub(super) fn record_id_for(&self, commitment: Digest32) -> Option<Digest32> {
        self.records
            .values()
            .find(|record| record.order_commitment == commitment)
            .map(|record| record.reservation_id)
    }

    pub(super) fn release_order(&mut self, commitment: Digest32) -> Result<(), SettlementError> {
        let id = self
            .record_id_for(commitment)
            .ok_or_else(|| SettlementError::Reservation("reservation is absent".into()))?;
        let record = self.records.get_mut(&id).expect("looked up reservation");
        if record.status != ReservationStatus::Active {
            return Err(SettlementError::Reservation(
                "reservation is already terminal".into(),
            ));
        }
        record.remaining = 0;
        record.remaining_quantity = 0;
        record.status = ReservationStatus::Released;
        Ok(())
    }

    pub(super) fn root(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(b"OCLOB:DEFMI-RESERVATIONS:v3");
        for ((entity, kind), capacity) in &self.capacities {
            hash.update(entity);
            hash.update([*kind]);
            hash.update(capacity.to_be_bytes());
        }
        for (participant, entity) in &self.participant_entities {
            hash.update(participant);
            hash.update(entity);
        }
        for record in self.records.values() {
            hash.update(record.reservation_id);
            hash.update(record.order_commitment);
            hash.update(record.participant_handle);
            hash.update(record.entity_nullifier);
            hash.update((record.market_id.len() as u64).to_be_bytes());
            hash.update(record.market_id.as_bytes());
            hash.update([reservation_kind_tag(record.kind)]);
            hash.update(record.limit_price.to_be_bytes());
            hash.update([time_in_force_tag(record.time_in_force)]);
            hash.update(record.original_quantity.to_be_bytes());
            hash.update(record.remaining_quantity.to_be_bytes());
            hash.update(record.max_fee.to_be_bytes());
            hash.update(record.expires_at.to_be_bytes());
            hash.update(record.reserved.to_be_bytes());
            hash.update(record.remaining.to_be_bytes());
            hash.update(record.reserve_commitment.compress().as_bytes());
            hash.update([reservation_status_tag(record.status)]);
        }
        hash.finalize().into()
    }
}

pub(super) fn consume_record(
    record: &mut ReservationRecord,
    spent: u64,
    filled_quantity: u64,
) -> Result<(), SettlementError> {
    let remaining_after_spend = record
        .remaining
        .checked_sub(spent)
        .ok_or_else(|| SettlementError::Reservation("reservation cannot cover the fill".into()))?;
    let remaining_quantity = record
        .remaining_quantity
        .checked_sub(filled_quantity)
        .ok_or_else(|| SettlementError::Reservation("fill exceeds the order remainder".into()))?;
    let required = if remaining_quantity == 0 {
        0
    } else {
        match record.kind {
            ReservationKind::Cash => record
                .limit_price
                .checked_mul(remaining_quantity)
                .and_then(|value| value.checked_add(record.max_fee))
                .ok_or_else(|| {
                    SettlementError::Reservation("remaining cash reservation overflowed".into())
                })?,
            ReservationKind::Securities => remaining_quantity,
        }
    };
    if remaining_after_spend < required {
        return Err(SettlementError::Reservation(
            "reservation no longer covers the committed order remainder".into(),
        ));
    }
    record.remaining_quantity = remaining_quantity;
    record.remaining = required;
    record.status = if remaining_quantity == 0 {
        ReservationStatus::Consumed
    } else {
        ReservationStatus::Active
    };
    Ok(())
}

#[derive(Clone, Copy)]
pub(super) struct ConsumedFill {
    pub(super) maker_reservation_id: Digest32,
    pub(super) taker_reservation_id: Digest32,
    pub(super) maker_kind: ReservationKind,
    pub(super) maker_reserve_commitment: RistrettoPoint,
    pub(super) taker_reserve_commitment: RistrettoPoint,
    pub(super) maker_remaining: u64,
    pub(super) taker_remaining: u64,
    pub(super) seller_handle: Digest32,
    pub(super) buyer_handle: Digest32,
}

#[derive(Clone, Copy)]
pub(super) struct ConfidentialBalance {
    pub(super) value: u64,
    pub(super) commitment: RistrettoPoint,
    pub(super) opening: Option<Scalar>,
}

impl ConfidentialBalance {
    pub(super) fn opened(key: &Pedersen, value: u64, opening: Scalar) -> Self {
        Self {
            value,
            commitment: key.commit_u64(value, &opening),
            opening: Some(opening),
        }
    }

    pub(super) fn commitment_only(value: u64, commitment: RistrettoPoint) -> Self {
        Self {
            value,
            commitment,
            opening: None,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) struct ParticipantBalances {
    pub(super) handle: Handle,
    pub(super) securities: ConfidentialBalance,
    pub(super) cash: ConfidentialBalance,
}
