use super::*;

/// The smallest private input frame consumed by the matching circuit.
/// Deliberately has neither `Debug` nor serialization.
pub struct PrivateMatchInput {
    pub resting_side: Side,
    pub resting_price: u64,
    pub resting_quantity: u64,
    pub arriving_side: Side,
    pub arriving_price: u64,
    pub arriving_quantity: u64,
}

pub const MAX_MATCH_SLOTS: usize = 8;

/// Price-time ordered secret state for one fixed-shape MPC transition.
/// Individual resting quantities and ownership remain outside public receipts.
pub struct PrivateMatchBatch {
    pub resting: Vec<PrivateRestingInput>,
    pub arriving_side: Side,
    pub arriving_price: u64,
    pub arriving_quantity: u64,
    pub arriving_can_rest: bool,
}

pub struct PrivateRestingInput {
    pub commitment: OrderCommitment,
    pub side: Side,
    pub price: u64,
    pub quantity: u64,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcSlotResult {
    pub matched: bool,
    pub trade_price: u64,
    pub trade_quantity: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcPriceLevel {
    pub side: Side,
    pub price: u64,
    pub quantity: u64,
}

/// Exact public L2 data, canonical bids-descending then asks-ascending.
/// No source-order position, owner or per-order quantity is encoded here.
pub fn validate_public_levels(levels: &[MpcPriceLevel]) -> Result<(), String> {
    if levels.len() > MAX_MATCH_SLOTS + 1 {
        return Err("public depth exceeds circuit capacity".into());
    }
    let mut previous: Option<(u8, u64)> = None;
    for level in levels {
        if level.price == 0
            || level.price > u64::from(u32::MAX)
            || level.quantity == 0
            || level.quantity > u64::from(u32::MAX) * (MAX_MATCH_SLOTS as u64 + 1)
        {
            return Err("public depth is outside circuit bounds".into());
        }
        let key = (
            level.side.wire(),
            if level.side == Side::Buy {
                u64::MAX - level.price
            } else {
                level.price
            },
        );
        if previous.is_some_and(|p| p >= key) {
            return Err("public depth has duplicate or unordered levels".into());
        }
        previous = Some(key);
    }
    Ok(())
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcBatchResult {
    pub slots: Vec<MpcSlotResult>,
    pub arriving_remaining: u64,
    /// Absent only in historical/reference records. Native publication
    /// requires an explicit depth, including Some(empty) for an empty book.
    #[serde(default)]
    pub public_levels: Option<Vec<MpcPriceLevel>>,
}

/// A cancellation uses the same ordered confidential command stream as an
/// order. It deliberately cannot be formatted or serialized in plaintext.
#[derive(Clone)]
pub struct SecretCancellation {
    pub(super) target: OrderCommitment,
    pub(super) secret: Digest32,
    pub(super) nonce: Digest32,
    pub(super) salt: Digest32,
}

impl SecretCancellation {
    pub fn new(
        target: OrderCommitment,
        secret: Digest32,
        nonce: Digest32,
        salt: Digest32,
    ) -> Result<Self, OrderError> {
        if target.0 == [0; 32] || secret == [0; 32] || nonce == [0; 32] || salt == [0; 32] {
            return Err(OrderError::Invalid("cancellation fields are required"));
        }
        Ok(Self {
            target,
            secret,
            nonce,
            salt,
        })
    }

    pub const fn target(&self) -> OrderCommitment {
        self.target
    }

    pub fn commitment(&self) -> OrderCommitment {
        let mut hash = Sha256::new();
        hash.update(CANCELLATION_COMMITMENT_DOMAIN);
        hash.update(self.salt);
        hash.update(self.target.0);
        hash.update(self.secret);
        hash.update(self.nonce);
        OrderCommitment(hash.finalize().into())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MpcMatchResult {
    pub matched: bool,
    pub trade_price: u64,
    pub trade_quantity: u64,
    pub resting_remaining: u64,
    pub arriving_remaining: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicFill {
    pub maker_order: OrderCommitment,
    pub taker_order: OrderCommitment,
    pub price: u64,
    pub quantity: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicLevel {
    pub side: Side,
    pub price: u64,
    pub quantity: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicBookSnapshot {
    pub market_id: String,
    pub sequence: u64,
    pub levels: Vec<PublicLevel>,
    pub state_root: Digest32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BookTransition {
    pub sequence: u64,
    pub private_before_root: Digest32,
    pub private_after_root: Digest32,
    pub public_before_root: Digest32,
    pub public_after: PublicBookSnapshot,
    pub fill: Option<PublicFill>,
    pub fills: Vec<PublicFill>,
    pub arriving_remaining: u64,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CancellationTransition {
    pub sequence: u64,
    pub cancellation_commitment: OrderCommitment,
    pub target_commitment: OrderCommitment,
    pub released_quantity: u64,
    pub private_before_root: Digest32,
    pub private_after_root: Digest32,
    pub public_before_root: Digest32,
    pub public_after: PublicBookSnapshot,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExpiryTransition {
    pub sequence: u64,
    pub expiry_commitment: OrderCommitment,
    pub cutoff: u64,
    pub expired_orders: Vec<OrderCommitment>,
    pub released_quantity: u64,
    pub private_before_root: Digest32,
    pub private_after_root: Digest32,
    pub public_before_root: Digest32,
    pub public_after: PublicBookSnapshot,
}

#[derive(Clone)]
pub(super) struct RestingOrder {
    pub(super) secret: SecretOrder,
    pub(super) authority: OrderAuthority,
    pub(super) remaining: u64,
    pub(super) sequence: u64,
}

#[derive(Clone)]
pub struct PrivateBook {
    pub(super) market_id: String,
    pub(super) sequence: u64,
    pub(super) bids: BTreeMap<u64, VecDeque<RestingOrder>>,
    pub(super) asks: BTreeMap<u64, VecDeque<RestingOrder>>,
    pub(super) admitted: BTreeSet<OrderCommitment>,
}

impl PrivateBook {
    pub fn new(market_id: impl Into<String>) -> Result<Self, OrderError> {
        let market_id = market_id.into();
        if market_id.is_empty() || market_id.len() > 64 {
            return Err(OrderError::Invalid("market id must contain 1-64 bytes"));
        }
        Ok(Self {
            market_id,
            sequence: 0,
            bids: BTreeMap::new(),
            asks: BTreeMap::new(),
            admitted: BTreeSet::new(),
        })
    }

    pub fn insert_resting(
        &mut self,
        order: SecretOrder,
        authority: OrderAuthority,
        certificate_sequence: u64,
        now: u64,
    ) -> Result<(), OrderError> {
        authority.verify(&order, now)?;
        self.check_admission(&order, authority.commitment, certificate_sequence)?;
        if order.time_in_force() != TimeInForce::GoodTilCancelled {
            return Err(OrderError::Invalid("only GTC orders can rest"));
        }
        let commitment = authority.commitment;
        self.insert_record(RestingOrder {
            remaining: order.quantity(),
            secret: order,
            authority,
            sequence: certificate_sequence,
        });
        self.admitted.insert(commitment);
        self.sequence = certificate_sequence;
        Ok(())
    }

    pub fn private_match_input(
        &self,
        arriving: &SecretOrder,
    ) -> Result<Option<PrivateMatchInput>, OrderError> {
        if arriving.market_id() != self.market_id {
            return Err(OrderError::WrongMarket);
        }
        Ok(self
            .best_opposite(arriving)
            .map(|resting| PrivateMatchInput {
                resting_side: resting.secret.side(),
                resting_price: resting.secret.limit_price(),
                resting_quantity: resting.remaining,
                arriving_side: arriving.side(),
                arriving_price: arriving.limit_price(),
                arriving_quantity: arriving.quantity(),
            }))
    }

    pub fn private_match_batch(
        &self,
        arriving: &SecretOrder,
        now: u64,
    ) -> Result<PrivateMatchBatch, OrderError> {
        if arriving.market_id() != self.market_id {
            return Err(OrderError::WrongMarket);
        }
        let ordered = match arriving.side() {
            Side::Buy => self
                .asks
                .values()
                .flat_map(|queue| queue.iter())
                .collect::<Vec<_>>(),
            Side::Sell => self
                .bids
                .iter()
                .rev()
                .flat_map(|(_, queue)| queue.iter())
                .collect::<Vec<_>>(),
        };
        let resting = ordered
            .into_iter()
            .filter(|order| order.secret.expires_at() >= now)
            .take(MAX_MATCH_SLOTS)
            .map(|order| PrivateRestingInput {
                commitment: order.authority.commitment,
                side: order.secret.side(),
                price: order.secret.limit_price(),
                quantity: order.remaining,
            })
            .collect();
        Ok(PrivateMatchBatch {
            resting,
            arriving_side: arriving.side(),
            arriving_price: arriving.limit_price(),
            arriving_quantity: arriving.quantity(),
            arriving_can_rest: arriving.time_in_force() == TimeInForce::GoodTilCancelled,
        })
    }

    pub fn exceeds_fixed_match_capacity(&self, arriving: &SecretOrder, now: u64) -> bool {
        let ordered = match arriving.side() {
            Side::Buy => self
                .asks
                .values()
                .flat_map(|queue| queue.iter())
                .collect::<Vec<_>>(),
            Side::Sell => self
                .bids
                .iter()
                .rev()
                .flat_map(|(_, queue)| queue.iter())
                .collect::<Vec<_>>(),
        };
        let mut remaining = arriving.quantity();
        let mut matches = 0_usize;
        for resting in ordered
            .into_iter()
            .filter(|order| order.secret.expires_at() >= now)
        {
            let crossed = match arriving.side() {
                Side::Buy => arriving.limit_price() >= resting.secret.limit_price(),
                Side::Sell => arriving.limit_price() <= resting.secret.limit_price(),
            };
            if !crossed || remaining == 0 {
                break;
            }
            remaining -= remaining.min(resting.remaining);
            matches += 1;
            if matches > MAX_MATCH_SLOTS {
                return true;
            }
        }
        false
    }

    pub fn apply_mpc_result(
        &mut self,
        arriving: SecretOrder,
        authority: OrderAuthority,
        certificate_sequence: u64,
        now: u64,
        result: MpcMatchResult,
    ) -> Result<BookTransition, OrderError> {
        authority.verify(&arriving, now)?;
        self.check_admission(&arriving, authority.commitment, certificate_sequence)?;
        let private_before_root = self.private_root();
        let public_before_root = self.public_snapshot().state_root;
        let expected = self.expected_result(&arriving);
        if result != expected {
            return Err(OrderError::InvalidMpcResult);
        }
        let arriving_commitment = authority.commitment;

        let fill = if result.matched {
            let resting = self
                .best_opposite_mut(&arriving)
                .ok_or(OrderError::InvalidMpcResult)?;
            let maker_order = resting.authority.commitment;
            if result.resting_remaining == 0 {
                self.remove_best(&arriving);
            } else {
                let resting = self
                    .best_opposite_mut(&arriving)
                    .ok_or(OrderError::InvalidMpcResult)?;
                resting.remaining = result.resting_remaining;
            }
            Some(PublicFill {
                maker_order,
                taker_order: arriving_commitment,
                price: result.trade_price,
                quantity: result.trade_quantity,
            })
        } else {
            None
        };
        let fills = fill.iter().cloned().collect();

        if result.arriving_remaining > 0
            && arriving.time_in_force() == TimeInForce::GoodTilCancelled
        {
            self.insert_record(RestingOrder {
                remaining: result.arriving_remaining,
                secret: arriving,
                authority,
                sequence: certificate_sequence,
            });
        }
        self.admitted.insert(arriving_commitment);
        self.sequence = certificate_sequence;
        let public_after = self.public_snapshot();
        Ok(BookTransition {
            sequence: certificate_sequence,
            private_before_root,
            private_after_root: self.private_root(),
            public_before_root,
            public_after,
            fill,
            fills,
            arriving_remaining: result.arriving_remaining,
        })
    }

    pub fn apply_mpc_batch_result(
        &mut self,
        arriving: SecretOrder,
        authority: OrderAuthority,
        certificate_sequence: u64,
        now: u64,
        result: MpcBatchResult,
    ) -> Result<BookTransition, OrderError> {
        authority.verify(&arriving, now)?;
        self.check_admission(&arriving, authority.commitment, certificate_sequence)?;
        let batch = self.private_match_batch(&arriving, now)?;
        let expected = expected_batch(&batch);
        if result != expected {
            return Err(OrderError::InvalidMpcResult);
        }
        let private_before_root = self.private_root();
        let public_before_root = self.public_snapshot().state_root;
        let mut fills = Vec::new();
        for (resting, slot) in batch.resting.iter().zip(&result.slots) {
            if slot.matched {
                let resting_remaining = resting
                    .quantity
                    .checked_sub(slot.trade_quantity)
                    .ok_or(OrderError::InvalidMpcResult)?;
                update_remainder(
                    &mut self.bids,
                    &mut self.asks,
                    resting.commitment,
                    resting_remaining,
                )?;
                fills.push(PublicFill {
                    maker_order: resting.commitment,
                    taker_order: authority.commitment,
                    price: slot.trade_price,
                    quantity: slot.trade_quantity,
                });
            }
        }
        let arriving_commitment = authority.commitment;
        if result.arriving_remaining > 0
            && arriving.time_in_force() == TimeInForce::GoodTilCancelled
        {
            self.insert_record(RestingOrder {
                remaining: result.arriving_remaining,
                secret: arriving,
                authority,
                sequence: certificate_sequence,
            });
        }
        self.admitted.insert(arriving_commitment);
        self.sequence = certificate_sequence;
        let public_after = self.public_snapshot();
        Ok(BookTransition {
            sequence: certificate_sequence,
            private_before_root,
            private_after_root: self.private_root(),
            public_before_root,
            public_after,
            fill: fills.first().cloned(),
            fills,
            arriving_remaining: result.arriving_remaining,
        })
    }

    pub fn apply_cancellation(
        &mut self,
        cancellation: &SecretCancellation,
        certificate_sequence: u64,
    ) -> Result<CancellationTransition, OrderError> {
        if certificate_sequence != self.sequence + 1 {
            return Err(OrderError::Invalid("certificate sequence is not next"));
        }
        let command = cancellation.commitment();
        if self.admitted.contains(&command) {
            return Err(OrderError::Replay);
        }
        let record = find_record(&self.bids, &self.asks, cancellation.target)
            .ok_or(OrderError::UnknownOrder)?;
        if record.secret.cancellation_secret_digest != cancellation_digest(&cancellation.secret) {
            return Err(OrderError::InvalidCancellation);
        }
        let released_quantity = record.remaining;
        let private_before_root = self.private_root();
        let public_before_root = self.public_snapshot().state_root;
        remove_by_commitment(&mut self.bids, &mut self.asks, cancellation.target)?;
        self.admitted.insert(command);
        self.sequence = certificate_sequence;
        let public_after = self.public_snapshot();
        Ok(CancellationTransition {
            sequence: certificate_sequence,
            cancellation_commitment: command,
            target_commitment: cancellation.target,
            released_quantity,
            private_before_root,
            private_after_root: self.private_root(),
            public_before_root,
            public_after,
        })
    }

    pub fn expired_commitments(&self, cutoff: u64) -> Vec<OrderCommitment> {
        let mut commitments = self
            .bids
            .values()
            .chain(self.asks.values())
            .flat_map(|queue| queue.iter())
            .filter(|order| order.secret.expires_at() < cutoff)
            .map(|order| order.authority.commitment)
            .collect::<Vec<_>>();
        commitments.sort_unstable();
        commitments
    }

    pub fn apply_expiry(
        &mut self,
        cutoff: u64,
        command: OrderCommitment,
        certificate_sequence: u64,
    ) -> Result<ExpiryTransition, OrderError> {
        if certificate_sequence != self.sequence + 1 {
            return Err(OrderError::Invalid("certificate sequence is not next"));
        }
        if self.admitted.contains(&command) {
            return Err(OrderError::Replay);
        }
        let expired_orders = self.expired_commitments(cutoff);
        if expired_orders.is_empty()
            || command != expiry_commitment(&self.market_id, cutoff, &expired_orders)
        {
            return Err(OrderError::Invalid(
                "expiry command is empty or non-canonical",
            ));
        }
        let private_before_root = self.private_root();
        let public_before_root = self.public_snapshot().state_root;
        let mut released_quantity = 0_u64;
        for commitment in &expired_orders {
            let record =
                find_record(&self.bids, &self.asks, *commitment).ok_or(OrderError::UnknownOrder)?;
            released_quantity = released_quantity
                .checked_add(record.remaining)
                .ok_or(OrderError::Invalid("expired quantity overflowed"))?;
            remove_by_commitment(&mut self.bids, &mut self.asks, *commitment)?;
        }
        self.admitted.insert(command);
        self.sequence = certificate_sequence;
        let public_after = self.public_snapshot();
        Ok(ExpiryTransition {
            sequence: certificate_sequence,
            expiry_commitment: command,
            cutoff,
            expired_orders,
            released_quantity,
            private_before_root,
            private_after_root: self.private_root(),
            public_before_root,
            public_after,
        })
    }

    pub fn public_snapshot(&self) -> PublicBookSnapshot {
        let mut levels = Vec::new();
        for (price, queue) in self.bids.iter().rev() {
            levels.push(level(Side::Buy, *price, queue));
        }
        for (price, queue) in &self.asks {
            levels.push(level(Side::Sell, *price, queue));
        }
        let state_root = public_root(&self.market_id, self.sequence, &levels);
        PublicBookSnapshot {
            market_id: self.market_id.clone(),
            sequence: self.sequence,
            levels,
            state_root,
        }
    }

    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    pub(super) fn check_admission(
        &self,
        order: &SecretOrder,
        commitment: OrderCommitment,
        certificate_sequence: u64,
    ) -> Result<(), OrderError> {
        if order.market_id() != self.market_id {
            return Err(OrderError::WrongMarket);
        }
        if self.admitted.contains(&commitment) {
            return Err(OrderError::Replay);
        }
        if certificate_sequence != self.sequence + 1 {
            return Err(OrderError::Invalid("certificate sequence is not next"));
        }
        Ok(())
    }

    pub(super) fn insert_record(&mut self, record: RestingOrder) {
        let book = match record.secret.side() {
            Side::Buy => &mut self.bids,
            Side::Sell => &mut self.asks,
        };
        book.entry(record.secret.limit_price())
            .or_default()
            .push_back(record);
    }

    pub(super) fn best_opposite(&self, arriving: &SecretOrder) -> Option<&RestingOrder> {
        match arriving.side() {
            Side::Buy => self.asks.iter().next().and_then(|(_, queue)| queue.front()),
            Side::Sell => self
                .bids
                .iter()
                .next_back()
                .and_then(|(_, queue)| queue.front()),
        }
    }

    pub(super) fn best_opposite_mut(
        &mut self,
        arriving: &SecretOrder,
    ) -> Option<&mut RestingOrder> {
        match arriving.side() {
            Side::Buy => self
                .asks
                .iter_mut()
                .next()
                .and_then(|(_, queue)| queue.front_mut()),
            Side::Sell => self
                .bids
                .iter_mut()
                .next_back()
                .and_then(|(_, queue)| queue.front_mut()),
        }
    }

    pub(super) fn remove_best(&mut self, arriving: &SecretOrder) {
        let book = match arriving.side() {
            Side::Buy => &mut self.asks,
            Side::Sell => &mut self.bids,
        };
        let price = match arriving.side() {
            Side::Buy => book.keys().next().copied(),
            Side::Sell => book.keys().next_back().copied(),
        };
        if let Some(price) = price {
            if let Some(queue) = book.get_mut(&price) {
                queue.pop_front();
                if queue.is_empty() {
                    book.remove(&price);
                }
            }
        }
    }

    pub(super) fn expected_result(&self, arriving: &SecretOrder) -> MpcMatchResult {
        let Some(resting) = self.best_opposite(arriving) else {
            return MpcMatchResult {
                matched: false,
                trade_price: 0,
                trade_quantity: 0,
                resting_remaining: 0,
                arriving_remaining: arriving.quantity(),
            };
        };
        let crossed = match arriving.side() {
            Side::Buy => arriving.limit_price() >= resting.secret.limit_price(),
            Side::Sell => arriving.limit_price() <= resting.secret.limit_price(),
        };
        let quantity = if crossed {
            arriving.quantity().min(resting.remaining)
        } else {
            0
        };
        MpcMatchResult {
            matched: crossed,
            trade_price: if crossed {
                resting.secret.limit_price()
            } else {
                0
            },
            trade_quantity: quantity,
            resting_remaining: resting.remaining - quantity,
            arriving_remaining: arriving.quantity() - quantity,
        }
    }

    pub(super) fn private_root(&self) -> Digest32 {
        let mut hash = Sha256::new();
        hash.update(PRIVATE_BOOK_DOMAIN);
        put_hash_bytes(&mut hash, self.market_id.as_bytes());
        hash.update(self.sequence.to_be_bytes());
        for book in [&self.bids, &self.asks] {
            for (price, queue) in book {
                hash.update(price.to_be_bytes());
                for order in queue {
                    hash.update(order.authority.commitment.0);
                    hash.update(order.remaining.to_be_bytes());
                    hash.update(order.sequence.to_be_bytes());
                }
            }
        }
        hash.finalize().into()
    }
}
