use super::*;

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Side {
    Buy,
    Sell,
}

impl Side {
    pub const fn wire(self) -> u8 {
        match self {
            Self::Buy => 0,
            Self::Sell => 1,
        }
    }

    pub const fn opposite(self) -> Self {
        match self {
            Self::Buy => Self::Sell,
            Self::Sell => Self::Buy,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TimeInForce {
    GoodTilCancelled,
    ImmediateOrCancel,
}

impl TimeInForce {
    pub(super) const fn wire(self) -> u8 {
        match self {
            Self::GoodTilCancelled => 1,
            Self::ImmediateOrCancel => 2,
        }
    }
}

/// Secret order material.  It is cloneable for secret sharing and state
/// transitions, but intentionally cannot be formatted or serialized.
#[derive(Clone)]
pub struct SecretOrder {
    pub(super) version: u16,
    pub(super) order_id: Digest32,
    pub(super) ephemeral_public_key: Digest32,
    pub(super) market_id: String,
    pub(super) side: Side,
    pub(super) limit_price: u64,
    pub(super) quantity: u64,
    pub(super) time_in_force: TimeInForce,
    pub(super) expires_at: u64,
    pub(super) participant_handle: Digest32,
    pub(super) dekyx_nullifier: Digest32,
    pub(super) reservation_id: Digest32,
    pub(super) reservation_limit: u64,
    pub(super) minimum_lot: u64,
    pub(super) max_fee: u64,
    pub(super) cancellation_secret_digest: Digest32,
    pub(super) client_nonce: Digest32,
    pub(super) salt: Digest32,
}

impl SecretOrder {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        market_id: impl Into<String>,
        side: Side,
        limit_price: u64,
        quantity: u64,
        time_in_force: TimeInForce,
        expires_at: u64,
        participant_handle: Digest32,
        client_nonce: Digest32,
        salt: Digest32,
    ) -> Result<Self, OrderError> {
        Self::new_with_dekyx_nullifier(
            market_id,
            side,
            limit_price,
            quantity,
            time_in_force,
            expires_at,
            participant_handle,
            entity_scope_digest(&participant_handle),
            client_nonce,
            salt,
        )
    }

    /// Constructs an order bound to a DeKYX scope nullifier while deriving all
    /// one-use controls locally.  The nullifier comes from a verified anonymous
    /// presentation; it is stable for one legal entity in this market scope,
    /// whereas the participant handle and order key may rotate per order.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_dekyx_nullifier(
        market_id: impl Into<String>,
        side: Side,
        limit_price: u64,
        quantity: u64,
        time_in_force: TimeInForce,
        expires_at: u64,
        participant_handle: Digest32,
        dekyx_nullifier: Digest32,
        client_nonce: Digest32,
        salt: Digest32,
    ) -> Result<Self, OrderError> {
        let reservation_limit = match side {
            Side::Buy => limit_price
                .checked_mul(quantity)
                .ok_or(OrderError::Invalid("reservation limit overflows"))?,
            Side::Sell => quantity,
        };
        let controls = OrderControls {
            order_id: control_digest(b"order-id", &participant_handle, &client_nonce),
            ephemeral_public_key: control_digest(
                b"ephemeral-key",
                &participant_handle,
                &client_nonce,
            ),
            dekyx_nullifier,
            reservation_id: control_digest(b"reservation", &participant_handle, &client_nonce),
            reservation_limit,
            minimum_lot: 1,
            max_fee: 0,
            cancellation_secret_digest: cancellation_digest(&salt),
        };
        Self::new_with_controls(
            market_id,
            side,
            limit_price,
            quantity,
            time_in_force,
            expires_at,
            participant_handle,
            client_nonce,
            salt,
            controls,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_controls(
        market_id: impl Into<String>,
        side: Side,
        limit_price: u64,
        quantity: u64,
        time_in_force: TimeInForce,
        expires_at: u64,
        participant_handle: Digest32,
        client_nonce: Digest32,
        salt: Digest32,
        controls: OrderControls,
    ) -> Result<Self, OrderError> {
        let market_id = market_id.into();
        if market_id.is_empty() || market_id.len() > 64 {
            return Err(OrderError::Invalid("market id must contain 1-64 bytes"));
        }
        if limit_price == 0 || quantity == 0 || expires_at == 0 {
            return Err(OrderError::Invalid(
                "price, quantity and expiry must all be positive",
            ));
        }
        if participant_handle == [0; 32]
            || client_nonce == [0; 32]
            || salt == [0; 32]
            || controls.order_id == [0; 32]
            || controls.ephemeral_public_key == [0; 32]
            || controls.dekyx_nullifier == [0; 32]
            || controls.reservation_id == [0; 32]
            || controls.cancellation_secret_digest == [0; 32]
            || controls.minimum_lot == 0
            || !quantity.is_multiple_of(controls.minimum_lot)
        {
            return Err(OrderError::Invalid(
                "order controls, participant handle, nonce and commitment salt are required",
            ));
        }
        let required_reserve = match side {
            Side::Buy => limit_price
                .checked_mul(quantity)
                .and_then(|value| value.checked_add(controls.max_fee))
                .ok_or(OrderError::Invalid("reservation limit overflows"))?,
            Side::Sell => quantity,
        };
        if controls.reservation_limit < required_reserve {
            return Err(OrderError::Invalid(
                "reservation does not cover the worst permitted fill",
            ));
        }
        Ok(Self {
            version: 2,
            order_id: controls.order_id,
            ephemeral_public_key: controls.ephemeral_public_key,
            market_id,
            side,
            limit_price,
            quantity,
            time_in_force,
            expires_at,
            participant_handle,
            dekyx_nullifier: controls.dekyx_nullifier,
            reservation_id: controls.reservation_id,
            reservation_limit: controls.reservation_limit,
            minimum_lot: controls.minimum_lot,
            max_fee: controls.max_fee,
            cancellation_secret_digest: controls.cancellation_secret_digest,
            client_nonce,
            salt,
        })
    }

    pub fn market_id(&self) -> &str {
        &self.market_id
    }

    pub const fn side(&self) -> Side {
        self.side
    }

    pub const fn limit_price(&self) -> u64 {
        self.limit_price
    }

    pub const fn quantity(&self) -> u64 {
        self.quantity
    }

    pub const fn time_in_force(&self) -> TimeInForce {
        self.time_in_force
    }

    pub const fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub const fn participant_handle(&self) -> Digest32 {
        self.participant_handle
    }

    pub const fn order_id(&self) -> Digest32 {
        self.order_id
    }

    pub const fn dekyx_nullifier(&self) -> Digest32 {
        self.dekyx_nullifier
    }

    pub const fn reservation_id(&self) -> Digest32 {
        self.reservation_id
    }

    pub const fn reservation_limit(&self) -> u64 {
        self.reservation_limit
    }

    pub const fn minimum_lot(&self) -> u64 {
        self.minimum_lot
    }

    pub const fn max_fee(&self) -> u64 {
        self.max_fee
    }

    pub const fn cancellation_secret(&self) -> Digest32 {
        self.salt
    }

    /// Canonical private wire representation for an authenticated, encrypted
    /// corporate outbox. The returned bytes contain the full order and must
    /// never be logged, exposed through an operator API, or stored unencrypted.
    /// An explicit method is used instead of `Serialize` so a secret order
    /// cannot accidentally enter a public receipt or telemetry payload.
    pub fn to_secret_wire(&self) -> Vec<u8> {
        let payload = self.canonical_payload();
        let mut bytes = Vec::with_capacity(SECRET_ORDER_WIRE_MAGIC.len() + 8 + payload.len() + 32);
        bytes.extend_from_slice(SECRET_ORDER_WIRE_MAGIC);
        put_bytes(&mut bytes, &payload);
        bytes.extend_from_slice(&self.salt);
        bytes
    }

    /// Parses the strict canonical private wire format produced by
    /// [`Self::to_secret_wire`]. Unknown versions, non-canonical lengths and
    /// trailing bytes fail closed before reservation or MPC execution.
    pub fn from_secret_wire(bytes: &[u8]) -> Result<Self, OrderError> {
        if bytes.len() > MAX_SECRET_ORDER_WIRE_BYTES
            || bytes.len() < SECRET_ORDER_WIRE_MAGIC.len() + 8 + 32
            || bytes.get(..SECRET_ORDER_WIRE_MAGIC.len()) != Some(SECRET_ORDER_WIRE_MAGIC)
        {
            return Err(OrderError::Invalid("secret order wire is malformed"));
        }
        let mut wire = SecretWireCursor::new(&bytes[SECRET_ORDER_WIRE_MAGIC.len()..]);
        let payload_len = usize::try_from(wire.u64()?)
            .map_err(|_| OrderError::Invalid("secret order wire is malformed"))?;
        let payload = wire.bytes(payload_len)?;
        let salt = wire.digest()?;
        wire.finish()?;

        let mut payload = SecretWireCursor::new(payload);
        let version = payload.u16()?;
        if version != 2 {
            return Err(OrderError::Invalid(
                "secret order wire version is unsupported",
            ));
        }
        let order_id = payload.digest()?;
        let ephemeral_public_key = payload.digest()?;
        let market_len = usize::try_from(payload.u64()?)
            .map_err(|_| OrderError::Invalid("secret order wire is malformed"))?;
        let market_id = std::str::from_utf8(payload.bytes(market_len)?)
            .map_err(|_| OrderError::Invalid("secret order market is not UTF-8"))?
            .to_owned();
        let side = match payload.u8()? {
            0 => Side::Buy,
            1 => Side::Sell,
            _ => return Err(OrderError::Invalid("secret order side is invalid")),
        };
        let limit_price = payload.u64()?;
        let quantity = payload.u64()?;
        let time_in_force = match payload.u8()? {
            1 => TimeInForce::GoodTilCancelled,
            2 => TimeInForce::ImmediateOrCancel,
            _ => return Err(OrderError::Invalid("secret order time-in-force is invalid")),
        };
        let expires_at = payload.u64()?;
        let participant_handle = payload.digest()?;
        let dekyx_nullifier = payload.digest()?;
        let reservation_id = payload.digest()?;
        let reservation_limit = payload.u64()?;
        let minimum_lot = payload.u64()?;
        let max_fee = payload.u64()?;
        let cancellation_secret_digest = payload.digest()?;
        let client_nonce = payload.digest()?;
        payload.finish()?;

        Self::new_with_controls(
            market_id,
            side,
            limit_price,
            quantity,
            time_in_force,
            expires_at,
            participant_handle,
            client_nonce,
            salt,
            OrderControls {
                order_id,
                ephemeral_public_key,
                dekyx_nullifier,
                reservation_id,
                reservation_limit,
                minimum_lot,
                max_fee,
                cancellation_secret_digest,
            },
        )
    }

    pub fn validate_market_rules(&self, rules: MarketRules) -> Result<(), OrderError> {
        rules.validate()?;
        if !self.limit_price.is_multiple_of(rules.tick_size)
            || !self.quantity.is_multiple_of(rules.lot_size)
            || self.minimum_lot != rules.lot_size
            || self.max_fee > rules.maximum_fee
        {
            return Err(OrderError::Invalid(
                "order violates tick, lot, or fee rules",
            ));
        }
        Ok(())
    }

    pub fn commitment(&self) -> OrderCommitment {
        let mut hash = Sha256::new();
        hash.update(ORDER_COMMITMENT_DOMAIN);
        hash.update(self.salt);
        hash.update(self.canonical_payload());
        OrderCommitment(hash.finalize().into())
    }

    pub(super) fn canonical_payload(&self) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(160);
        bytes.extend_from_slice(&self.version.to_be_bytes());
        bytes.extend_from_slice(&self.order_id);
        bytes.extend_from_slice(&self.ephemeral_public_key);
        put_bytes(&mut bytes, self.market_id.as_bytes());
        bytes.push(self.side.wire());
        bytes.extend_from_slice(&self.limit_price.to_be_bytes());
        bytes.extend_from_slice(&self.quantity.to_be_bytes());
        bytes.push(self.time_in_force.wire());
        bytes.extend_from_slice(&self.expires_at.to_be_bytes());
        bytes.extend_from_slice(&self.participant_handle);
        bytes.extend_from_slice(&self.dekyx_nullifier);
        bytes.extend_from_slice(&self.reservation_id);
        bytes.extend_from_slice(&self.reservation_limit.to_be_bytes());
        bytes.extend_from_slice(&self.minimum_lot.to_be_bytes());
        bytes.extend_from_slice(&self.max_fee.to_be_bytes());
        bytes.extend_from_slice(&self.cancellation_secret_digest);
        bytes.extend_from_slice(&self.client_nonce);
        bytes
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OrderControls {
    pub order_id: Digest32,
    pub ephemeral_public_key: Digest32,
    pub dekyx_nullifier: Digest32,
    pub reservation_id: Digest32,
    pub reservation_limit: u64,
    pub minimum_lot: u64,
    pub max_fee: u64,
    pub cancellation_secret_digest: Digest32,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct MarketRules {
    pub tick_size: u64,
    pub lot_size: u64,
    pub maximum_fee: u64,
    pub max_match_slots: usize,
}

impl MarketRules {
    pub const fn p1() -> Self {
        Self {
            tick_size: 1,
            lot_size: 1,
            maximum_fee: 0,
            max_match_slots: MAX_MATCH_SLOTS,
        }
    }

    pub fn validate(self) -> Result<(), OrderError> {
        if self.tick_size == 0 || self.lot_size == 0 || self.max_match_slots != MAX_MATCH_SLOTS {
            return Err(OrderError::Invalid(
                "tick, lot, and fixed matching capacity must be valid",
            ));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct OrderCommitment(pub Digest32);

impl OrderCommitment {
    pub fn hex(self) -> String {
        hex::encode(self.0)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OrderAuthority {
    pub commitment: OrderCommitment,
    pub authorization_deadline: u64,
    pub verifying_key: Digest32,
    pub signature: Vec<u8>,
}

pub fn authorize_order(
    order: &SecretOrder,
    authorization_deadline: u64,
    signing_key: &SigningKey,
) -> Result<OrderAuthority, OrderError> {
    if authorization_deadline < order.expires_at() {
        return Err(OrderError::Invalid(
            "authorization expires before the order",
        ));
    }
    let commitment = order.commitment();
    let body = authority_body(commitment, authorization_deadline);
    Ok(OrderAuthority {
        commitment,
        authorization_deadline,
        verifying_key: signing_key.verifying_key().to_bytes(),
        signature: signing_key
            .try_sign(&body)
            .map_err(|_| OrderError::Authority)?
            .to_bytes()
            .to_vec(),
    })
}

impl OrderAuthority {
    pub fn verify(&self, order: &SecretOrder, now: u64) -> Result<(), OrderError> {
        if now > self.authorization_deadline
            || now > order.expires_at()
            || self.commitment != order.commitment()
        {
            return Err(OrderError::Authority);
        }
        let key =
            VerifyingKey::from_bytes(&self.verifying_key).map_err(|_| OrderError::Authority)?;
        let signature =
            Signature::try_from(self.signature.as_slice()).map_err(|_| OrderError::Authority)?;
        key.verify_strict(
            &authority_body(self.commitment, self.authorization_deadline),
            &signature,
        )
        .map_err(|_| OrderError::Authority)
    }
}

pub(super) fn authority_body(commitment: OrderCommitment, deadline: u64) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(ORDER_AUTHORITY_DOMAIN);
    hash.update(commitment.0);
    hash.update(deadline.to_be_bytes());
    hash.finalize().to_vec()
}

#[derive(Debug, Error, Eq, PartialEq)]
pub enum OrderError {
    #[error("invalid order: {0}")]
    Invalid(&'static str),
    #[error("order authority is expired, malformed, or bound to another order")]
    Authority,
    #[error("order commitment was already admitted")]
    Replay,
    #[error("MPC result does not describe the canonical price-time transition")]
    InvalidMpcResult,
    #[error("the order belongs to a different market")]
    WrongMarket,
    #[error("the target order is unknown or already terminal")]
    UnknownOrder,
    #[error("cancellation secret does not authorize the target order")]
    InvalidCancellation,
}
