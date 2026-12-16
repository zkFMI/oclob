//! Canonical OCLOB orders and deterministic price-time state transitions.
//!
//! Plain order fields deliberately do not implement `Debug` or `Serialize`.
//! Public APIs expose only commitments, aggregate levels and post-match fills.

#![forbid(unsafe_code)]

pub mod application_crypto;

use crate::application_crypto::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use thiserror::Error;

const ORDER_COMMITMENT_DOMAIN: &[u8] = b"OCLOB:ORDER-COMMITMENT:v2";
const ORDER_AUTHORITY_DOMAIN: &[u8] = b"OCLOB:ORDER-AUTHORITY:v2";
const PRIVATE_BOOK_DOMAIN: &[u8] = b"OCLOB:PRIVATE-BOOK:v2";
const PUBLIC_BOOK_DOMAIN: &[u8] = b"OCLOB:PUBLIC-BOOK:v2";
const ORDER_CONTROL_DOMAIN: &[u8] = b"OCLOB:ORDER-CONTROL:v2";
const CANCELLATION_DOMAIN: &[u8] = b"OCLOB:CANCELLATION:v2";
const CANCELLATION_COMMITMENT_DOMAIN: &[u8] = b"OCLOB:CANCELLATION-COMMITMENT:v2";
const EXPIRY_COMMITMENT_DOMAIN: &[u8] = b"OCLOB:EXPIRY-COMMITMENT:v2";
const SECRET_ORDER_WIRE_MAGIC: &[u8; 8] = b"OCLOBOR2";
const MAX_SECRET_ORDER_WIRE_BYTES: usize = 512;

pub type Digest32 = [u8; 32];

mod book;
mod order;
#[cfg(test)]
mod tests;

#[allow(unused_imports)]
use book::RestingOrder;
pub use book::{
    validate_public_levels, BookTransition, CancellationTransition, ExpiryTransition,
    MpcBatchResult, MpcMatchResult, MpcPriceLevel, MpcSlotResult, PrivateBook, PrivateMatchBatch,
    PrivateMatchInput, PrivateRestingInput, PublicBookSnapshot, PublicFill, PublicLevel,
    SecretCancellation, MAX_MATCH_SLOTS,
};
#[allow(unused_imports)]
use order::authority_body;
pub use order::{
    authorize_order, MarketRules, OrderAuthority, OrderCommitment, OrderControls, OrderError,
    SecretOrder, Side, TimeInForce,
};

pub fn expected_batch(batch: &PrivateMatchBatch) -> MpcBatchResult {
    let mut arriving_remaining = batch.arriving_quantity;
    let mut slots = Vec::with_capacity(batch.resting.len());
    for resting in &batch.resting {
        let crossed = resting.side != batch.arriving_side
            && match batch.arriving_side {
                Side::Buy => batch.arriving_price >= resting.price,
                Side::Sell => batch.arriving_price <= resting.price,
            }
            && arriving_remaining > 0
            && resting.quantity > 0;
        let trade_quantity = if crossed {
            arriving_remaining.min(resting.quantity)
        } else {
            0
        };
        arriving_remaining -= trade_quantity;
        slots.push(MpcSlotResult {
            matched: crossed,
            trade_price: if crossed { resting.price } else { 0 },
            trade_quantity,
        });
    }
    let remaining = if batch.arriving_can_rest {
        arriving_remaining
    } else {
        0
    };
    let mut levels = BTreeMap::<(u8, u64), u64>::new();
    for (resting, fill) in batch.resting.iter().zip(&slots) {
        let quantity = resting.quantity - fill.trade_quantity;
        if quantity > 0 {
            *levels
                .entry((resting.side.wire(), resting.price))
                .or_default() += quantity;
        }
    }
    if remaining > 0 {
        *levels
            .entry((batch.arriving_side.wire(), batch.arriving_price))
            .or_default() += remaining;
    }
    let mut public_levels = levels
        .into_iter()
        .map(|((side, price), quantity)| MpcPriceLevel {
            side: if side == 0 { Side::Buy } else { Side::Sell },
            price,
            quantity,
        })
        .collect::<Vec<_>>();
    public_levels.sort_by_key(|v| {
        (
            v.side.wire(),
            if v.side == Side::Buy {
                u64::MAX - v.price
            } else {
                v.price
            },
        )
    });
    MpcBatchResult {
        slots,
        arriving_remaining: remaining,
        public_levels: Some(public_levels),
    }
}

fn update_remainder(
    bids: &mut BTreeMap<u64, VecDeque<RestingOrder>>,
    asks: &mut BTreeMap<u64, VecDeque<RestingOrder>>,
    commitment: OrderCommitment,
    remaining: u64,
) -> Result<(), OrderError> {
    for book in [bids, asks] {
        let keys = book.keys().copied().collect::<Vec<_>>();
        for price in keys {
            let Some(queue) = book.get_mut(&price) else {
                continue;
            };
            if let Some(index) = queue
                .iter()
                .position(|order| order.authority.commitment == commitment)
            {
                if remaining == 0 {
                    queue.remove(index);
                } else {
                    queue[index].remaining = remaining;
                }
                if queue.is_empty() {
                    book.remove(&price);
                }
                return Ok(());
            }
        }
    }
    Err(OrderError::InvalidMpcResult)
}

fn find_record<'a>(
    bids: &'a BTreeMap<u64, VecDeque<RestingOrder>>,
    asks: &'a BTreeMap<u64, VecDeque<RestingOrder>>,
    commitment: OrderCommitment,
) -> Option<&'a RestingOrder> {
    bids.values()
        .chain(asks.values())
        .flat_map(|queue| queue.iter())
        .find(|order| order.authority.commitment == commitment)
}

fn remove_by_commitment(
    bids: &mut BTreeMap<u64, VecDeque<RestingOrder>>,
    asks: &mut BTreeMap<u64, VecDeque<RestingOrder>>,
    commitment: OrderCommitment,
) -> Result<(), OrderError> {
    update_remainder(bids, asks, commitment, 0).map_err(|_| OrderError::UnknownOrder)
}

fn level(side: Side, price: u64, queue: &VecDeque<RestingOrder>) -> PublicLevel {
    PublicLevel {
        side,
        price,
        quantity: queue.iter().map(|order| order.remaining).sum(),
    }
}

fn public_root(market_id: &str, sequence: u64, levels: &[PublicLevel]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(PUBLIC_BOOK_DOMAIN);
    put_hash_bytes(&mut hash, market_id.as_bytes());
    hash.update(sequence.to_be_bytes());
    for level in levels {
        hash.update([level.side.wire()]);
        hash.update(level.price.to_be_bytes());
        hash.update(level.quantity.to_be_bytes());
    }
    hash.finalize().into()
}

struct SecretWireCursor<'a> {
    bytes: &'a [u8],
    offset: usize,
}

impl<'a> SecretWireCursor<'a> {
    const fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }

    fn bytes(&mut self, length: usize) -> Result<&'a [u8], OrderError> {
        let end = self
            .offset
            .checked_add(length)
            .ok_or(OrderError::Invalid("secret order wire is malformed"))?;
        let value = self
            .bytes
            .get(self.offset..end)
            .ok_or(OrderError::Invalid("secret order wire is malformed"))?;
        self.offset = end;
        Ok(value)
    }

    fn u8(&mut self) -> Result<u8, OrderError> {
        Ok(self.bytes(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, OrderError> {
        let bytes: [u8; 2] = self
            .bytes(2)?
            .try_into()
            .map_err(|_| OrderError::Invalid("secret order wire is malformed"))?;
        Ok(u16::from_be_bytes(bytes))
    }

    fn u64(&mut self) -> Result<u64, OrderError> {
        let bytes: [u8; 8] = self
            .bytes(8)?
            .try_into()
            .map_err(|_| OrderError::Invalid("secret order wire is malformed"))?;
        Ok(u64::from_be_bytes(bytes))
    }

    fn digest(&mut self) -> Result<Digest32, OrderError> {
        self.bytes(32)?
            .try_into()
            .map_err(|_| OrderError::Invalid("secret order wire is malformed"))
    }

    fn finish(self) -> Result<(), OrderError> {
        if self.offset == self.bytes.len() {
            Ok(())
        } else {
            Err(OrderError::Invalid(
                "secret order wire contains trailing bytes",
            ))
        }
    }
}

fn put_bytes(target: &mut Vec<u8>, bytes: &[u8]) {
    target.extend_from_slice(&(bytes.len() as u64).to_be_bytes());
    target.extend_from_slice(bytes);
}

fn put_hash_bytes(hash: &mut Sha256, bytes: &[u8]) {
    hash.update((bytes.len() as u64).to_be_bytes());
    hash.update(bytes);
}

fn control_digest(label: &[u8], participant: &Digest32, nonce: &Digest32) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(ORDER_CONTROL_DOMAIN);
    put_hash_bytes(&mut hash, label);
    hash.update(participant);
    hash.update(nonce);
    hash.finalize().into()
}

fn entity_scope_digest(participant: &Digest32) -> Digest32 {
    Sha256::new()
        .chain_update(ORDER_CONTROL_DOMAIN)
        .chain_update(b"dekyx-entity-scope")
        .chain_update(participant)
        .finalize()
        .into()
}

pub fn cancellation_digest(secret: &Digest32) -> Digest32 {
    Sha256::new()
        .chain_update(CANCELLATION_DOMAIN)
        .chain_update(secret)
        .finalize()
        .into()
}

pub fn expiry_commitment(
    market_id: &str,
    cutoff: u64,
    expired_orders: &[OrderCommitment],
) -> OrderCommitment {
    let mut orders = expired_orders.to_vec();
    orders.sort_unstable();
    let mut hash = Sha256::new();
    hash.update(EXPIRY_COMMITMENT_DOMAIN);
    put_hash_bytes(&mut hash, market_id.as_bytes());
    hash.update(cutoff.to_be_bytes());
    hash.update((orders.len() as u64).to_be_bytes());
    for order in orders {
        hash.update(order.0);
    }
    OrderCommitment(hash.finalize().into())
}
