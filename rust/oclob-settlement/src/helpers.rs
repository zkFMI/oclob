use super::*;

pub(super) fn ledgers_from_participants(
    key: &Pedersen,
    participants: &BTreeMap<Digest32, ParticipantBalances>,
) -> (Ledger, Ledger) {
    let mut securities = Ledger::new(key.clone(), RANGE_BITS);
    let mut cash = Ledger::new(key.clone(), RANGE_BITS);
    for balances in participants.values() {
        securities.open(
            &account_of(&balances.handle.point, SECURITIES_RAIL),
            balances.securities.commitment,
        );
        cash.open(
            &account_of(&balances.handle.point, CASH_RAIL),
            balances.cash.commitment,
        );
    }
    (securities, cash)
}

pub fn canonical_cash_asset_id() -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI:ASSET:CASH:v1")
        .finalize()
        .into()
}

pub fn canonical_securities_asset_id(market_id: &str) -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI:ASSET:SECURITIES:v1")
        .chain_update((market_id.len() as u64).to_be_bytes())
        .chain_update(market_id.as_bytes())
        .finalize()
        .into()
}

pub fn canonical_reservation_state_asset_id(market_id: &str) -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI:ASSET:RESERVATION-STATE:v1")
        .chain_update((market_id.len() as u64).to_be_bytes())
        .chain_update(market_id.as_bytes())
        .finalize()
        .into()
}

pub fn canonical_reservation_state_handle(market_id: &str) -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI:ACCOUNT:RESERVATION-STATE:v1")
        .chain_update((market_id.len() as u64).to_be_bytes())
        .chain_update(market_id.as_bytes())
        .finalize()
        .into()
}

pub(super) fn canonical_account_deltas(
    before_accounts: &[CanonicalAccountOpening],
    after_accounts: &[CanonicalAccountOpening],
) -> Result<Vec<CanonicalAccountDelta>, SettlementError> {
    if before_accounts.len() != after_accounts.len() {
        return Err(SettlementError::CanonicalDivergence);
    }
    let mut deltas = Vec::new();
    for (before, after) in before_accounts.iter().zip(after_accounts) {
        if before.handle != after.handle || before.asset_id != after.asset_id {
            return Err(SettlementError::CanonicalDivergence);
        }
        if before.commitment != after.commitment {
            deltas.push(CanonicalAccountDelta {
                handle: before.handle,
                asset_id: before.asset_id,
                before_commitment: before.commitment,
                after_commitment: after.commitment,
            });
        }
    }
    Ok(deltas)
}

pub(super) fn digest_member_field(
    domain: &[u8],
    members: &[OclobSettlementMemberReceipt],
    field: impl Fn(&OclobSettlementMemberReceipt) -> Digest32,
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update((members.len() as u64).to_be_bytes());
    for member in members {
        hash.update(field(member));
    }
    hash.finalize().into()
}

#[allow(clippy::too_many_arguments)]
pub(super) fn canonical_binding_digest(
    application_binding: Digest32,
    batch_digest: Digest32,
    transition_digest: Digest32,
    payment_instruction_digest: Digest32,
    proof_digest: Digest32,
    reservation_before_root: Digest32,
    reservation_after_root: Digest32,
    deltas: &[CanonicalAccountDelta],
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:DEFMI:CANONICAL-BINDING:v1");
    hash.update(application_binding);
    hash.update(batch_digest);
    hash.update(transition_digest);
    hash.update(payment_instruction_digest);
    hash.update(proof_digest);
    hash.update(reservation_before_root);
    hash.update(reservation_after_root);
    hash.update((deltas.len() as u64).to_be_bytes());
    for delta in deltas {
        hash.update(delta.handle);
        hash.update(delta.asset_id);
        hash.update(delta.before_commitment);
        hash.update(delta.after_commitment);
    }
    hash.finalize().into()
}

pub(super) fn prove_range<R: RngCore + CryptoRng>(
    key: &Pedersen,
    value: &ValueShares,
    context: &[u8],
    rng: &mut R,
) -> Result<zkpi_proofs::threshold_range::ThresholdRangeProof, SettlementError> {
    let contributions = PROOF_QUORUM
        .iter()
        .map(|party| {
            value
                .node_contribution(*party)
                .ok_or_else(|| SettlementError::Proof(format!("missing proof party {party}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    joint_prove_range_from_contributions(key, &contributions, &PROOF_QUORUM, context, rng)
        .map(|(proof, _)| proof)
        .map_err(SettlementError::Proof)
}

pub(super) fn sign_threshold<R: RngCore + CryptoRng>(
    shares: &BTreeMap<frost::Identifier, frost::keys::KeyPackage>,
    public: &frost::keys::PublicKeyPackage,
    message: &[u8],
    rng: &mut R,
) -> Result<frost::Signature, SettlementError> {
    let selected = shares
        .keys()
        .take(PROOF_QUORUM.len())
        .copied()
        .collect::<Vec<_>>();
    let mut nonces = BTreeMap::new();
    let mut commitments = BTreeMap::new();
    for id in &selected {
        let (nonce, commitment) = frost::round1::commit(shares[id].signing_share(), &mut *rng);
        nonces.insert(*id, nonce);
        commitments.insert(*id, commitment);
    }
    let package = frost::SigningPackage::new(commitments, message);
    let mut signature_shares = BTreeMap::new();
    for id in &selected {
        signature_shares.insert(
            *id,
            frost::round2::sign(&package, &nonces[id], &shares[id])
                .map_err(|_| SettlementError::Proof("FROST signer refused".into()))?,
        );
    }
    frost::aggregate(&package, &signature_shares, public)
        .map_err(|_| SettlementError::Proof("FROST aggregation failed".into()))
}

pub(super) fn combined_root(
    securities: Digest32,
    cash: Digest32,
    reservations: Digest32,
) -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI-CANONICAL-STATE:v1")
        .chain_update(securities)
        .chain_update(cash)
        .chain_update(reservations)
        .finalize()
        .into()
}

pub(super) fn digest(domain: &[u8], body: &[u8]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(domain);
    hash.update((body.len() as u64).to_be_bytes());
    hash.update(body);
    hash.finalize().into()
}

pub(super) fn reservation_receipt_digest(
    operation: &[u8],
    order_or_batch: Digest32,
    before_root: Digest32,
    after_root: Digest32,
    height: u64,
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:DEFMI-RESERVATION-RECEIPT:v1");
    hash.update((operation.len() as u64).to_be_bytes());
    hash.update(operation);
    hash.update(order_or_batch);
    hash.update(before_root);
    hash.update(after_root);
    hash.update(height.to_be_bytes());
    hash.finalize().into()
}

pub(super) fn checked_credit(balance: u64, amount: u64) -> Result<u64, SettlementError> {
    let credited = balance
        .checked_add(amount)
        .ok_or_else(|| SettlementError::Reservation("credited balance overflowed".into()))?;
    if u128::from(credited) >= (1_u128 << RANGE_BITS) {
        return Err(SettlementError::Reservation(
            "credited balance exceeds the DeFMI range-proof domain".into(),
        ));
    }
    Ok(credited)
}

pub(super) fn checked_debit(balance: u64, amount: u64) -> Result<u64, SettlementError> {
    balance
        .checked_sub(amount)
        .ok_or(SettlementError::Insolvent)
}

pub(super) fn settlement_batch_digest(
    transition_digest: Digest32,
    members: &[OclobSettlementMemberReceipt],
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:DEFMI-ATOMIC-BATCH:v1");
    hash.update(transition_digest);
    hash.update((members.len() as u64).to_be_bytes());
    for member in members {
        hash.update(member.instruction_nullifier);
        hash.update(member.package_digest);
        hash.update(member.maker_order);
        hash.update(member.taker_order);
    }
    hash.finalize().into()
}

pub(super) fn reservation_kind_tag(kind: ReservationKind) -> u8 {
    match kind {
        ReservationKind::Cash => 1,
        ReservationKind::Securities => 2,
    }
}

pub(super) fn time_in_force_tag(value: TimeInForce) -> u8 {
    match value {
        TimeInForce::GoodTilCancelled => 1,
        TimeInForce::ImmediateOrCancel => 2,
    }
}

pub(super) fn reservation_status_tag(status: ReservationStatus) -> u8 {
    match status {
        ReservationStatus::Active => 1,
        ReservationStatus::Consumed => 2,
        ReservationStatus::Released => 3,
    }
}

pub(super) fn resource_id(name: &[u8]) -> Digest32 {
    Sha256::new()
        .chain_update(b"OCLOB:DEFMI-RESOURCE:v1")
        .chain_update(name)
        .finalize()
        .into()
}

#[derive(Debug, Error)]
pub enum SettlementError {
    #[error("fill is empty")]
    InvalidFill,
    #[error("cryptographic construction failed: {0}")]
    Cryptography(&'static str),
    #[error("distributed proof construction failed: {0}")]
    Proof(String),
    #[error("DeFMI accepted a replayed instruction")]
    ReplayAccepted,
    #[error("DeFMI conservation failed")]
    Insolvent,
    #[error("the independently built and committed DeFMI batch states diverged")]
    CanonicalDivergence,
    #[error("canonical readback failed: {0}")]
    Finality(String),
    #[error("canonical reservation failed: {0}")]
    Reservation(String),
}

impl Default for SettlementEngine {
    fn default() -> Self {
        Self::new(&mut OsRng).expect("static OCLOB demo settlement setup")
    }
}
