//! Post-quantum OCLOB match-settlement proof backed by a SINGLE unified
//! SHAKE256 VOLE-in-the-head circuit (`zkfmi-voleith`) over salted SHA-512
//! commitments (`zkfmi-crypto::commitment::HashCommitment`).
//!
//! Atomically binds in one zero-knowledge proof to `(policy, market_id, match_id,
//! agreed_quantity, agreed_price, securities_reservation, cash_reservation, defmi_statement_digest)`:
//!   1. `quantity`, `price`, `notional` open their respective salted SHA-512 commitments
//!      under canonical `(market_id, match_id, slot)` contexts.
//!   2. `quantity == agreed_quantity` and `price == agreed_price` match the certified
//!      7-node `AgreedRoundExecution` slot output.
//!   3. `notional == quantity * price` with exact 128-bit multiplication and zero upper 64 bits.
//!   4. The statement commits to the exact DeFMI `Operation::Fill` reservation IDs and
//!      `TransitionStatement::digest()` so a proof cannot be decoupled from its DeFMI Fill.
//!
//! Reserve sufficiency (`cash_remaining == cash_reserved - notional` and
//! `securities_remaining == securities_reserved - quantity`) is proved by the distributed
//! 7-node DeFMI PQC `Fill` VOLEith circuit (`defmi::pqc_notes::venue::transport`) without
//! ever exposing plaintext reserve balances to a single producer.

use crate::edge_client::AgreedRoundExecution;
use defmi::pqc_notes::{Digest512, Operation};
use defmi_avalanche_vm::research_pqc_notes::{
    BasisRequest, OperationRef, ProofChunk, TransitionRequest, MAX_PROOF_BYTES, PROOF_CHUNK_BYTES,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zkfmi_crypto::{
    commitment::{HashCommitment, OPENING_SALT_BYTES},
    mode::{DeploymentCryptoPolicy, ProofSecurity},
    pqc_proof::{AmountOpening, CommittedValue, DEFAULT_PQC_PROOF_LEVEL},
    voleith::{
        self,
        circuit::{Circuit, Core, Relation},
        gadgets::{arith, bytes, sha512::sha512},
    },
};

const SETTLEMENT_CTX_DOMAIN: &[u8] = b"OCLOB:PQC-SETTLEMENT:v3";
const COMMITMENT_DOMAIN: &[u8] = b"ZKFMI:SALTED-COMMITMENT:SHA512:v1";
const RELATION_DOMAIN: &[u8] = b"OCLOB:PQC-MATCH-SETTLEMENT-RELATION:v3";
const AMOUNT_BYTES: usize = 8;

pub fn settlement_context(market_id: &[u8; 32], match_id: &[u8; 32], slot: u32) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(SETTLEMENT_CTX_DOMAIN);
    hash.update(market_id);
    hash.update(match_id);
    hash.update(slot.to_be_bytes());
    hash.finalize().into()
}

/// Canonical market identifier derived from the market's base and quote assets.
pub fn canonical_market_id(base_asset: &[u8; 32], quote_asset: &[u8; 32]) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:PQC-MARKET-ID:v1");
    hash.update(base_asset);
    hash.update(quote_asset);
    hash.finalize().into()
}

/// Canonical per-slot match identifier bound to `(round_id, slot, public_output_sha256)`.
pub fn canonical_match_id(
    round_id: [u8; 32],
    slot: usize,
    public_output_sha256: [u8; 32],
) -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"OCLOB:PQC-MATCH-ID:v1");
    hash.update(round_id);
    hash.update((slot as u64).to_be_bytes());
    hash.update(public_output_sha256);
    hash.finalize().into()
}

/// One matched slot's post-quantum settlement proof together with the signed
/// DeFMI `defmivm.issuePqcNote{Begin,ProofChunk,Commit}` JSON RPC payloads.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcSlotSettlement {
    pub slot: usize,
    pub operation_id_hex: String,
    pub statement_digest_hex: String,
    pub proof_sha512_hex: String,
    pub proof: PqcMatchSettlementProof,
    pub begin_params: serde_json::Value,
    pub chunk_params: Vec<serde_json::Value>,
    pub commit_params: serde_json::Value,
}

impl PqcSlotSettlement {
    /// Decode `statement_digest_hex` as a canonical non-zero 64-byte `Digest512`.
    pub fn statement_digest(&self) -> Result<Digest512, String> {
        parse_digest512_hex(&self.statement_digest_hex, "statement_digest_hex")
    }

    /// Decode `operation_id_hex` as a canonical non-zero 64-byte `Digest512`.
    pub fn operation_id(&self) -> Result<Digest512, String> {
        parse_digest512_hex(&self.operation_id_hex, "operation_id_hex")
    }

    /// Decode `proof_sha512_hex` as a canonical non-zero 64-byte `Digest512`.
    pub fn proof_sha512(&self) -> Result<Digest512, String> {
        parse_digest512_hex(&self.proof_sha512_hex, "proof_sha512_hex")
    }
}

fn parse_digest512_hex(value: &str, label: &str) -> Result<Digest512, String> {
    if value.len() != 128
        || value
            .bytes()
            .any(|b| !b.is_ascii_digit() && !(b'a'..=b'f').contains(&b))
    {
        return Err(format!("{label} must be 128 lowercase hex characters"));
    }
    let bytes = hex::decode(value).map_err(|_| format!("{label} invalid hex"))?;
    let arr: [u8; 64] = bytes
        .try_into()
        .map_err(|_| format!("{label} must be 64 bytes"))?;
    if arr == [0u8; 64] {
        return Err(format!("{label} must be non-zero"));
    }
    Ok(Digest512::from_bytes(arr))
}

fn require_signed_rpc_envelope(params: &serde_json::Value, label: &str) -> Result<(), String> {
    if !params
        .get("approval")
        .is_some_and(serde_json::Value::is_object)
    {
        return Err(format!("{label} missing quorum approval object"));
    }
    let root = params
        .get("expectedBeforeRoot")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| format!("{label} missing expectedBeforeRoot"))?;
    if root.len() != 64 || hex::decode(root).is_err() {
        return Err(format!("{label} has invalid expectedBeforeRoot"));
    }
    Ok(())
}

/// Per-slot journal header persisted at `pqc-settlement-slot:{bundle_digest}:{slot}` without
/// inline chunks so every individual `MarketJournal` record stays bounded (< 1 MiB).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcSlotJournalHeader {
    pub slot: usize,
    pub operation_id_hex: String,
    pub statement_digest_hex: String,
    pub proof_sha512_hex: String,
    pub proof: PqcMatchSettlementProof,
    pub begin_params: serde_json::Value,
    pub chunk_count: usize,
    pub commit_params: serde_json::Value,
}

/// Crash-atomic manifest persisted last at `pqc-settlement:{id}` pointing to digest-keyed
/// per-slot headers and per-chunk payloads stored in `MarketJournal`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcRoundSettlementManifest {
    pub bundle_digest: String,
    pub round_id: [u8; 32],
    pub public_output_sha256: [u8; 32],
    pub slots: Vec<usize>,
}

/// Durable journal record carrying all matched slots' PQC proofs and DeFMI
/// PQC note settlement transactions for one agreed OCLOB matching round.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcRoundSettlementBundle {
    pub round_id: [u8; 32],
    pub public_output_sha256: [u8; 32],
    pub slots: Vec<PqcSlotSettlement>,
}

impl PqcRoundSettlementBundle {
    /// Canonical SHA-256 hex digest of this bundle for content-addressed journal staging.
    pub fn canonical_digest_hex(&self) -> Result<String, String> {
        let bytes = serde_json::to_vec(self).map_err(|e| e.to_string())?;
        Ok(hex::encode(Sha256::digest(&bytes)))
    }

    /// Verify that every matched slot carries a valid single-circuit VOLE-in-the-head
    /// settlement proof cryptographically bound to `expected_policy`, `market_id`,
    /// `(round_id, slot, output)`, the exact `AgreedRoundExecution` `(trade_quantity, trade_price)`,
    /// `canonical_pqc_operation_id`, the exact DeFMI `Operation::Fill` reservation IDs and
    /// `TransitionStatement::digest()`, and bounded, consistent `Begin`/`Chunk*`/`Commit` payloads.
    pub fn verify_all(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        market_id: [u8; 32],
        expected_round_id: [u8; 32],
        expected_output: [u8; 32],
        expected_slots: &[usize],
        expected_execution: &AgreedRoundExecution,
    ) -> Result<(), String> {
        if self.round_id != expected_round_id
            || self.public_output_sha256 != expected_output
            || self.slots.len() != expected_slots.len()
            || self.slots.is_empty()
        {
            return Err("PQC round settlement bundle differs from agreed matching round".into());
        }
        if expected_execution
            .receipts
            .first()
            .map(|r| r.public_output_sha256)
            != Some(expected_output)
        {
            return Err("agreed execution public_output_sha256 mismatch".into());
        }
        for (entry, expected_slot) in self.slots.iter().zip(expected_slots) {
            if entry.slot != *expected_slot {
                return Err("PQC slot settlement index does not match agreed slot".into());
            }
            let slot_exec = expected_execution
                .result
                .slots
                .get(*expected_slot)
                .ok_or("agreed execution omitted matched slot")?;
            if !slot_exec.matched || slot_exec.trade_quantity == 0 || slot_exec.trade_price == 0 {
                return Err("agreed execution slot is not a positive matched fill".into());
            }

            let op_id = entry.operation_id()?;
            let expected_op_id = crate::pqc_producer::canonical_pqc_operation_id(
                expected_policy,
                market_id,
                expected_round_id,
                *expected_slot,
                expected_output,
            )?;
            if op_id != expected_op_id {
                return Err(
                    "PQC slot operation_id_hex disagrees with canonical_pqc_operation_id".into(),
                );
            }
            let stmt_digest = entry.statement_digest()?;
            let proof_sha512 = entry.proof_sha512()?;

            // 1. Validate Begin payload using SSOT `TransitionRequest` schema & proof length bounds.
            require_signed_rpc_envelope(&entry.begin_params, "begin_params")?;
            let transition_val = entry
                .begin_params
                .get("transition")
                .ok_or("begin_params missing transition payload")?;
            let transition: TransitionRequest = serde_json::from_value(transition_val.clone())
                .map_err(|e| format!("begin_params transition schema invalid: {e}"))?;
            transition
                .statement
                .policy
                .require_same(expected_policy)
                .map_err(|_| "begin_params transition policy mismatch".to_owned())?;
            if transition.proof_len == 0 || transition.proof_len > MAX_PROOF_BYTES as u64 {
                return Err(format!(
                    "begin_params proof_len {} is outside (0, {MAX_PROOF_BYTES}]",
                    transition.proof_len
                ));
            }
            if transition.statement.operation_id != op_id
                || transition.proof_sha512 != proof_sha512
                || transition.statement.digest()? != stmt_digest
            {
                return Err(
                    "begin_params transition metadata does not match slot operation/statement/proof digests".into(),
                );
            }
            let expected_slot_u16 = u16::try_from(*expected_slot)
                .map_err(|_| "matched slot exceeds u16 range".to_owned())?;
            let (securities_reservation, cash_reservation) = match &transition.statement.operation {
                Operation::Fill {
                    round_id,
                    slot,
                    public_output_digest,
                    securities_reservation,
                    cash_reservation,
                } if *round_id == expected_round_id
                    && *slot == expected_slot_u16
                    && *public_output_digest == expected_output =>
                {
                    (*securities_reservation, *cash_reservation)
                }
                _ => {
                    return Err(
                        "begin_params transition operation is not bound to agreed OCLOB Fill round/slot/output".into(),
                    );
                }
            };
            match &transition.basis {
                BasisRequest::Reservations { reservation_ids }
                    if reservation_ids.as_slice() == [securities_reservation, cash_reservation] => {
                }
                _ => {
                    return Err(
                        "begin_params basis reservations do not match Fill operation reservations"
                            .into(),
                    );
                }
            }

            // 2. Validate Chunk payloads using bounded SSOT `ProofChunk` schema + full SHA-512 check.
            let proof_len_usize = transition.proof_len as usize;
            let expected_chunks = proof_len_usize.div_ceil(PROOF_CHUNK_BYTES);
            if entry.chunk_params.len() != expected_chunks {
                return Err(format!(
                    "chunk_params count {} disagrees with expected {expected_chunks}",
                    entry.chunk_params.len()
                ));
            }
            let mut reassembled = Vec::with_capacity(proof_len_usize);
            for (idx, chunk_val) in entry.chunk_params.iter().enumerate() {
                require_signed_rpc_envelope(chunk_val, "chunk_params")?;
                let chunk_body = chunk_val
                    .get("chunk")
                    .ok_or("chunk_params missing chunk payload")?;
                let chunk: ProofChunk = serde_json::from_value(chunk_body.clone())
                    .map_err(|e| format!("chunk_params[{idx}] schema invalid: {e}"))?;
                if chunk.operation_id != op_id
                    || chunk.index != idx as u32
                    || chunk.data.len() > PROOF_CHUNK_BYTES
                    || reassembled.len().saturating_add(chunk.data.len()) > proof_len_usize
                {
                    return Err(format!(
                        "chunk_params[{idx}] operationId, index, or bounded length mismatch"
                    ));
                }
                reassembled.extend_from_slice(&chunk.data);
            }
            let actual_sha512 = Digest512::from_bytes(Sha512::digest(&reassembled).into());
            if reassembled.len() != proof_len_usize || actual_sha512 != proof_sha512 {
                return Err("chunk_params reassembled proof length or SHA-512 mismatch".into());
            }

            // 3. Validate Commit payload using SSOT `OperationRef` schema.
            require_signed_rpc_envelope(&entry.commit_params, "commit_params")?;
            let commit_body = entry
                .commit_params
                .get("commit")
                .ok_or("commit_params missing commit payload")?;
            let commit_ref: OperationRef = serde_json::from_value(commit_body.clone())
                .map_err(|e| format!("commit_params schema invalid: {e}"))?;
            if commit_ref.operation_id != op_id {
                return Err("commit_params operationId mismatch".into());
            }

            // 4. Verify the slot's single-circuit VOLEith proof bound to agreed (qty, price),
            //    Fill reservations, and DeFMI TransitionStatement digest.
            let expected_match_id =
                canonical_match_id(expected_round_id, *expected_slot, expected_output);
            let binding = MatchSettlementBinding {
                market_id,
                match_id: expected_match_id,
                agreed_quantity: slot_exec.trade_quantity,
                agreed_price: slot_exec.trade_price,
                securities_reservation: *securities_reservation.as_bytes(),
                cash_reservation: *cash_reservation.as_bytes(),
                defmi_statement_digest: *stmt_digest.as_bytes(),
                quantity: HashCommitment(
                    entry
                        .proof
                        .quantity
                        .commitment
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid PQC quantity commitment length")?,
                ),
                price: HashCommitment(
                    entry
                        .proof
                        .price
                        .commitment
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid PQC price commitment length")?,
                ),
                notional: HashCommitment(
                    entry
                        .proof
                        .notional
                        .commitment
                        .as_slice()
                        .try_into()
                        .map_err(|_| "invalid PQC notional commitment length")?,
                ),
            };
            entry.proof.verify(expected_policy, &binding)?;
        }
        Ok(())
    }
}

/// Canonical verifier binding for an OCLOB post-quantum match settlement proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MatchSettlementBinding {
    pub market_id: [u8; 32],
    pub match_id: [u8; 32],
    pub agreed_quantity: u64,
    pub agreed_price: u64,
    pub securities_reservation: [u8; 64],
    pub cash_reservation: [u8; 64],
    pub defmi_statement_digest: [u8; 64],
    pub quantity: HashCommitment,
    pub price: HashCommitment,
    pub notional: HashCommitment,
}

/// Single-circuit post-quantum settlement proof for one OCLOB match leg.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PqcMatchSettlementProof {
    pub policy: DeploymentCryptoPolicy,
    pub market_id: [u8; 32],
    pub match_id: [u8; 32],
    pub agreed_quantity: u64,
    pub agreed_price: u64,
    pub securities_reservation: Vec<u8>,
    pub cash_reservation: Vec<u8>,
    pub defmi_statement_digest: Vec<u8>,
    pub quantity: CommittedValue,
    pub price: CommittedValue,
    pub notional: CommittedValue,
    pub proof: Vec<u8>,
}

struct MatchSettlementWitness {
    quantity: AmountOpening,
    price: AmountOpening,
    notional: AmountOpening,
}

struct OclobMatchSettlementRelation {
    policy_bytes: Vec<u8>,
    market_id: [u8; 32],
    match_id: [u8; 32],
    agreed_quantity: u64,
    agreed_price: u64,
    securities_reservation: [u8; 64],
    cash_reservation: [u8; 64],
    defmi_statement_digest: [u8; 64],
    quantity: CommittedValue,
    price: CommittedValue,
    notional: CommittedValue,
}

fn assert_salted_u64_commitment<C: Core>(
    circuit: &mut Circuit<C>,
    policy_bytes: &[u8],
    committed: &CommittedValue,
    value_be: &[bytes::Byte<C::Wire>],
    salt: &[bytes::Byte<C::Wire>],
) {
    let mut preimage = Vec::with_capacity(
        COMMITMENT_DOMAIN.len() + policy_bytes.len() + 32 + 8 + AMOUNT_BYTES + OPENING_SALT_BYTES,
    );
    preimage.extend(bytes::constant(COMMITMENT_DOMAIN));
    preimage.extend(bytes::constant(policy_bytes));
    preimage.extend(bytes::constant(&committed.object_context));
    preimage.extend(bytes::constant(&(AMOUNT_BYTES as u64).to_be_bytes()));
    preimage.extend_from_slice(value_be);
    preimage.extend_from_slice(salt);
    let digest = sha512(circuit, &preimage);
    bytes::assert_equal(circuit, &digest, &bytes::constant(&committed.commitment));
}

impl Relation for OclobMatchSettlementRelation {
    type Witness = MatchSettlementWitness;

    fn statement(&self) -> Vec<u8> {
        let mut out = RELATION_DOMAIN.to_vec();
        out.extend_from_slice(&(self.policy_bytes.len() as u64).to_be_bytes());
        out.extend_from_slice(&self.policy_bytes);
        out.extend_from_slice(&self.market_id);
        out.extend_from_slice(&self.match_id);
        out.extend_from_slice(&self.agreed_quantity.to_be_bytes());
        out.extend_from_slice(&self.agreed_price.to_be_bytes());
        out.extend_from_slice(&self.securities_reservation);
        out.extend_from_slice(&self.cash_reservation);
        out.extend_from_slice(&self.defmi_statement_digest);
        for item in [&self.quantity, &self.price, &self.notional] {
            out.extend_from_slice(&item.object_context);
            out.extend_from_slice(&item.commitment);
        }
        out
    }

    fn synthesize<C: Core>(&self, circuit: &mut Circuit<C>, witness: Option<&Self::Witness>) {
        let qty_be = witness.map(|w| w.quantity.value().to_be_bytes());
        let qty_bytes = bytes::secret(circuit, AMOUNT_BYTES, qty_be.as_ref().map(AsRef::as_ref));
        let qty_salt = bytes::secret(
            circuit,
            OPENING_SALT_BYTES,
            witness.map(|w| w.quantity.opening().secret_bytes().as_slice()),
        );
        let price_be = witness.map(|w| w.price.value().to_be_bytes());
        let price_bytes =
            bytes::secret(circuit, AMOUNT_BYTES, price_be.as_ref().map(AsRef::as_ref));
        let price_salt = bytes::secret(
            circuit,
            OPENING_SALT_BYTES,
            witness.map(|w| w.price.opening().secret_bytes().as_slice()),
        );
        let notional_salt = bytes::secret(
            circuit,
            OPENING_SALT_BYTES,
            witness.map(|w| w.notional.opening().secret_bytes().as_slice()),
        );

        // 1. Constrain secret openings to match the certified agreed execution (quantity, price).
        bytes::assert_equal(
            circuit,
            &qty_bytes,
            &bytes::constant(&self.agreed_quantity.to_be_bytes()),
        );
        bytes::assert_equal(
            circuit,
            &price_bytes,
            &bytes::constant(&self.agreed_price.to_be_bytes()),
        );

        // 2. Exact 128-bit product: notional = quantity * price, with zero upper 64 bits.
        let qty_bits = arith::from_be_bytes(&qty_bytes);
        let price_bits = arith::from_be_bytes(&price_bytes);
        let prod_bits = arith::mul(circuit, &qty_bits, &price_bits);
        for high_bit in &prod_bits[64..] {
            circuit.assert_zero(*high_bit);
        }
        let notional_bits = &prod_bits[..64];
        let notional_bytes = arith::to_be_bytes(notional_bits);

        // 3. All three SHA-512 commitments open consistently inside the same circuit.
        assert_salted_u64_commitment(
            circuit,
            &self.policy_bytes,
            &self.quantity,
            &qty_bytes,
            &qty_salt,
        );
        assert_salted_u64_commitment(
            circuit,
            &self.policy_bytes,
            &self.price,
            &price_bytes,
            &price_salt,
        );
        assert_salted_u64_commitment(
            circuit,
            &self.policy_bytes,
            &self.notional,
            &notional_bytes,
            &notional_salt,
        );
    }
}

impl PqcMatchSettlementProof {
    #[allow(clippy::too_many_arguments)]
    pub fn prove(
        policy: DeploymentCryptoPolicy,
        market_id: [u8; 32],
        match_id: [u8; 32],
        securities_reservation: [u8; 64],
        cash_reservation: [u8; 64],
        defmi_statement_digest: [u8; 64],
        quantity: AmountOpening,
        price: AmountOpening,
        notional: AmountOpening,
    ) -> Result<Self, String> {
        if market_id == [0u8; 32]
            || match_id == [0u8; 32]
            || securities_reservation == [0u8; 64]
            || cash_reservation == [0u8; 64]
            || defmi_statement_digest == [0u8; 64]
        {
            return Err("OCLOB PQC settlement requires non-zero market, match, reservation, and statement digests".to_owned());
        }
        policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "OCLOB PQC settlement requires PqcMode::On".to_owned())?;
        let agreed_quantity = quantity.value();
        let agreed_price = price.value();
        if agreed_quantity == 0 || agreed_price == 0 {
            return Err("OCLOB PQC settlement requires positive quantity and price".to_owned());
        }
        let expected_notional = agreed_quantity
            .checked_mul(agreed_price)
            .ok_or_else(|| "OCLOB PQC settlement quantity * price overflow".to_owned())?;
        if notional.value() != expected_notional {
            return Err("OCLOB PQC settlement witness arithmetic mismatch".to_owned());
        }
        let policy_bytes = policy.encode().map_err(|e| e.to_string())?;
        let commit_slot = |slot: u32, opening: &AmountOpening| -> Result<CommittedValue, String> {
            let ctx = settlement_context(&market_id, &match_id, slot);
            let comm = opening.commit(&policy, &ctx).map_err(|e| e.to_string())?;
            Ok(CommittedValue::new(ctx, comm))
        };
        let qty_val = commit_slot(0, &quantity)?;
        let price_val = commit_slot(1, &price)?;
        let notional_val = commit_slot(2, &notional)?;

        let relation = OclobMatchSettlementRelation {
            policy_bytes,
            market_id,
            match_id,
            agreed_quantity,
            agreed_price,
            securities_reservation,
            cash_reservation,
            defmi_statement_digest,
            quantity: qty_val.clone(),
            price: price_val.clone(),
            notional: notional_val.clone(),
        };
        let witness = MatchSettlementWitness {
            quantity,
            price,
            notional,
        };
        let proof = voleith::prove(DEFAULT_PQC_PROOF_LEVEL, &relation, &witness)
            .map_err(|e| format!("failed to prove OCLOB PQC settlement: {e}"))?;
        Ok(Self {
            policy,
            market_id,
            match_id,
            agreed_quantity,
            agreed_price,
            securities_reservation: securities_reservation.to_vec(),
            cash_reservation: cash_reservation.to_vec(),
            defmi_statement_digest: defmi_statement_digest.to_vec(),
            quantity: qty_val,
            price: price_val,
            notional: notional_val,
            proof,
        })
    }

    pub fn verify(
        &self,
        expected_policy: &DeploymentCryptoPolicy,
        binding: &MatchSettlementBinding,
    ) -> Result<(), String> {
        if binding.market_id == [0u8; 32]
            || binding.match_id == [0u8; 32]
            || binding.agreed_quantity == 0
            || binding.agreed_price == 0
            || binding.securities_reservation == [0u8; 64]
            || binding.cash_reservation == [0u8; 64]
            || binding.defmi_statement_digest == [0u8; 64]
            || self.market_id != binding.market_id
            || self.match_id != binding.match_id
            || self.agreed_quantity != binding.agreed_quantity
            || self.agreed_price != binding.agreed_price
            || self.securities_reservation.as_slice() != binding.securities_reservation.as_slice()
            || self.cash_reservation.as_slice() != binding.cash_reservation.as_slice()
            || self.defmi_statement_digest.as_slice() != binding.defmi_statement_digest.as_slice()
        {
            return Err("OCLOB PQC settlement binding mismatch".to_owned());
        }
        expected_policy
            .require_proof_security(ProofSecurity::PostQuantum)
            .map_err(|_| "OCLOB PQC settlement requires PqcMode::On".to_owned())?;
        expected_policy
            .require_same(&self.policy)
            .map_err(|_| "OCLOB PQC settlement policy mismatch".to_owned())?;
        let check_ctx = |val: &CommittedValue, slot: u32| -> bool {
            val.object_context == settlement_context(&binding.market_id, &binding.match_id, slot)
                && val.commitment.len() == 64
        };
        if !check_ctx(&self.quantity, 0)
            || !check_ctx(&self.price, 1)
            || !check_ctx(&self.notional, 2)
            || self.quantity.commitment != binding.quantity.0.to_vec()
            || self.price.commitment != binding.price.0.to_vec()
            || self.notional.commitment != binding.notional.0.to_vec()
        {
            return Err("OCLOB PQC settlement context or canonical commitment mismatch".to_owned());
        }
        let policy_bytes = self.policy.encode().map_err(|e| e.to_string())?;
        let relation = OclobMatchSettlementRelation {
            policy_bytes,
            market_id: self.market_id,
            match_id: self.match_id,
            agreed_quantity: self.agreed_quantity,
            agreed_price: self.agreed_price,
            securities_reservation: binding.securities_reservation,
            cash_reservation: binding.cash_reservation,
            defmi_statement_digest: binding.defmi_statement_digest,
            quantity: self.quantity.clone(),
            price: self.price.clone(),
            notional: self.notional.clone(),
        };
        voleith::verify(DEFAULT_PQC_PROOF_LEVEL, &relation, &self.proof)
            .map_err(|_| "invalid OCLOB PQC match settlement proof".to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zkfmi_crypto::{mode::PqcMode, suite::Version};

    #[test]
    fn oclob_single_circuit_pqc_settlement_binds_product_reservations_and_statement() {
        let policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "oclob-pqc-on-e2e".to_owned(),
            mode: PqcMode::On,
        };
        let market_id = [0x11; 32];
        let match_id = [0x22; 32];
        let sec_res = [0x33; 64];
        let cash_res = [0x44; 64];
        let stmt_digest = [0x55; 64];
        let proof = PqcMatchSettlementProof::prove(
            policy.clone(),
            market_id,
            match_id,
            sec_res,
            cash_res,
            stmt_digest,
            AmountOpening::generate(50).unwrap(),
            AmountOpening::generate(102).unwrap(),
            AmountOpening::generate(5_100).unwrap(),
        )
        .unwrap();
        let binding = MatchSettlementBinding {
            market_id,
            match_id,
            agreed_quantity: 50,
            agreed_price: 102,
            securities_reservation: sec_res,
            cash_reservation: cash_res,
            defmi_statement_digest: stmt_digest,
            quantity: HashCommitment(proof.quantity.commitment.clone().try_into().unwrap()),
            price: HashCommitment(proof.price.commitment.clone().try_into().unwrap()),
            notional: HashCommitment(proof.notional.commitment.clone().try_into().unwrap()),
        };
        proof.verify(&policy, &binding).unwrap();

        // Cross-match, wrong price, wrong reservation, and wrong DeFMI statement must all fail.
        let mut wrong_match = binding;
        wrong_match.match_id = [0x99; 32];
        assert!(proof.verify(&policy, &wrong_match).is_err());

        let mut wrong_price = binding;
        wrong_price.agreed_price = 103;
        assert!(proof.verify(&policy, &wrong_price).is_err());

        let mut wrong_stmt = binding;
        wrong_stmt.defmi_statement_digest = [0x77; 64];
        assert!(proof.verify(&policy, &wrong_stmt).is_err());

        let wrong_policy = DeploymentCryptoPolicy {
            version: Version::V1,
            deployment_id: "other-oclob-deployment".to_owned(),
            mode: PqcMode::On,
        };
        assert!(proof.verify(&wrong_policy, &binding).is_err());

        // Arithmetic violation (wrong product) must fail at prove time.
        assert!(PqcMatchSettlementProof::prove(
            policy,
            market_id,
            match_id,
            sec_res,
            cash_res,
            stmt_digest,
            AmountOpening::generate(50).unwrap(),
            AmountOpening::generate(102).unwrap(),
            AmountOpening::generate(5_000).unwrap(),
        )
        .is_err());
    }
}
