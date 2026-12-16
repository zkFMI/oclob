use super::*;

/// Hiding precommitment placed in the public manifest before DeKYX evidence is
/// created for that manifest.  `SecretOrder::to_secret_wire` includes fresh
/// nonce and salt material, so small price and quantity domains cannot be
/// enumerated from this digest.
pub fn settlement_capability_commitment(order: &SecretOrder, signer: &Digest32) -> Digest32 {
    let wire = order.to_secret_wire();
    Sha256::new()
        .chain_update(SETTLEMENT_CAPABILITY_COMMITMENT_DOMAIN)
        .chain_update((wire.len() as u64).to_be_bytes())
        .chain_update(wire)
        .chain_update(signer)
        .finalize()
        .into()
}

pub(super) fn preauthorized_settlement_commitment(permit_digest: Digest32) -> Digest32 {
    Sha256::new()
        .chain_update(PREAUTHORIZED_SETTLEMENT_DOMAIN)
        .chain_update(permit_digest)
        .finalize()
        .into()
}

/// Evaluate the unique degree-(threshold - 1) Lagrange polynomial through `basis`
/// at `x_target`, used to check that all shares lie on one consistent Shamir polynomial.
pub(super) fn interpolate_at(basis: &[(Scalar, Scalar)], x_target: Scalar) -> Scalar {
    let mut acc = Scalar::ZERO;
    for (i, (x_i, y_i)) in basis.iter().enumerate() {
        let mut num = Scalar::ONE;
        let mut den = Scalar::ONE;
        for (j, (x_j, _)) in basis.iter().enumerate() {
            if i == j {
                continue;
            }
            num *= x_target - x_j;
            den *= x_i - x_j;
        }
        acc += y_i * num * den.invert();
    }
    acc
}

/// Reconstruct the one-order capability key from any three distinct,
/// participant-signed and salted SHA-256 commitment-verified node shares.
/// Two shares always fail; when more than `SETTLEMENT_KEY_THRESHOLD` shares are
/// provided, searches all 3-share subsets so a corrupt share mixed into a larger
/// quorum cannot DoS reconstruction when at least 3 honest shares match
/// `manifest.settlement_key_digest`.
pub fn reconstruct_settlement_capability_key(
    manifest: &EdgeOrderManifest,
    shares: &[CapabilityKeyShare],
    now: u64,
) -> Result<SettlementCapabilityKey, EdgeError> {
    manifest.verify(now)?;
    if shares.len() < SETTLEMENT_KEY_THRESHOLD || shares.len() > MPC_PARTIES {
        return Err(EdgeError::CapabilityKeyThreshold);
    }
    let mut parties = BTreeSet::new();
    let expected_key_salt = shares[0].key_salt;
    let mut points = Vec::with_capacity(shares.len());
    for share in shares {
        if !parties.insert(share.party) || share.key_salt != expected_key_salt {
            return Err(EdgeError::CapabilityKeyThreshold);
        }
        share.verify(manifest, share.party, now)?;
        let x_i = Scalar::from(u64::from(share.party) + 1);
        let y_i = canonical_scalar(share.value).map_err(|_| EdgeError::CapabilityKeyShare)?;
        points.push((x_i, y_i));
    }
    let n = points.len();
    for i in 0..n {
        for j in (i + 1)..n {
            for k in (j + 1)..n {
                let basis = [points[i], points[j], points[k]];
                let secret = interpolate_at(&basis, Scalar::ZERO);
                let key_bytes = secret.to_bytes();
                if secret != Scalar::ZERO
                    && settlement_key_digest(&key_bytes, &expected_key_salt)
                        == manifest.settlement_key_digest
                {
                    return Ok(SettlementCapabilityKey {
                        key: key_bytes,
                        salt: expected_key_salt,
                    });
                }
            }
        }
    }
    Err(EdgeError::CapabilityKeyThreshold)
}

/// Strictly verify at admission/audit time that ALL `MPC_PARTIES` settlement key
/// shares lie on a single degree-`(SETTLEMENT_KEY_THRESHOLD - 1)` Shamir polynomial
/// and reconstruct to `manifest.settlement_key_digest`.
pub fn verify_settlement_key_share_consistency(
    manifest: &EdgeOrderManifest,
    all_shares: &[CapabilityKeyShare],
    now: u64,
) -> Result<(), EdgeError> {
    manifest.verify(now)?;
    if all_shares.len() != MPC_PARTIES {
        return Err(EdgeError::CapabilityKeyThreshold);
    }
    let mut parties = BTreeSet::new();
    let expected_key_salt = all_shares[0].key_salt;
    let mut points = Vec::with_capacity(all_shares.len());
    for share in all_shares {
        if !parties.insert(share.party) || share.key_salt != expected_key_salt {
            return Err(EdgeError::CapabilityKeyThreshold);
        }
        share.verify(manifest, share.party, now)?;
        let x_i = Scalar::from(u64::from(share.party) + 1);
        let y_i = canonical_scalar(share.value).map_err(|_| EdgeError::CapabilityKeyShare)?;
        points.push((x_i, y_i));
    }
    let basis = &points[..SETTLEMENT_KEY_THRESHOLD];
    for &(x_extra, y_extra) in &points[SETTLEMENT_KEY_THRESHOLD..] {
        if interpolate_at(basis, x_extra) != y_extra {
            return Err(EdgeError::CapabilityKeyShare);
        }
    }
    let secret = interpolate_at(basis, Scalar::ZERO);
    let key_bytes = secret.to_bytes();
    if secret == Scalar::ZERO
        || settlement_key_digest(&key_bytes, &expected_key_salt) != manifest.settlement_key_digest
    {
        return Err(EdgeError::CapabilityKeyThreshold);
    }
    Ok(())
}

pub(super) fn order_values(order: &SecretOrder) -> [Scalar; MATCH_FIELD_COUNT] {
    [
        Scalar::from(u64::from(order.side().wire())),
        Scalar::from(order.limit_price()),
        Scalar::from(order.quantity()),
        Scalar::from(match order.time_in_force() {
            TimeInForce::GoodTilCancelled => 1_u64,
            TimeInForce::ImmediateOrCancel => 2_u64,
        }),
        Scalar::from(order.expires_at()),
        Scalar::from(u64::from(matches!(
            order.time_in_force(),
            TimeInForce::GoodTilCancelled
        ))),
    ]
}

pub(super) fn evaluate(coefficients: &[Scalar; VSS_COEFFICIENTS], x: Scalar) -> Scalar {
    coefficients[0] + coefficients[1] * x + coefficients[2] * x * x
}

pub(super) fn random_nonzero_scalar<R: RngCore + CryptoRng>(rng: &mut R) -> Scalar {
    loop {
        let value = Scalar::random(&mut *rng);
        if value != Scalar::ZERO {
            return value;
        }
    }
}

pub(super) fn random_nonzero_salt<R: RngCore + CryptoRng>(rng: &mut R) -> [u8; 32] {
    loop {
        let mut salt = [0_u8; 32];
        rng.fill_bytes(&mut salt);
        if salt != [0_u8; 32] {
            return salt;
        }
    }
}

pub(super) fn settlement_key_digest(key: &[u8; 32], key_salt: &[u8; 32]) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(SETTLEMENT_KEY_DIGEST_DOMAIN);
    hash.update(key);
    hash.update(key_salt);
    hash.finalize().into()
}

pub(super) fn settlement_key_share_commitment(
    party: u16,
    share_value: &[u8; 32],
    share_salt: &[u8; 32],
) -> Digest32 {
    let mut hash = Sha256::new();
    hash.update(SETTLEMENT_KEY_SHARE_COMMIT_DOMAIN);
    hash.update(party.to_be_bytes());
    hash.update(share_value);
    hash.update(share_salt);
    hash.finalize().into()
}

pub(super) fn vss_key() -> Pedersen {
    // Settlement shares are consumed by DeFMI's threshold proof parties.
    // Using the same generators makes the signed edge-manifest constants the
    // public statements of the later zkPI, limit and reserve proofs.
    Pedersen::new(b"qomm:defmi:v1")
}

pub(super) fn verify_constant_terms(
    order: &SecretOrder,
    blindings: &[[u8; 32]; MATCH_FIELD_COUNT],
    manifest: &EdgeOrderManifest,
) -> Result<(), EdgeError> {
    let key = vss_key();
    for (field, value) in order_values(order).into_iter().enumerate() {
        let blinding = canonical_scalar(blindings[field])?;
        let expected = key.commit(&value, &blinding).compress().to_bytes();
        if expected != manifest.field_commitments[field][0] {
            return Err(EdgeError::Capability);
        }
    }
    Ok(())
}

pub(super) fn settlement_capability_signature_body(
    order_commitment: OrderCommitment,
    capability_commitment: Digest32,
    eligibility_commitment: Digest32,
    eligibility_evidence: &[u8],
    blindings: &[[u8; 32]; MATCH_FIELD_COUNT],
) -> Vec<u8> {
    let mut hash = Sha256::new();
    hash.update(SETTLEMENT_CAPABILITY_SIGNATURE_DOMAIN);
    hash.update(order_commitment.0);
    hash.update(capability_commitment);
    hash.update(eligibility_commitment);
    hash.update((eligibility_evidence.len() as u64).to_be_bytes());
    hash.update(eligibility_evidence);
    for blinding in blindings {
        hash.update(blinding);
    }
    hash.finalize().to_vec()
}

pub(super) fn manifest_signature_body(commitment: OrderCommitment) -> Vec<u8> {
    [MANIFEST_SIGNATURE_DOMAIN, &commitment.0].concat()
}

pub(super) fn canonical_scalar(bytes: [u8; 32]) -> Result<Scalar, EdgeError> {
    Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).ok_or(EdgeError::Share)
}

pub(super) fn scalar_le_bytes_to_decimal(bytes: [u8; 32]) -> String {
    const BASE: u64 = 1_000_000_000;
    let mut limbs = vec![0_u32];
    for byte in bytes.into_iter().rev() {
        let mut carry = u64::from(byte);
        for limb in &mut limbs {
            let next = u64::from(*limb) * 256 + carry;
            *limb = (next % BASE) as u32;
            carry = next / BASE;
        }
        while carry != 0 {
            limbs.push((carry % BASE) as u32);
            carry /= BASE;
        }
    }
    while limbs.len() > 1 && limbs.last() == Some(&0) {
        limbs.pop();
    }
    let mut output = limbs.pop().unwrap_or_default().to_string();
    for limb in limbs.iter().rev() {
        output.push_str(&format!("{limb:09}"));
    }
    output
}

pub(super) fn seal_share<R: RngCore + CryptoRng>(
    share: &PartyOrderShare,
    recipient: &NodeEncryptionKey,
    rng: &mut R,
) -> Result<SealedPartyShare, EdgeError> {
    let clear = encode_fixed_clear(share, rng)?;
    let encapsulated = HybridKemEncapsulator
        .encapsulate(&recipient.0)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    let kem_ciphertext = encapsulated.ciphertext;
    let shared = encapsulated.shared_secret;
    let key = derive_envelope_key(
        &shared,
        share.party,
        share.commitment,
        recipient.fingerprint(),
        &kem_ciphertext,
    );
    let mut nonce = [0_u8; 12];
    rng.fill_bytes(&mut nonce);
    let mut envelope = SealedPartyShare {
        version: VERSION,
        party: share.party,
        commitment: share.commitment,
        recipient: recipient.fingerprint(),
        suite: Suite::new(SuiteId::X25519MlKem768),
        kem_ciphertext,
        nonce,
        ciphertext: Vec::new(),
    };
    envelope.ciphertext = encrypt(&key, &nonce, &clear, &envelope_aad(&envelope))?;
    Ok(envelope)
}

pub(super) fn seal_capability_key_share<R: RngCore + CryptoRng>(
    share: &CapabilityKeyShare,
    recipient: &NodeEncryptionKey,
    rng: &mut R,
) -> Result<SealedCapabilityKeyShare, EdgeError> {
    let mut clear = encode_capability_key_share_clear(share, rng)?;
    let encapsulated = HybridKemEncapsulator
        .encapsulate(&recipient.0)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    let kem_ciphertext = encapsulated.ciphertext;
    let shared = encapsulated.shared_secret;
    let key = derive_capability_key_share_envelope_key(
        &shared,
        share.party,
        share.order_commitment,
        share.capability_commitment,
        recipient.fingerprint(),
        &kem_ciphertext,
    );
    let mut nonce = [0_u8; 12];
    rng.fill_bytes(&mut nonce);
    let mut envelope = SealedCapabilityKeyShare {
        version: VERSION,
        party: share.party,
        order_commitment: share.order_commitment,
        capability_commitment: share.capability_commitment,
        recipient: recipient.fingerprint(),
        suite: Suite::new(SuiteId::X25519MlKem768),
        kem_ciphertext,
        nonce,
        ciphertext: Vec::new(),
    };
    envelope.ciphertext = encrypt(
        &key,
        &nonce,
        &clear,
        &capability_key_share_envelope_aad(&envelope),
    )?;
    clear.fill(0);
    Ok(envelope)
}

pub(super) fn seal_settlement_clear<R: RngCore + CryptoRng>(
    capability: &SettlementCapabilityClear,
    order_commitment: OrderCommitment,
    capability_commitment: Digest32,
    key: &SettlementCapabilityKey,
    rng: &mut R,
) -> Result<SealedSettlementCapability, EdgeError> {
    let mut clear = encode_settlement_clear(capability, rng)?;
    let mut nonce = [0_u8; 12];
    rng.fill_bytes(&mut nonce);
    let mut envelope = SealedSettlementCapability {
        version: VERSION,
        order_commitment,
        capability_commitment,
        nonce,
        ciphertext: Vec::new(),
    };
    envelope.ciphertext = encrypt(
        &key.key,
        &nonce,
        &clear,
        &settlement_envelope_aad(&envelope),
    )?;
    clear.fill(0);
    Ok(envelope)
}

pub(super) fn encode_fixed_clear<R: RngCore + CryptoRng>(
    share: &PartyOrderShare,
    rng: &mut R,
) -> Result<Vec<u8>, EdgeError> {
    let encoded = serde_json::to_vec(share).map_err(|error| EdgeError::Wire(error.to_string()))?;
    let header = SHARE_CLEAR_DOMAIN.len() + 4;
    if header + encoded.len() > SEALED_SHARE_CLEAR_BYTES {
        return Err(EdgeError::Wire(
            "party share exceeds fixed clear frame".into(),
        ));
    }
    let mut clear = vec![0_u8; SEALED_SHARE_CLEAR_BYTES];
    clear[..SHARE_CLEAR_DOMAIN.len()].copy_from_slice(SHARE_CLEAR_DOMAIN);
    clear[SHARE_CLEAR_DOMAIN.len()..header].copy_from_slice(&(encoded.len() as u32).to_be_bytes());
    clear[header..header + encoded.len()].copy_from_slice(&encoded);
    rng.fill_bytes(&mut clear[header + encoded.len()..]);
    Ok(clear)
}

pub(super) fn decode_fixed_clear(clear: &[u8]) -> Result<PartyOrderShare, EdgeError> {
    if clear.len() != SEALED_SHARE_CLEAR_BYTES || !clear.starts_with(SHARE_CLEAR_DOMAIN) {
        return Err(EdgeError::Envelope);
    }
    let start = SHARE_CLEAR_DOMAIN.len();
    let length = u32::from_be_bytes(
        clear[start..start + 4]
            .try_into()
            .expect("four-byte fixed frame length"),
    ) as usize;
    let payload_start = start + 4;
    let payload_end = payload_start
        .checked_add(length)
        .filter(|end| *end <= clear.len())
        .ok_or(EdgeError::Envelope)?;
    serde_json::from_slice(&clear[payload_start..payload_end]).map_err(|_| EdgeError::Envelope)
}

pub(super) fn encode_capability_key_share_clear<R: RngCore + CryptoRng>(
    share: &CapabilityKeyShare,
    rng: &mut R,
) -> Result<Vec<u8>, EdgeError> {
    let mut encoded =
        serde_json::to_vec(share).map_err(|error| EdgeError::Wire(error.to_string()))?;
    let header = CAPABILITY_KEY_SHARE_CLEAR_DOMAIN.len() + 4;
    if header + encoded.len() > SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES {
        encoded.fill(0);
        return Err(EdgeError::Wire(
            "capability-key share exceeds fixed clear frame".into(),
        ));
    }
    let mut clear = vec![0_u8; SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES];
    clear[..CAPABILITY_KEY_SHARE_CLEAR_DOMAIN.len()]
        .copy_from_slice(CAPABILITY_KEY_SHARE_CLEAR_DOMAIN);
    clear[CAPABILITY_KEY_SHARE_CLEAR_DOMAIN.len()..header]
        .copy_from_slice(&(encoded.len() as u32).to_be_bytes());
    clear[header..header + encoded.len()].copy_from_slice(&encoded);
    encoded.fill(0);
    rng.fill_bytes(&mut clear[header + encoded.len()..]);
    Ok(clear)
}

pub(super) fn decode_capability_key_share_clear(
    clear: &[u8],
) -> Result<CapabilityKeyShare, EdgeError> {
    if clear.len() != SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES
        || !clear.starts_with(CAPABILITY_KEY_SHARE_CLEAR_DOMAIN)
    {
        return Err(EdgeError::Envelope);
    }
    let start = CAPABILITY_KEY_SHARE_CLEAR_DOMAIN.len();
    let length = u32::from_be_bytes(
        clear[start..start + 4]
            .try_into()
            .expect("four-byte fixed frame length"),
    ) as usize;
    let payload_start = start + 4;
    let payload_end = payload_start
        .checked_add(length)
        .filter(|end| *end <= clear.len())
        .ok_or(EdgeError::Envelope)?;
    serde_json::from_slice(&clear[payload_start..payload_end]).map_err(|_| EdgeError::Envelope)
}

pub(super) fn encode_settlement_clear<R: RngCore + CryptoRng>(
    capability: &SettlementCapabilityClear,
    rng: &mut R,
) -> Result<Vec<u8>, EdgeError> {
    let encoded =
        serde_json::to_vec(capability).map_err(|error| EdgeError::Wire(error.to_string()))?;
    let header = SETTLEMENT_CAPABILITY_CLEAR_DOMAIN.len() + 4;
    if header + encoded.len() > SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES {
        return Err(EdgeError::Wire(
            "settlement capability exceeds fixed clear frame".into(),
        ));
    }
    let mut clear = vec![0_u8; SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES];
    clear[..SETTLEMENT_CAPABILITY_CLEAR_DOMAIN.len()]
        .copy_from_slice(SETTLEMENT_CAPABILITY_CLEAR_DOMAIN);
    clear[SETTLEMENT_CAPABILITY_CLEAR_DOMAIN.len()..header]
        .copy_from_slice(&(encoded.len() as u32).to_be_bytes());
    clear[header..header + encoded.len()].copy_from_slice(&encoded);
    rng.fill_bytes(&mut clear[header + encoded.len()..]);
    Ok(clear)
}

pub(super) fn decode_settlement_clear(
    clear: &[u8],
) -> Result<SettlementCapabilityClear, EdgeError> {
    if clear.len() != SEALED_SETTLEMENT_CAPABILITY_CLEAR_BYTES
        || !clear.starts_with(SETTLEMENT_CAPABILITY_CLEAR_DOMAIN)
    {
        return Err(EdgeError::Envelope);
    }
    let start = SETTLEMENT_CAPABILITY_CLEAR_DOMAIN.len();
    let length = u32::from_be_bytes(
        clear[start..start + 4]
            .try_into()
            .expect("four-byte fixed frame length"),
    ) as usize;
    let payload_start = start + 4;
    let payload_end = payload_start
        .checked_add(length)
        .filter(|end| *end <= clear.len())
        .ok_or(EdgeError::Envelope)?;
    serde_json::from_slice(&clear[payload_start..payload_end]).map_err(|_| EdgeError::Envelope)
}

pub(super) fn derive_envelope_key(
    shared: &[u8],
    party: u16,
    commitment: OrderCommitment,
    recipient: Digest32,
    kem_ciphertext: &[u8],
) -> Digest32 {
    let salt = [SHARE_ENVELOPE_DOMAIN, &commitment.0, &party.to_be_bytes()].concat();
    let pseudorandom = hmac_sha256(&salt, shared);
    let info = [
        SHARE_ENVELOPE_DOMAIN,
        &recipient,
        kem_ciphertext,
        &commitment.0,
        &[1_u8],
    ]
    .concat();
    hmac_sha256(&pseudorandom, &info)
}

pub(super) fn derive_capability_key_share_envelope_key(
    shared: &[u8],
    party: u16,
    order_commitment: OrderCommitment,
    capability_commitment: Digest32,
    recipient: Digest32,
    kem_ciphertext: &[u8],
) -> Digest32 {
    let salt = [
        CAPABILITY_KEY_SHARE_ENVELOPE_DOMAIN,
        &order_commitment.0,
        &capability_commitment,
        &party.to_be_bytes(),
    ]
    .concat();
    let pseudorandom = hmac_sha256(&salt, shared);
    let info = [
        CAPABILITY_KEY_SHARE_ENVELOPE_DOMAIN,
        &recipient,
        kem_ciphertext,
        &party.to_be_bytes(),
        &order_commitment.0,
        &capability_commitment,
        &[1_u8],
    ]
    .concat();
    hmac_sha256(&pseudorandom, &info)
}

pub(super) fn capability_key_share_envelope_aad(envelope: &SealedCapabilityKeyShare) -> Vec<u8> {
    [
        CAPABILITY_KEY_SHARE_ENVELOPE_DOMAIN,
        &envelope.version.to_be_bytes(),
        &envelope.party.to_be_bytes(),
        &envelope.order_commitment.0,
        &envelope.capability_commitment,
        &envelope.recipient,
        &envelope.suite.encode(),
        &envelope.kem_ciphertext,
    ]
    .concat()
}

pub(super) fn envelope_aad(envelope: &SealedPartyShare) -> Vec<u8> {
    [
        SHARE_ENVELOPE_DOMAIN,
        &envelope.version.to_be_bytes(),
        &envelope.party.to_be_bytes(),
        &envelope.commitment.0,
        &envelope.recipient,
        &envelope.suite.encode(),
        &envelope.kem_ciphertext,
    ]
    .concat()
}

pub(super) fn settlement_envelope_aad(envelope: &SealedSettlementCapability) -> Vec<u8> {
    [
        SETTLEMENT_CAPABILITY_ENVELOPE_DOMAIN,
        &envelope.version.to_be_bytes(),
        &envelope.order_commitment.0,
        &envelope.capability_commitment,
    ]
    .concat()
}

pub(super) fn hmac_sha256(key: &[u8], body: &[u8]) -> Digest32 {
    let mut block = [0_u8; 64];
    if key.len() > block.len() {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner_pad = [0x36_u8; 64];
    let mut outer_pad = [0x5c_u8; 64];
    for index in 0..64 {
        inner_pad[index] ^= block[index];
        outer_pad[index] ^= block[index];
    }
    let inner = Sha256::new()
        .chain_update(inner_pad)
        .chain_update(body)
        .finalize();
    Sha256::new()
        .chain_update(outer_pad)
        .chain_update(inner)
        .finalize()
        .into()
}

pub(super) fn encrypt(
    key: &Digest32,
    nonce: &[u8; 12],
    clear: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EdgeError> {
    let cipher = Cipher::chacha20_poly1305();
    let mut crypter = Crypter::new(cipher, Mode::Encrypt, key, Some(nonce))
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    crypter
        .aad_update(aad)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    let mut output = vec![0_u8; clear.len() + cipher.block_size()];
    let mut written = crypter
        .update(clear, &mut output)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    written += crypter
        .finalize(&mut output[written..])
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    output.truncate(written);
    let mut tag = [0_u8; 16];
    crypter
        .get_tag(&mut tag)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    output.extend_from_slice(&tag);
    Ok(output)
}

pub(super) fn decrypt(
    key: &Digest32,
    nonce: &[u8; 12],
    encrypted: &[u8],
    aad: &[u8],
) -> Result<Vec<u8>, EdgeError> {
    if encrypted.len() < 16 {
        return Err(EdgeError::Envelope);
    }
    let (ciphertext, tag) = encrypted.split_at(encrypted.len() - 16);
    let cipher = Cipher::chacha20_poly1305();
    let mut crypter = Crypter::new(cipher, Mode::Decrypt, key, Some(nonce))
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    crypter
        .aad_update(aad)
        .map_err(|error| EdgeError::Crypto(error.to_string()))?;
    crypter.set_tag(tag).map_err(|_| EdgeError::Envelope)?;
    let mut output = vec![0_u8; ciphertext.len() + cipher.block_size()];
    let mut written = crypter
        .update(ciphertext, &mut output)
        .map_err(|_| EdgeError::Envelope)?;
    written += crypter
        .finalize(&mut output[written..])
        .map_err(|_| EdgeError::Envelope)?;
    output.truncate(written);
    Ok(output)
}
