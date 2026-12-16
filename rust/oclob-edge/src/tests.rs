
use super::*;
use oclob_core::Side;
use zkpi::handles::Identity;
use zkpi_defmi_sdk::reservation::ReservationRole;

fn sample_order() -> SecretOrder {
    SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        40,
        TimeInForce::ImmediateOrCancel,
        2_000_000_000,
        [7; 32],
        [8; 32],
        [9; 32],
    )
    .unwrap()
}

fn node_keys() -> (
    [NodeDecryptionKey; MPC_PARTIES],
    [NodeEncryptionKey; MPC_PARTIES],
) {
    let private = std::array::from_fn(|_| NodeDecryptionKey::generate().unwrap());
    let public = std::array::from_fn(|party| private[party].public_key().unwrap());
    (private, public)
}

#[test]
fn edge_bundle_discloses_no_plain_order_and_each_node_opens_only_its_share() {
    let (private, public) = node_keys();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &sample_order(),
        [10; 32],
        [11; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest_json = serde_json::to_string(bundle.manifest()).unwrap();
    assert!(!manifest_json.contains("limit_price"));
    assert!(!manifest_json.contains("quantity"));
    assert!(!manifest_json.contains("participant"));
    assert!(!manifest_json.contains("dekyx_nullifier"));
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    for (party, sealed, sealed_capability_key) in deliveries {
        assert_eq!(sealed.ciphertext.len(), SEALED_SHARE_CLEAR_BYTES + 16);
        let opened = sealed
            .open(
                &private[usize::from(party)],
                &manifest,
                party,
                1_900_000_000,
            )
            .unwrap();
        assert_eq!(opened.party(), party);
        let wrong = (usize::from(party) + 1) % MPC_PARTIES;
        assert!(sealed
            .open(&private[wrong], &manifest, party, 1_900_000_000)
            .is_err());
        assert_eq!(
            sealed_capability_key.ciphertext.len(),
            SEALED_CAPABILITY_KEY_SHARE_CLEAR_BYTES + 16
        );
        let capability_key_share = sealed_capability_key
            .open(
                &private[usize::from(party)],
                &manifest,
                party,
                1_900_000_000,
            )
            .unwrap();
        assert_eq!(capability_key_share.party(), party);
        assert!(sealed_capability_key
            .open(&private[wrong], &manifest, party, 1_900_000_000)
            .is_err());
    }
}

#[test]
fn settlement_capability_requires_three_node_shares_and_is_bound_to_vss_values() {
    let (private, public) = node_keys();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let order = sample_order();
    let eligibility_commitment = [21; 32];
    let capability_commitment =
        settlement_capability_commitment(&order, &signer.verifying_key().to_bytes());
    let bundle = EdgeOrderBundle::create(
        &order,
        eligibility_commitment,
        capability_commitment,
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let envelope = bundle
        .seal_settlement_capability(
            &order,
            eligibility_commitment,
            b"anonymous-presentation",
            &signer,
            &mut rand::rngs::OsRng,
        )
        .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let capability_key_shares = [0_usize, 3, 6]
        .map(|party| {
            deliveries[party]
                .2
                .open(&private[party], &manifest, party as u16, 1_900_000_000)
                .unwrap()
        })
        .to_vec();
    assert!(reconstruct_settlement_capability_key(
        &manifest,
        &capability_key_shares[..2],
        1_900_000_000
    )
    .is_err());
    assert!(reconstruct_settlement_capability_key(
        &manifest,
        &[
            capability_key_shares[0].clone(),
            capability_key_shares[0].clone(),
            capability_key_shares[2].clone(),
        ],
        1_900_000_000,
    )
    .is_err());
    let mut tampered = capability_key_shares[0].clone();
    tampered.value = (canonical_scalar(tampered.value).unwrap() + Scalar::ONE).to_bytes();
    tampered.signature = signer
        .try_sign(&tampered.signature_body())
        .unwrap()
        .to_bytes()
        .to_vec();
    assert!(tampered.verify(&manifest, 0, 1_900_000_000).is_err());
    let settlement_key =
        reconstruct_settlement_capability_key(&manifest, &capability_key_shares, 1_900_000_000)
            .unwrap();
    let opened = envelope
        .open(&settlement_key, &manifest, 1_900_000_000)
        .unwrap();
    assert_eq!(opened.order_commitment(), manifest.commitment);
    assert_eq!(opened.order().limit_price(), 101);
    assert_eq!(opened.order().quantity(), 40);
    assert_eq!(opened.eligibility_evidence(), b"anonymous-presentation");
}

#[test]
fn any_three_verified_shamir_evaluations_reconstruct_the_order_fields() {
    let (private, public) = node_keys();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &sample_order(),
        [12; 32],
        [13; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let selected = [0_usize, 3, 6].map(|party| {
        deliveries[party]
            .1
            .open(&private[party], &manifest, party as u16, 1_900_000_000)
            .unwrap()
    });
    let reconstructed: [u64; MATCH_FIELD_COUNT] = std::array::from_fn(|field| {
        let mut value = Scalar::ZERO;
        for (position, share) in selected.iter().enumerate() {
            let x_i = Scalar::from(u64::from(share.party()) + 1);
            let mut numerator = Scalar::ONE;
            let mut denominator = Scalar::ONE;
            for (other_position, other) in selected.iter().enumerate() {
                if position == other_position {
                    continue;
                }
                let x_j = Scalar::from(u64::from(other.party()) + 1);
                numerator *= -x_j;
                denominator *= x_i - x_j;
            }
            let evaluation = canonical_scalar(share.value_shares[field]).unwrap();
            value += evaluation * numerator * denominator.invert();
        }
        let bytes = value.to_bytes();
        assert!(bytes[8..].iter().all(|byte| *byte == 0));
        u64::from_le_bytes(bytes[..8].try_into().unwrap())
    });
    assert_eq!(reconstructed, [0, 101, 40, 2, 2_000_000_000, 0]);
}

#[test]
fn tampering_or_expired_manifest_fails_closed() {
    let (private, public) = node_keys();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &sample_order(),
        [14; 32],
        [15; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let mut deliveries = bundle.into_deliveries();
    deliveries[0].1.ciphertext[0] ^= 1;
    assert!(deliveries[0]
        .1
        .open(&private[0], &manifest, 0, 1_900_000_000)
        .is_err());
    assert!(manifest.verify(2_000_000_001).is_err());
}

#[test]
fn stored_shares_require_both_kem_components_and_restore_the_same_hybrid_key() {
    let (private, public) = node_keys();
    let signer = SigningKey::generate(&mut rand::rngs::OsRng);
    let bundle = EdgeOrderBundle::create(
        &sample_order(),
        [14; 32],
        [15; 32],
        &signer,
        &public,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    let manifest = bundle.manifest().clone();
    let deliveries = bundle.into_deliveries();
    let (_, sealed, capability) = &deliveries[0];
    let mut seed = Zeroizing::new(private[0].raw_private_key().unwrap());
    let restored = NodeDecryptionKey::from_raw(*seed).unwrap();
    assert_eq!(restored.public_key().unwrap(), public[0]);
    assert_eq!(sealed.kem_ciphertext.len(), 32 + 1_088);
    assert_eq!(sealed.suite, Suite::new(SuiteId::X25519MlKem768));
    assert!(sealed.open(&restored, &manifest, 0, 1_900_000_000).is_ok());
    for index in [0, 32] {
        let mut changed = sealed.clone();
        changed.kem_ciphertext[index] ^= 1;
        assert!(changed
            .open(&restored, &manifest, 0, 1_900_000_000)
            .is_err());
        let mut changed = capability.clone();
        changed.kem_ciphertext[index] ^= 1;
        assert!(changed
            .open(&restored, &manifest, 0, 1_900_000_000)
            .is_err());
    }
    let mut classical_only = sealed.clone();
    classical_only.kem_ciphertext.truncate(32);
    assert!(classical_only
        .open(&restored, &manifest, 0, 1_900_000_000)
        .is_err());
    let mut wrong_suite = sealed.clone();
    wrong_suite.suite = Suite::new(SuiteId::MlKem768);
    assert!(wrong_suite
        .open(&restored, &manifest, 0, 1_900_000_000)
        .is_err());
    let mut legacy = sealed.clone();
    legacy.version = 5;
    assert!(legacy.open(&restored, &manifest, 0, 1_900_000_000).is_err());
    seed[32] ^= 1;
    let wrong_pq_key = NodeDecryptionKey::from_raw(*seed).unwrap();
    assert!(sealed
        .open(&wrong_pq_key, &manifest, 0, 1_900_000_000)
        .is_err());
}

#[test]
fn node_decimal_rendering_is_canonical() {
    assert_eq!(scalar_le_bytes_to_decimal([0; 32]), "0");
    let mut one = [0_u8; 32];
    one[0] = 1;
    assert_eq!(scalar_le_bytes_to_decimal(one), "1");
    let scalar = Scalar::from(101_u64);
    assert_eq!(scalar_le_bytes_to_decimal(scalar.to_bytes()), "101");
}

#[test]
fn pretrade_permit_binds_hidden_side_handle_and_reserve_without_later_capability() {
    let (private, public) = node_keys();
    let participant = Identity::from_seed([41; 32]).handle(b"defmi:oclob:v1");
    let order = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Buy,
        101,
        40,
        TimeInForce::ImmediateOrCancel,
        2_000_000_000,
        participant.point.compress().to_bytes(),
        [42; 32],
        [43; 32],
    )
    .unwrap();
    let permit_signer = SigningKey::from_bytes(&[44; 64]);
    let order_signer = SigningKey::from_bytes(&[45; 64]);
    let side_blinding = Scalar::from(46_u64);
    let reserve_blinding = Scalar::from(47_u64);
    let key = vss_key();
    let permit = ReservationPermit {
        version: 3,
        role: ReservationRole::Application,
        application_binding: oclob_manifest_v1().digest().unwrap(),
        venue_id: [48; 32],
        defmi_id: [49; 32],
        canonical_state_root: [50; 32],
        accepted_height: 7,
        order_commitment: order.commitment().0,
        participant_handle: order.participant_handle(),
        entity_commitment: [75; 32],
        reservation_id: [51; 32],
        facility_id: [52; 32],
        asset_id: [53; 32],
        amount_commitment: key
            .commit(&Scalar::from(order.reservation_limit()), &reserve_blinding)
            .compress()
            .to_bytes(),
        escrow_note_id: [76; 32],
        delegation_digest: [77; 32],
        side_commitment: key
            .commit(
                &Scalar::from(u64::from(order.side().wire())),
                &side_blinding,
            )
            .compress()
            .to_bytes(),
        authority_digest: [54; 32],
        reserve_receipt_digest: [55; 32],
        reservation_sequence: 3,
        valid_until: 2_000_000_001,
        signer_public: permit_signer.hybrid_public_key(),
        signature: Vec::new(),
    }
    .sign(&permit_signer.raw_hybrid_signer())
    .unwrap();
    let reblinding = Scalar::from(101_u64);
    let admission = ReservationAdmission::from_permit(
        &permit,
        &reblinding,
        &permit_signer.raw_hybrid_signer(),
        &[91; 32],
    )
    .unwrap();
    let bundle = EdgeOrderBundle::create_with_reservation_admission(
        &order,
        &participant,
        [56; 32],
        &admission,
        &permit_signer.hybrid_public_key(),
        side_blinding,
        reserve_blinding + reblinding,
        &order_signer,
        &public,
        1_900_000_000,
        &mut rand::rngs::OsRng,
    )
    .unwrap();
    assert!(bundle.manifest().uses_pretrade_reservation());
    assert_eq!(
        bundle.manifest().reservation_admission_digest,
        admission.digest().unwrap()
    );
    let manifest_json = serde_json::to_string(bundle.manifest()).unwrap();
    assert!(!manifest_json.contains("buy"));
    assert!(!manifest_json.contains("sell"));
    assert!(bundle
        .seal_settlement_capability(
            &order,
            [56; 32],
            b"must-not-be-used",
            &order_signer,
            &mut rand::rngs::OsRng,
        )
        .is_err());
    let authority = bundle
        .seal_reservation_authority(
            &permit,
            &admission,
            reblinding,
            &ClaimAuthorizationEndpoint {
                host: "claim-authority.test".into(),
                port: 9890,
                server_name: "claim-authority.test".into(),
                certificate_sha256: [99; 32],
            },
            &mut rand::rngs::OsRng,
        )
        .unwrap();
    let manifest = bundle.manifest().clone();
    let mut key_shares = Vec::new();
    for (party, sealed, key_share) in bundle.into_deliveries() {
        let share = sealed
            .open(
                &private[usize::from(party)],
                &manifest,
                party,
                1_900_000_000,
            )
            .unwrap();
        let verified = share
            .verified_reservation_admission(
                &manifest,
                permit.venue_id,
                [49; 32],
                &permit_signer.hybrid_public_key(),
                1_900_000_000,
            )
            .unwrap();
        assert_eq!(verified, admission);
        let decoded: serde_json::Value =
            serde_json::from_slice(&verified.encode().unwrap()).unwrap();
        assert!(decoded.get("asset_id").is_none());
        assert!(decoded.get("reservation_id").is_none());
        assert!(decoded.get("escrow_note_id").is_none());
        key_shares.push(
            key_share
                .open(
                    &private[usize::from(party)],
                    &manifest,
                    party,
                    1_900_000_000,
                )
                .unwrap(),
        );
    }
    assert!(
        reconstruct_settlement_capability_key(&manifest, &key_shares[..2], 1_900_000_000).is_err()
    );
    let key =
        reconstruct_settlement_capability_key(&manifest, &key_shares[..3], 1_900_000_000).unwrap();
    let opened = authority
        .open(
            &key,
            &manifest,
            permit.venue_id,
            [49; 32],
            &permit_signer.hybrid_public_key(),
            1_900_000_000,
        )
        .unwrap();
    assert_eq!(opened.permit, permit);
    assert_eq!(opened.admission, admission);
    assert!(authority
        .open(
            &key,
            &manifest,
            permit.venue_id,
            [99; 32],
            &permit_signer.hybrid_public_key(),
            1_900_000_000
        )
        .is_err());
    assert!(authority
        .open(
            &key,
            &manifest,
            [99; 32],
            [49; 32],
            &permit_signer.hybrid_public_key(),
            1_900_000_000
        )
        .is_err());
    let mut corrupted = authority.clone();
    corrupted.0.ciphertext[12] ^= 1;
    assert!(corrupted
        .open(
            &key,
            &manifest,
            permit.venue_id,
            [49; 32],
            &permit_signer.hybrid_public_key(),
            1_900_000_000
        )
        .is_err());
}

#[test]
fn pretrade_permit_rejects_a_different_reserve_opening() {
    let (_, public) = node_keys();
    let participant = Identity::from_seed([61; 32]).handle(b"defmi:oclob:v1");
    let order = SecretOrder::new(
        "JGB10Y-JPY",
        Side::Sell,
        100,
        20,
        TimeInForce::GoodTilCancelled,
        2_000_000_000,
        participant.point.compress().to_bytes(),
        [62; 32],
        [63; 32],
    )
    .unwrap();
    let permit_signer = SigningKey::from_bytes(&[64; 64]);
    let key = vss_key();
    let permit = ReservationPermit {
        version: 3,
        role: ReservationRole::Maker,
        application_binding: oclob_manifest_v1().digest().unwrap(),
        venue_id: [65; 32],
        defmi_id: [66; 32],
        canonical_state_root: [67; 32],
        accepted_height: 8,
        order_commitment: order.commitment().0,
        participant_handle: order.participant_handle(),
        entity_commitment: [75; 32],
        reservation_id: [68; 32],
        facility_id: [69; 32],
        asset_id: [70; 32],
        amount_commitment: key
            .commit(
                &Scalar::from(order.reservation_limit()),
                &Scalar::from(71_u64),
            )
            .compress()
            .to_bytes(),
        escrow_note_id: [76; 32],
        delegation_digest: [77; 32],
        side_commitment: key
            .commit(
                &Scalar::from(u64::from(order.side().wire())),
                &Scalar::from(72_u64),
            )
            .compress()
            .to_bytes(),
        authority_digest: [73; 32],
        reserve_receipt_digest: [74; 32],
        reservation_sequence: 1,
        valid_until: 2_000_000_001,
        signer_public: permit_signer.hybrid_public_key(),
        signature: Vec::new(),
    }
    .sign(&permit_signer.raw_hybrid_signer())
    .unwrap();
    let admission = ReservationAdmission::from_permit(
        &permit,
        &Scalar::from(102_u64),
        &permit_signer.raw_hybrid_signer(),
        &[91; 32],
    )
    .unwrap();
    assert!(EdgeOrderBundle::create_with_reservation_admission(
        &order,
        &participant,
        [75; 32],
        &admission,
        &permit_signer.hybrid_public_key(),
        Scalar::from(72_u64),
        Scalar::from(99_u64),
        &SigningKey::from_bytes(&[76; 64]),
        &public,
        1_900_000_000,
        &mut rand::rngs::OsRng,
    )
    .is_err());
}
